using System.Security.Cryptography;
using System.Text;
using SecureSnapshot.Cryptography;
using SecureSnapshot.Tests.TestSupport;

namespace SecureSnapshot.Tests.Cryptography;

[TestFixture]
public class StreamEncryptionTests
{
	private const int Segment = 1 << 20;

	private static readonly byte[] _associatedData = Encoding.UTF8.GetBytes("""{"formatVersion":1}""");

	[TestCase(0)]
	[TestCase(1)]
	[TestCase(Segment)]
	[TestCase(Segment * 2 + 12_345)]
	public void Round_trips_any_length_including_empty_and_exact_segment_multiples(int length)
	{
		var key = RandomNumberGenerator.GetBytes(32);
		var plaintext = RandomNumberGenerator.GetBytes(length);

		Assert.That(Decrypt(Encrypt(key, plaintext), key), Is.EqualTo(plaintext));
	}

	[Test]
	public void Reads_a_stream_built_from_the_specification()
	{
		var key = Sequence(32, 0x00);
		var plaintext = Sequence(150_000, 0x40);
		var stream = SpecStream.Encrypt(key,
			_associatedData,
			plaintext,
			Sequence(16, 0x10),
			Sequence(12, 0x20),
			Sequence(32, 0x30),
			Sequence(7, 0x50),
			16);

		Assert.That(Decrypt(stream, key), Is.EqualTo(plaintext));
	}

	[Test]
	public void Writes_a_stream_the_specification_reads()
	{
		var key = RandomNumberGenerator.GetBytes(32);
		var plaintext = RandomNumberGenerator.GetBytes(Segment * 2 + 7);

		Assert.That(SpecStream.Decrypt(key, _associatedData, Encrypt(key, plaintext)), Is.EqualTo(plaintext));
	}

	[Test]
	public void Encrypting_the_same_data_twice_shares_no_salt_nonce_or_ciphertext()
	{
		var key = RandomNumberGenerator.GetBytes(32);
		var plaintext = new byte[4_096];

		var first = Encrypt(key, plaintext);
		var second = Encrypt(key, plaintext);

		Assert.Multiple(() =>
		{
			Assert.That(first.AsSpan(5, 16).SequenceEqual(second.AsSpan(5, 16)), Is.False, "salt");
			Assert.That(first.AsSpan(21, 12).SequenceEqual(second.AsSpan(21, 12)), Is.False, "wrap nonce");
			Assert.That(first.AsSpan(81, 7).SequenceEqual(second.AsSpan(81, 7)), Is.False, "nonce prefix");
			Assert.That(first.AsSpan(SpecStream.HeaderBytes).SequenceEqual(second.AsSpan(SpecStream.HeaderBytes)),
				Is.False,
				"ciphertext");
		});
	}

	[Test]
	public void A_different_key_reads_as_the_wrong_key()
	{
		var stream = Encrypt(RandomNumberGenerator.GetBytes(32), [1, 2, 3]);

		AssertFails(() => Decrypt(stream, RandomNumberGenerator.GetBytes(32)), SecureSnapshotError.WrongKey);
	}

	[Test]
	public void Edited_associated_data_reads_as_the_wrong_key()
	{
		var key = RandomNumberGenerator.GetBytes(32);
		var stream = Encrypt(key, [1, 2, 3]);

		AssertFails(() => Decrypt(stream, key, Encoding.UTF8.GetBytes("""{"formatVersion":2}""")),
			SecureSnapshotError.WrongKey);
	}

	[TestCase(SpecStream.HeaderBytes + 10, TestName = "A changed ciphertext byte is refused")]
	[TestCase(-1, TestName = "A changed tag byte is refused")]
	[TestCase(81, TestName = "A changed nonce prefix in the header is refused")]
	public void Any_changed_byte_after_the_key_wrap_is_refused_as_corrupt(int offset)
	{
		var key = RandomNumberGenerator.GetBytes(32);
		var stream = Encrypt(key, RandomNumberGenerator.GetBytes(4_096));
		stream[offset < 0 ? stream.Length + offset : offset] ^= 0x01;

		AssertFails(() => Decrypt(stream, key), SecureSnapshotError.Corrupt);
	}

	[TestCase(5, TestName = "A changed salt is refused")]
	[TestCase(40, TestName = "A changed wrapped key is refused")]
	[TestCase(70, TestName = "A changed wrap tag is refused")]
	public void A_changed_key_wrap_reads_as_the_wrong_key(int offset)
	{
		var key = RandomNumberGenerator.GetBytes(32);
		var stream = Encrypt(key, [1, 2, 3]);
		stream[offset] ^= 0x01;

		AssertFails(() => Decrypt(stream, key), SecureSnapshotError.WrongKey);
	}

	[Test]
	public void A_stream_without_its_final_segment_is_refused()
	{
		var key = RandomNumberGenerator.GetBytes(32);
		var stream = Encrypt(key, RandomNumberGenerator.GetBytes(Segment + 4_096));

		var truncated = stream[..(SpecStream.HeaderBytes + Segment + SpecStream.TagBytes)];

		AssertFails(() => Decrypt(truncated, key), SecureSnapshotError.Corrupt);
	}

	[Test]
	public void A_stream_cut_inside_a_segment_is_refused()
	{
		var key = RandomNumberGenerator.GetBytes(32);
		var stream = Encrypt(key, RandomNumberGenerator.GetBytes(Segment + 4_096));

		Assert.Multiple(() =>
		{
			AssertFails(() => Decrypt(stream[..^1], key), SecureSnapshotError.Corrupt);
			AssertFails(() => Decrypt(stream[..(SpecStream.HeaderBytes + 10)], key), SecureSnapshotError.Truncated);
		});
	}

	[Test]
	public void Swapped_or_appended_segments_are_refused()
	{
		var key = RandomNumberGenerator.GetBytes(32);
		var stream = Encrypt(key, RandomNumberGenerator.GetBytes(Segment * 2 + 100));
		var block = Segment + SpecStream.TagBytes;
		var first = stream.AsSpan(SpecStream.HeaderBytes, block).ToArray();
		var second = stream.AsSpan(SpecStream.HeaderBytes + block, block).ToArray();

		var swapped = (byte[])stream.Clone();
		second.CopyTo(swapped, SpecStream.HeaderBytes);
		first.CopyTo(swapped, SpecStream.HeaderBytes + block);
		byte[] appended = [.. stream, .. first];

		Assert.Multiple(() =>
		{
			AssertFails(() => Decrypt(swapped, key), SecureSnapshotError.Corrupt);
			AssertFails(() => Decrypt(appended, key), SecureSnapshotError.Corrupt);
		});
	}

	[Test]
	public void A_newer_version_or_an_out_of_range_chunk_size_is_unsupported_and_never_guessed()
	{
		var key = RandomNumberGenerator.GetBytes(32);
		var newer = Encrypt(key, [1, 2, 3]);
		newer[4] = 2;
		var huge = Encrypt(key, [1, 2, 3]);
		huge[88] = 30;

		Assert.Multiple(() =>
		{
			AssertFails(() => Decrypt(newer, key), SecureSnapshotError.Unsupported);
			AssertFails(() => Decrypt(huge, key), SecureSnapshotError.Unsupported);
		});
	}

	[Test]
	public void A_stream_shorter_than_its_header_is_corrupt()
	{
		AssertFails(() => Decrypt(new byte[10], RandomNumberGenerator.GetBytes(32)), SecureSnapshotError.Corrupt);
	}

	[Test]
	public void A_key_of_the_wrong_length_is_refused_before_anything_is_written()
	{
		using var destination = new MemoryStream();

		Assert.Multiple(() =>
		{
			Assert.Throws<ArgumentException>(()
				=> StreamEncryption.CreateEncryptor(destination, SnapshotFormat.MacroDeck, new byte[16], []));
			Assert.That(destination.Length, Is.Zero);
		});
	}

	private static void AssertFails(Action action, SecureSnapshotError expected)
	{
		var error = Assert.Throws<SecureSnapshotException>(action);

		Assert.That(error.Error, Is.EqualTo(expected));
	}

	private static byte[] Sequence(int length, byte start)
	{
		var bytes = new byte[length];
		for (var i = 0; i < length; i++)
		{
			bytes[i] = (byte)(start + i);
		}

		return bytes;
	}

	private static byte[] Encrypt(byte[] key, byte[] plaintext)
	{
		using var destination = new MemoryStream();
		using (var encryptor
			= StreamEncryption.CreateEncryptor(destination, SnapshotFormat.MacroDeck, key, _associatedData, true))
		{
			encryptor.Write(plaintext);
		}

		return destination.ToArray();
	}

	private static byte[] Decrypt(byte[] stream, byte[] key, byte[]? associatedData = null)
	{
		using var source = new MemoryStream(stream);
		using var decryptor
			= StreamEncryption.CreateDecryptor(source,
				SnapshotFormat.MacroDeck,
				key,
				associatedData ?? _associatedData);
		using var restored = new MemoryStream();
		decryptor.CopyTo(restored);

		return restored.ToArray();
	}
}
