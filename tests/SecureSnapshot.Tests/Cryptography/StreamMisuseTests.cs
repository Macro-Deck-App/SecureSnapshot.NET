using System.Security.Cryptography;
using SecureSnapshot.Cryptography;
using SecureSnapshot.Tests.TestSupport;

namespace SecureSnapshot.Tests.Cryptography;

// What a caller sees that goes on after an exception, after disposal or with a stream that cannot do the job.
[TestFixture]
public class StreamMisuseTests
{
	private const int Segment = 1 << 20;

	private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);

	[Test]
	public void A_stream_that_failed_never_reaches_its_end_when_the_caller_reads_on()
	{
		var stream = Encrypt(RandomNumberGenerator.GetBytes(Segment + 100));
		const int Block = Segment + SpecStream.TagBytes;
		byte[] inserted =
		[
			.. stream[..(SpecStream.HeaderBytes + Block)], .. new byte[Block],
			.. stream[(SpecStream.HeaderBytes + Block)..]
		];
		using var decryptor = StreamEncryption.CreateDecryptor(new MemoryStream(inserted), Formats.App, _key, []);
		decryptor.ReadExactly(new byte[Segment]);

		for (var attempt = 0; attempt < 3; attempt++)
		{
			Assert.Throws<SecureSnapshotException>(() => decryptor.ReadByte(), $"attempt {attempt}");
		}

		Assert.That(() => decryptor.Read([]), Throws.TypeOf<SecureSnapshotException>());
	}

	[Test]
	public void A_disposed_decryptor_throws_instead_of_returning_bytes()
	{
		var decryptor = StreamEncryption.CreateDecryptor(new MemoryStream(Encrypt([1, 2, 3])), Formats.App, _key, []);
		decryptor.ReadByte();
		decryptor.Dispose();
		decryptor.Dispose();

		Assert.Throws<ObjectDisposedException>(() => decryptor.ReadByte());
	}

	// The source fails once before the second segment and then goes on as if nothing had happened.
	[Test]
	public void A_stream_whose_source_failed_once_never_reaches_its_end()
	{
		var source = new FailingOnceSource(Encrypt(new byte[Segment + 100]), Segment + 1_000);
		using var decryptor = StreamEncryption.CreateDecryptor(source, Formats.App, _key, []);

		for (var attempt = 0; attempt < 3; attempt++)
		{
			Assert.Throws<IOException>(() => decryptor.CopyTo(Stream.Null), $"attempt {attempt}");
		}
	}

	[Test]
	public void Disposing_an_encryptor_twice_ends_the_stream_once()
	{
		using var destination = new MemoryStream();
		var encryptor = StreamEncryption.CreateEncryptor(destination, Formats.App, _key, [], true);
		encryptor.Write([1, 2, 3]);
		encryptor.Dispose();
		var length = destination.Length;
		encryptor.Dispose();

		Assert.Multiple(() =>
		{
			Assert.That(destination.Length, Is.EqualTo(length));
			Assert.Throws<ObjectDisposedException>(() => encryptor.Write([4]));
			Assert.That(SpecStream.Decrypt(_key, [], destination.ToArray()), Is.EqualTo(new byte[] { 1, 2, 3 }));
		});
	}

	// The destination fails once and works again, so disposal still writes a final segment.
	[TestCase(0)]
	[TestCase(1_000)]
	[TestCase(Segment)]
	public void A_stream_whose_destination_failed_once_is_never_valid(int writtenBeforeFailure)
	{
		using var written = new MemoryStream();
		var destination = new FailingOnceStream(written, SpecStream.HeaderBytes + writtenBeforeFailure);
		var encryptor = StreamEncryption.CreateEncryptor(destination, Formats.App, _key, [], true);

		Assert.Throws<IOException>(() => encryptor.Write(new byte[2 * Segment]));
		encryptor.Dispose();

		using var decryptor
			= StreamEncryption.CreateDecryptor(new MemoryStream(written.ToArray()), Formats.App, _key, []);
		Assert.Throws<SecureSnapshotException>(() => decryptor.CopyTo(Stream.Null));
	}

	[Test]
	public void A_stream_that_cannot_be_written_or_read_is_refused_at_once()
	{
		var readOnly = new MemoryStream(new byte[1_000], false);
		using var encryptor = StreamEncryption.CreateEncryptor(new MemoryStream(), Formats.App, _key, []);

		Assert.Multiple(() =>
		{
			Assert.Throws<NotSupportedException>(()
				=> StreamEncryption.CreateEncryptor(readOnly, Formats.App, _key, []));
			Assert.Throws<NotSupportedException>(()
				=> StreamEncryption.CreateDecryptor(encryptor, Formats.App, _key, []));
		});
	}

	// Salt, wrap nonce, wrapped key, tag and nonce prefix of each stream, encrypted at once under one key.
	[Test]
	public void Streams_encrypted_at_the_same_time_share_no_random_value()
	{
		var headers = Enumerable.Range(0, 2_000)
			.AsParallel()
			.Select(_ => Encrypt([])[..SpecStream.HeaderBytes])
			.ToList();

		Assert.Multiple(() =>
		{
			foreach (var (offset, length) in ((int, int)[])[(5, 16), (21, 12), (33, 32), (65, 16), (81, 7)])
			{
				Assert.That(headers.Select(header => Convert.ToHexString(header, offset, length)),
					Is.Unique,
					$"offset {offset}");
			}
		});
	}

	private byte[] Encrypt(byte[] plaintext)
	{
		using var destination = new MemoryStream();
		using (var encryptor = StreamEncryption.CreateEncryptor(destination, Formats.App, _key, [], true))
		{
			encryptor.Write(plaintext);
		}

		return destination.ToArray();
	}

	private sealed class FailingOnceStream(MemoryStream inner, int failAt) : Stream
	{
		private bool _failed;

		public override bool CanRead => false;

		public override bool CanSeek => false;

		public override bool CanWrite => true;

		public override long Length => throw new NotSupportedException();

		public override long Position
		{
			get => throw new NotSupportedException();
			set => throw new NotSupportedException();
		}

		public override void Write(byte[] buffer, int offset, int count)
		{
			if (!_failed && inner.Length + count > failAt)
			{
				inner.Write(buffer, offset, (int)(failAt - inner.Length));
				_failed = true;
				throw new IOException("The device was gone for a moment.");
			}

			inner.Write(buffer, offset, count);
		}

		public override void Flush()
		{
		}

		public override int Read(byte[] buffer, int offset, int count)
		{
			throw new NotSupportedException();
		}

		public override long Seek(long offset, SeekOrigin origin)
		{
			throw new NotSupportedException();
		}

		public override void SetLength(long value)
		{
			throw new NotSupportedException();
		}
	}

	private sealed class FailingOnceSource(byte[] content, int failAt) : MemoryStream(content)
	{
		private bool _failed;

		public override int Read(Span<byte> buffer)
		{
			if (!_failed && Position + buffer.Length > failAt)
			{
				_failed = true;
				throw new IOException("The device was gone for a moment.");
			}

			return base.Read(buffer);
		}
	}
}
