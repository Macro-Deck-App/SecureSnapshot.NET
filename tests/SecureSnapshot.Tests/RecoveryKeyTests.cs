using System.Security.Cryptography;

namespace SecureSnapshot.Tests;

[TestFixture]
public class RecoveryKeyTests
{
	private static readonly SnapshotFormat _format = SnapshotFormat.Create(new SnapshotFormatOptions
	{
		Name = "TestApp",
		SnapshotExtension = ".snapshot",
		KeyTextPrefix = "TEST1"
	});

	[Test]
	public void An_exported_key_parses_back_to_the_same_bytes_and_id()
	{
		using var key = RecoveryKey.Generate(_format);

		var parsed = RecoveryKey.TryParse(_format, key.Export(), out var restored, out var error);

		AssertParsedTo(parsed, restored, error, key);
	}

	[Test]
	public void An_export_is_a_prefix_and_eleven_groups_of_five()
	{
		using var key = RecoveryKey.Generate(_format);

		Assert.That(key.Export(), Does.Match("^TEST1(-[0-9A-HJKMNP-TV-Z]{5}){11}$"));
	}

	[Test]
	public void A_paste_with_other_casing_no_separators_and_whitespace_parses()
	{
		using var key = RecoveryKey.Generate(_format);
		var pasted = "  \n\t" + key.Export().Replace("-", string.Empty).ToLowerInvariant() + "  \n";

		var parsed = RecoveryKey.TryParse(_format, pasted, out var restored, out var error);

		AssertParsedTo(parsed, restored, error, key);
	}

	[Test]
	public void O_I_and_L_typed_for_zero_and_one_parse()
	{
		using var key = RecoveryKey.Generate(_format);
		var confused = new string([
			.. key.Export()[5..]
				.Select((ch, index) => ch switch
				{
					'0' => 'O',
					'1' => index % 2 == 0 ? 'I' : 'L',
					_ => ch
				})
		]);

		var parsed = RecoveryKey.TryParse(_format,
			"TEST1" + confused,
			out var restored,
			out var error);

		AssertParsedTo(parsed, restored, error, key);
	}

	[Test]
	public void A_transcription_error_is_caught_by_the_checksum_instead_of_giving_other_key_bytes()
	{
		using var key = RecoveryKey.Generate(_format);
		var exported = key.Export().ToCharArray();

		// Index 6 is the first character after "TEST1-", so the change never touches the last symbol's
		// padding bits, which would fail as malformed instead.
		exported[6] = exported[6] == '0' ? '1' : '0';

		var parsed = RecoveryKey.TryParse(_format,
			new string(exported),
			out var restored,
			out var error);

		Assert.Multiple(() =>
		{
			Assert.That(parsed, Is.False);
			Assert.That(restored, Is.Null);
			Assert.That(error, Is.EqualTo(RecoveryKeyParseError.ChecksumMismatch));
		});
	}

	[TestCase(null, RecoveryKeyParseError.Empty)]
	[TestCase("", RecoveryKeyParseError.Empty)]
	[TestCase("   \n\t", RecoveryKeyParseError.Empty)]
	[TestCase("!!! @@@ ### ???", RecoveryKeyParseError.Malformed)]
	[TestCase("TEST1-ABCDE-FGHJK", RecoveryKeyParseError.WrongLength)]
	public void Input_that_is_not_a_key_reports_why_instead_of_throwing(string? text, RecoveryKeyParseError expected)
	{
		var parsed = RecoveryKey.TryParse(_format, text, out var key, out var error);

		Assert.Multiple(() =>
		{
			Assert.That(parsed, Is.False);
			Assert.That(key, Is.Null);
			Assert.That(error, Is.EqualTo(expected));
		});
	}

	[Test]
	public void A_key_whose_own_encoding_starts_with_the_prefix_characters_parses_without_the_prefix()
	{
		// The alphabet indices of T, E, S and 1 are 26, 14, 25 and 1, so these leading bytes make
		// the encoded key start with exactly the characters of the prefix.
		var bytes = new byte[RecoveryKey.Length];
		bytes[0] = 0xD3;
		bytes[1] = 0xB3;
		bytes[2] = 0xA0;
		bytes[3] = 0x80;
		using var key = RecoveryKey.FromBytes(_format, bytes);
		var withoutPrefix = key.Export()["TEST1-".Length..].Replace("-", string.Empty, StringComparison.Ordinal);

		Assert.That(withoutPrefix, Does.StartWith("TEST1"));

		var parsed = RecoveryKey.TryParse(_format, withoutPrefix, out var restored, out var error);

		AssertParsedTo(parsed, restored, error, key);
	}

	[Test]
	public void The_id_is_stable_per_key_and_differs_between_keys()
	{
		var bytes = RandomNumberGenerator.GetBytes(RecoveryKey.Length);
		using var key = RecoveryKey.FromBytes(_format, bytes);
		using var same = RecoveryKey.FromBytes(_format, bytes);
		using var other = RecoveryKey.Generate(_format);

		Assert.Multiple(() =>
		{
			Assert.That(same.Id, Is.EqualTo(key.Id));
			Assert.That(other.Id, Is.Not.EqualTo(key.Id));
			Assert.That(key.Id, Does.Match("^[0-9a-f]{32}$"));
			Assert.That(RecoveryKey.IdOf(_format, key.Export()), Is.EqualTo(key.Id));
		});
	}

	[Test]
	public void A_disposed_key_can_no_longer_be_used()
	{
		var key = RecoveryKey.Generate(_format);
		key.Dispose();

		Assert.Throws<ObjectDisposedException>(() => key.Export());
	}

	private static void AssertParsedTo(
		bool parsed,
		RecoveryKey? restored,
		RecoveryKeyParseError error,
		RecoveryKey expected)
	{
		using (restored)
		{
			Assert.Multiple(() =>
			{
				Assert.That(parsed, Is.True, error.ToString());
				Assert.That(error, Is.EqualTo(RecoveryKeyParseError.None));
				Assert.That(Bytes(restored!), Is.EqualTo(Bytes(expected)));
				Assert.That(restored!.Id, Is.EqualTo(expected.Id));
			});
		}
	}

	private static byte[] Bytes(RecoveryKey key)
	{
		var bytes = new byte[RecoveryKey.Length];
		key.CopyTo(bytes);

		return bytes;
	}
}
