using System.Security.Cryptography;
using SecureSnapshot.Archives;
using SecureSnapshot.Cryptography;
using SecureSnapshot.Storage;
using SecureSnapshot.Store;
using SecureSnapshot.Tests.TestSupport;

namespace SecureSnapshot.Tests;

public sealed class SnapshotFormatTests
{
	private static readonly byte[] _keyBytes = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();

	[Test]
	public async Task A_created_format_derives_its_values_from_the_name()
	{
		using var key = RecoveryKey.FromBytes(Formats.App, _keyBytes);
		var expectedId = new byte[16];
		HKDF.DeriveKey(HashAlgorithmName.SHA256, _keyBytes, expectedId, [], "TestApp.Backup.v1.keyid"u8);

		using var stream = new MemoryStream();
		using (var encryptor = StreamEncryption.CreateEncryptor(stream, Formats.App, _keyBytes, [], true))
		{
			encryptor.Write([1, 2, 3]);
		}

		await Assert.MultipleAsync(() =>
		{
			Assert.That(key.Id, Is.EqualTo(Convert.ToHexStringLower(expectedId)));
			Assert.That(key.Export(), Does.StartWith("TESTAPP1-"));
			Assert.That(stream.ToArray()[..4], Is.EqualTo("TEST"u8.ToArray()));
			Assert.That(Formats.App.SnapshotExtension, Is.EqualTo(".snapshot"));

			return Task.CompletedTask;
		});
	}

	[Test]
	public void A_separate_entry_with_a_colon_is_the_same_format_on_every_system()
	{
		var options = new SnapshotFormatOptions
		{
			Name = "TestApp",
			SnapshotExtension = ".snapshot",
			SeparateEntry = new SeparateEntry("data/main:db", "database")
		};

		Assert.That(SnapshotFormat.Create(options).SeparateEntry!.Path, Is.EqualTo("data/main:db"));
	}

	[Test]
	public async Task The_same_key_bytes_in_two_formats_are_two_different_keys()
	{
		using var appKey = RecoveryKey.FromBytes(Formats.App, _keyBytes);
		using var otherKey = RecoveryKey.FromBytes(Formats.Other, _keyBytes);

		using var archive = new MemoryStream();
		await BackupArchive.WriteAsync(archive,
			new ArchiveWriteRequest { Manifest = new BackupManifest(), Files = [Sources.Of("a.txt", "a")] },
			appKey);
		archive.Position = 0;
		var error = Assert.ThrowsAsync<SecureSnapshotException>(() => BackupArchive.VerifyAsync(archive, otherKey));

		await Assert.MultipleAsync(() =>
		{
			Assert.That(appKey.Id, Is.Not.EqualTo(otherKey.Id));
			Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.WrongKey));
			Assert.That(RecoveryKey.TryParse(Formats.Other, appKey.Export(), out _, out _), Is.False);

			return Task.CompletedTask;
		});
	}

	[Test]
	public void An_exported_key_parses_when_the_name_has_letters_the_parser_reads_as_digits()
	{
		var format = SnapshotFormat.Create("Toolkit", ".snap");
		using var key = RecoveryKey.Generate(format);
		var exported = key.Export();

		var parsed = RecoveryKey.TryParse(format, exported, out var restored, out var error);
		using (restored)
		{
			Assert.That((parsed, error, restored?.Id), Is.EqualTo((true, RecoveryKeyParseError.None, key.Id)));
		}
	}

	[Test]
	public void A_store_refuses_a_key_of_another_format()
	{
		var root = Path.Combine(Path.GetTempPath(), "securesnapshot-tests", Guid.NewGuid().ToString("N"));
		try
		{
			using var store = new SnapshotStore(new LocalStorageProvider(Path.Combine(root, "storage")),
				Formats.App,
				Path.Combine(root, "work"));
			using var key = RecoveryKey.Generate(Formats.Other);

			Assert.ThrowsAsync<ArgumentException>(() => store.CollectGarbageAsync(key));
		}
		finally
		{
			if (Directory.Exists(root))
			{
				Directory.Delete(root, true);
			}
		}
	}

	[TestCase("App")]
	[TestCase("ApplicationNameTooLong")]
	[TestCase("1App")]
	[TestCase("My-App")]
	[TestCase("Mÿapp")]
	public void An_invalid_name_is_refused(string name)
	{
		Assert.Throws<ArgumentException>(() => SnapshotFormat.Create(name, ".snapshot"));
	}

	[TestCase("snapshot")]
	[TestCase(".")]
	[TestCase(".a/b")]
	[TestCase(".a.b")]
	public void An_invalid_extension_is_refused(string extension)
	{
		Assert.Throws<ArgumentException>(() => SnapshotFormat.Create("TestApp", extension));
	}

	[TestCase("ABC", null)]
	[TestCase("ABCDE", null)]
	[TestCase("AB\u00C4D", null)]
	[TestCase(null, "")]
	[TestCase(null, "lower1")]
	[TestCase(null, "WITH-DASH")]
	[TestCase(null, "LONGERTHANTWENTYCHARS")]
	public void An_invalid_magic_or_key_prefix_is_refused(string? magic, string? keyTextPrefix)
	{
		Assert.Throws<ArgumentException>(() => SnapshotFormat.Create(new SnapshotFormatOptions
		{
			Name = "TestApp",
			SnapshotExtension = ".snapshot",
			StreamMagic = magic,
			KeyTextPrefix = keyTextPrefix
		}));
	}

	[TestCase("../main.db", "main")]
	[TestCase("files/main.db", "main")]
	[TestCase("content.json", "main")]
	[TestCase("manifest.json", "main")]
	[TestCase("main.db", "")]
	[TestCase("main.db", "entries")]
	[TestCase("main.db", "Skipped")]
	public void A_separate_entry_that_would_collide_with_the_format_is_refused(string path, string indexProperty)
	{
		Assert.Throws<ArgumentException>(() => SnapshotFormat.Create(new SnapshotFormatOptions
		{
			Name = "TestApp",
			SnapshotExtension = ".snapshot",
			SeparateEntry = new SeparateEntry(path, indexProperty)
		}));
	}

	[Test]
	public void Formats_are_equal_only_when_every_constant_is()
	{
		var options = new SnapshotFormatOptions { Name = "TestApp", SnapshotExtension = ".SNAPSHOT" };

		Assert.Multiple(() =>
		{
			Assert.That(SnapshotFormat.Create(options), Is.EqualTo(Formats.App));
			Assert.That(SnapshotFormat.Create("testapp", ".snapshot"), Is.Not.EqualTo(Formats.App));
			Assert.That(SnapshotFormat.Create(options with { StreamMagic = "ABCD" }), Is.Not.EqualTo(Formats.App));
			Assert.That(SnapshotFormat.Create(options with { KeyTextPrefix = "KEY" }), Is.Not.EqualTo(Formats.App));
			Assert.That(SnapshotFormat.Create(options with { SeparateEntry = new SeparateEntry("a", "b") }),
				Is.Not.EqualTo(Formats.App));
		});
	}
}
