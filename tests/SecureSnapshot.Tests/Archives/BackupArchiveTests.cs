using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecureSnapshot.Archives;
using SecureSnapshot.Tests.TestSupport;

namespace SecureSnapshot.Tests.Archives;

[TestFixture]
public class BackupArchiveTests
{
	private RecoveryKey _key = null!;
	private string _work = null!;

	[SetUp]
	public void SetUp()
	{
		_key = RecoveryKey.Generate(Formats.App);
		_work = Path.Combine(Path.GetTempPath(), "securesnapshot-tests", Guid.NewGuid().ToString("N"));
	}

	[TearDown]
	public void TearDown()
	{
		_key.Dispose();
		if (Directory.Exists(_work))
		{
			Directory.Delete(_work, true);
		}
	}

	[Test]
	public async Task An_archive_restores_every_file_byte_for_byte()
	{
		var image = RandomNumberGenerator.GetBytes(300_000);
		var archive = await Write(new ArchiveWriteRequest
		{
			Manifest = new BackupManifest(),
			Files =
			[
				Sources.Of("db/main.db", "sqlite"), Sources.Of("profiles/main.json", "{}"),
				Sources.Of("icons/a.png", image)
			]
		});

		await using var content = await Open(archive);
		var target = Path.Combine(_work, "restored");
		await content.ExtractAsync(target);

		await Assert.MultipleAsync(async () =>
		{
			Assert.That(await File.ReadAllTextAsync(Path.Combine(target, "db", "main.db")), Is.EqualTo("sqlite"));
			Assert.That(await File.ReadAllTextAsync(Path.Combine(target, "profiles", "main.json")), Is.EqualTo("{}"));
			Assert.That(await File.ReadAllBytesAsync(Path.Combine(target, "icons", "a.png")), Is.EqualTo(image));
			Assert.That(content.ContentBytes, Is.EqualTo(6 + 2 + image.Length));
		});
	}

	[Test]
	public async Task The_application_fields_of_manifest_index_and_entries_come_back_unchanged()
	{
		var manifest = new BackupManifest { Properties = Json.Properties(("trigger", "Manual")) };
		var archive = await Write(new ArchiveWriteRequest
		{
			Manifest = manifest,
			Files =
			[
				new SnapshotSource("a.json", _ => ValueTask.FromResult<Stream>(new MemoryStream([1])))
				{
					Properties = Json.Properties(("component", "Profiles"))
				}
			],
			CompleteIndex = index => index.Properties = Json.Properties(("components", new[] { "Profiles" }))
		});

		await using var content = await Open(archive);
		var listed = await BackupArchive.ReadManifestAsync(new MemoryStream(archive));

		Assert.Multiple(() =>
		{
			Assert.That(content.Manifest.BackupId, Is.EqualTo(manifest.BackupId));
			Assert.That(content.Manifest.RecoveryKeyId, Is.EqualTo(_key.Id));
			Assert.That(content.Manifest.Properties!["trigger"].GetString(), Is.EqualTo("Manual"));
			Assert.That(listed!.Properties!["trigger"].GetString(), Is.EqualTo("Manual"));
			Assert.That(content.Index.Entries[0].Properties!["component"].GetString(), Is.EqualTo("Profiles"));
			Assert.That(content.Index.Properties!["components"][0].GetString(), Is.EqualTo("Profiles"));
		});
	}

	[Test]
	public async Task A_file_that_cannot_be_opened_is_listed_as_skipped_and_the_rest_is_backed_up()
	{
		var archive = await Write(new ArchiveWriteRequest
		{
			Manifest = new BackupManifest(),
			Files = [Sources.Of("a.json", "a"), Sources.Unreadable("locked.json")]
		});

		await using var content = await Open(archive);

		Assert.Multiple(() =>
		{
			Assert.That(content.Index.Entries.Select(entry => entry.Path), Is.EqualTo(new[] { "a.json" }));
			Assert.That(content.Index.Skipped.Single().Path, Is.EqualTo("locked.json"));
		});
	}

	[Test]
	public void A_required_file_that_cannot_be_opened_fails_the_backup()
	{
		Assert.ThrowsAsync<IOException>(() => Write(new ArchiveWriteRequest
		{
			Manifest = new BackupManifest(),
			Files = [Sources.Of("a.json", "a"), Sources.Unreadable("main.db", true)]
		}));
	}

	[Test]
	public void Two_files_with_one_path_are_refused_when_writing()
	{
		Assert.ThrowsAsync<ArgumentException>(() => Write(new ArchiveWriteRequest
		{
			Manifest = new BackupManifest(),
			Files = [Sources.Of("a.json", "a"), Sources.Of("a.json", "b")]
		}));
	}

	[Test]
	public async Task The_manifest_reads_without_a_key_and_anything_else_reads_as_no_archive()
	{
		var archive = await Write(new ArchiveWriteRequest { Manifest = new BackupManifest() });

		var manifest = await BackupArchive.ReadManifestAsync(new MemoryStream(archive));
		var notAnArchive = await BackupArchive.ReadManifestAsync(new MemoryStream("not a zip"u8.ToArray()));

		Assert.Multiple(() =>
		{
			Assert.That(manifest!.RecoveryKeyId, Is.EqualTo(_key.Id));
			Assert.That(notAnArchive, Is.Null);
		});
	}

	[Test]
	public async Task Another_key_is_refused_as_the_wrong_key_before_anything_is_decrypted()
	{
		var archive = await Write(new ArchiveWriteRequest { Manifest = new BackupManifest() });
		using var other = RecoveryKey.Generate(Formats.App);

		var error = Assert.ThrowsAsync<SecureSnapshotException>(()
			=> BackupArchive.VerifyAsync(new MemoryStream(archive), other));

		Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.WrongKey));
	}

	[Test]
	public async Task An_edited_manifest_fails_authentication_as_damage_not_as_a_wrong_key()
	{
		var archive = await Write(new ArchiveWriteRequest
		{
			Manifest = new BackupManifest { Properties = Json.Properties(("note", "original")) }
		});
		var edited = Zip.Rewrite(archive, "manifest.json", Replace("original", "replaced"));

		AssertFails(edited, SecureSnapshotError.Corrupt);
	}

	[TestCase("\"version\": 1", "\"version\": 0", TestName = "A lowered encryption version is refused")]
	[TestCase("\"version\": 1", "\"version\": 2", TestName = "A raised encryption version is refused")]
	[TestCase("AES-256-GCM-STREAM", "AES-128-GCM-STREAM", TestName = "Another cipher name is refused")]
	[TestCase("\"formatVersion\": 1", "\"formatVersion\": 2", TestName = "A newer format version is refused")]
	public async Task A_manifest_naming_another_format_or_encryption_is_refused_before_any_key_is_used(
		string original,
		string replacement)
	{
		var archive = await Write(new ArchiveWriteRequest { Manifest = new BackupManifest() });
		var edited = Zip.Rewrite(archive, "manifest.json", Replace(original, replacement));

		AssertFails(edited, SecureSnapshotError.Unsupported);
	}

	[Test]
	public async Task A_changed_payload_byte_is_refused()
	{
		var archive = await Write(new ArchiveWriteRequest
		{
			Manifest = new BackupManifest(),
			Files = [Sources.Of("a.bin", RandomNumberGenerator.GetBytes(10_000))]
		});
		var edited = Zip.Rewrite(archive,
			"payload.enc",
			payload =>
			{
				payload[^20] ^= 0x01;
				return payload;
			});

		AssertFails(edited, SecureSnapshotError.Corrupt);
	}

	[Test]
	public async Task A_payload_cut_short_is_refused()
	{
		var archive = await Write(new ArchiveWriteRequest
		{
			Manifest = new BackupManifest(),
			Files = [Sources.Of("a.bin", RandomNumberGenerator.GetBytes(3 << 20))]
		});
		var edited = Zip.Rewrite(archive, "payload.enc", payload => payload[..((1 << 20) + 200)]);

		AssertFails(edited, SecureSnapshotError.Corrupt);
	}

	[TestCase("../escape.txt")]
	[TestCase("/etc/escape.txt")]
	[TestCase("dir/../../escape.txt")]
	public void An_index_entry_that_could_leave_the_restore_directory_refuses_the_whole_archive(string path)
	{
		var archive = ForeignArchive.Build(_key,
			$$"""{"entries":[{"path":"{{path}}","size":1,"sha256":"{{ForeignArchive.Sha256([1])}}"}]}""",
			("files/" + path, [1]));

		var error = Assert.ThrowsAsync<SecureSnapshotException>(() => Open(archive));

		Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.UnsafePath));
	}

	[Test]
	public void Two_entries_with_one_path_refuse_the_whole_archive()
	{
		var hash = ForeignArchive.Sha256([1]);
		var archive = ForeignArchive.Build(_key,
			$$"""{"entries":[{"path":"a","size":1,"sha256":"{{hash}}"},{"path":"a","size":1,"sha256":"{{hash}}"}]}""",
			("files/a", [1]));

		var error = Assert.ThrowsAsync<SecureSnapshotException>(() => Open(archive));

		Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.UnsafePath));
	}

	[Test]
	public void An_entry_claiming_more_than_the_entry_limit_refuses_the_whole_archive()
	{
		var archive = ForeignArchive.Build(_key,
			"""{"entries":[{"path":"a","size":3000000000,"sha256":"00"}]}""",
			("files/a", [1]));

		var error = Assert.ThrowsAsync<SecureSnapshotException>(() => Open(archive));

		Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.TooLarge));
	}

	[TestCase(1, "the right hash", SecureSnapshotError.TooLarge, TestName = "Content longer than its size is refused")]
	[TestCase(3, "the right hash", SecureSnapshotError.Corrupt, TestName = "Content shorter than its size is refused")]
	[TestCase(2,
		"another hash",
		SecureSnapshotError.Corrupt,
		TestName = "Content that does not match its hash is refused")]
	public async Task Entry_content_that_differs_from_the_index_fails_the_extraction(
		int recordedSize,
		string hashCase,
		SecureSnapshotError expected)
	{
		byte[] content = [1, 2];
		var hash = hashCase == "the right hash" ? ForeignArchive.Sha256(content) : ForeignArchive.Sha256([9]);
		var archive = ForeignArchive.Build(_key,
			$$"""{"entries":[{"path":"a","size":{{recordedSize}},"sha256":"{{hash}}"}]}""",
			("files/a", content));
		await using var opened = await Open(archive);

		var error = Assert.ThrowsAsync<SecureSnapshotException>(()
			=> opened.ExtractAsync(Path.Combine(_work, "restored")));

		Assert.That(error.Error, Is.EqualTo(expected));
	}

	[Test]
	public async Task Extraction_refuses_a_directory_that_already_holds_something()
	{
		var archive = await Write(new ArchiveWriteRequest
		{
			Manifest = new BackupManifest(),
			Files = [Sources.Of("a.json", "a")]
		});
		var target = Path.Combine(_work, "occupied");
		Directory.CreateDirectory(target);
		await File.WriteAllTextAsync(Path.Combine(target, "existing"), "x");
		await using var content = await Open(archive);

		Assert.ThrowsAsync<IOException>(() => content.ExtractAsync(target));
	}

	[Test]
	public void Writing_refuses_more_content_than_an_archive_may_hold()
	{
		var limits = SnapshotLimits.Default with { MaxArchiveBytes = 1_000 };

		var error = Assert.ThrowsAsync<SecureSnapshotException>(() => Write(new ArchiveWriteRequest
		{
			Manifest = new BackupManifest(),
			Files = [Sources.Of("a", new byte[600]), Sources.Of("b", new byte[600])],
			Limits = limits
		}));

		Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.TooLarge));
	}

	private static Func<byte[], byte[]> Replace(string original, string replacement)
	{
		return bytes =>
		{
			var text = Encoding.UTF8.GetString(bytes);
			Assert.That(text, Does.Contain(original));

			return Encoding.UTF8.GetBytes(text.Replace(original, replacement));
		};
	}

	private void AssertFails(byte[] archive, SecureSnapshotError expected)
	{
		var verify = Assert.ThrowsAsync<SecureSnapshotException>(()
			=> BackupArchive.VerifyAsync(new MemoryStream(archive), _key));
		var open = Assert.ThrowsAsync<SecureSnapshotException>(() => Open(archive));

		Assert.Multiple(() =>
		{
			Assert.That(verify.Error, Is.EqualTo(expected));
			Assert.That(open.Error, Is.EqualTo(expected));
		});
	}

	private async Task<byte[]> Write(ArchiveWriteRequest request)
	{
		using var destination = new MemoryStream();
		await BackupArchive.WriteAsync(destination, request, _key);

		return destination.ToArray();
	}

	private Task<BackupContent> Open(byte[] archive)
	{
		return BackupArchive.OpenAsync(new MemoryStream(archive), _key, _work);
	}
}
