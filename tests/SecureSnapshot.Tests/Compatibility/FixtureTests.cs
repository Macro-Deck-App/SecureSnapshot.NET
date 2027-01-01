using System.Text;
using System.Text.Json;
using SecureSnapshot.Archives;
using SecureSnapshot.Storage;
using SecureSnapshot.Store;
using SecureSnapshot.Tests.TestSupport;

namespace SecureSnapshot.Tests.Compatibility;

// Written by an earlier version of the library with the key 00 01 .. 1f: one format derived from its name,
// one with every constant chosen. They must keep reading unchanged; never regenerate them.
[TestFixture("Derived")]
[TestFixture("Customized")]
public class FixtureTests
{
	private const string SeparatePath = "db/database.db";

	private static readonly byte[] _keyBytes = [.. Enumerable.Range(0, 32).Select(value => (byte)value)];

	private readonly string _fixtures;
	private readonly SnapshotFormat _format;
	private readonly bool _hasSeparateEntry;

	private string _work = null!;

	public FixtureTests(string name)
	{
		_fixtures = Path.Combine(TestContext.CurrentContext.TestDirectory, "Fixtures", name);
		_hasSeparateEntry = name == "Customized";
		_format = _hasSeparateEntry
			? SnapshotFormat.Create(new SnapshotFormatOptions
			{
				Name = "LegacyApp",
				SnapshotExtension = ".legacySnapshot",
				StreamMagic = "LGCY",
				KeyTextPrefix = "OLDAPP2",
				SeparateEntry = new SeparateEntry(SeparatePath, "database")
			})
			: SnapshotFormat.Create("SampleApp", ".snapshot");
	}

	[SetUp]
	public void SetUp()
	{
		_work = Path.Combine(Path.GetTempPath(), "securesnapshot-tests", Guid.NewGuid().ToString("N"));
	}

	[TearDown]
	public void TearDown()
	{
		if (Directory.Exists(_work))
		{
			Directory.Delete(_work, true);
		}
	}

	[Test]
	public void The_recovery_key_id_and_export_are_unchanged()
	{
		using var vectors = JsonDocument.Parse(File.ReadAllText(Path.Combine(_fixtures, "recovery-key.json")));
		var id = vectors.RootElement.GetProperty("recoveryKeyId").GetString();
		var export = vectors.RootElement.GetProperty("export").GetString();
		using var key = RecoveryKey.FromBytes(_format, _keyBytes);

		Assert.Multiple(() =>
		{
			Assert.That(key.Id, Is.EqualTo(id));
			Assert.That(key.Export(), Is.EqualTo(export));
			Assert.That(RecoveryKey.IdOf(_format, export), Is.EqualTo(id));
		});
	}

	[Test]
	public async Task The_archive_restores_byte_for_byte_with_its_fields_kept()
	{
		using var key = RecoveryKey.FromBytes(_format, _keyBytes);
		await using var archive = File.OpenRead(Path.Combine(_fixtures, "archive.bin"));

		await using var content = await BackupArchive.OpenAsync(archive, key, _work);
		var target = Path.Combine(_work, "restored");
		await content.ExtractAsync(target);
		var restored = Directory.GetFiles(target, "*", SearchOption.AllDirectories)
			.ToDictionary(file => Path.GetRelativePath(target, file).Replace('\\', '/'), File.ReadAllBytes);

		Assert.Multiple(() =>
		{
			Assert.That(restored, Is.EquivalentTo(Files(3, 1, false)));
			Assert.That(content.Manifest.BackupId, Is.EqualTo(Guid.Parse("11111111-1111-1111-1111-111111111111")));
			Assert.That(content.Manifest.Properties!["appVersion"].GetString(), Is.EqualTo("1.2.3"));
			Assert.That(content.Index.Properties!["components"][0].GetString(), Is.EqualTo("profiles"));
			Assert.That(content.Index.Skipped.Single().Path, Is.EqualTo("locked.bin"));
			Assert.That(Entry(content, "profiles/main.json").Properties!["component"].GetString(),
				Is.EqualTo("profiles"));
			if (_hasSeparateEntry)
			{
				Assert.That(Entry(content, SeparatePath).Properties!["schemaVersion"].GetString(), Is.EqualTo("42"));
			}
		});
	}

	[Test]
	public async Task Both_snapshots_of_the_store_restore_and_verify()
	{
		using var store = OpenStoreCopy();
		using var key = RecoveryKey.FromBytes(_format, _keyBytes);

		var snapshots = (await store.ListSnapshotsAsync()).OrderBy(snapshot => snapshot.StorageId).ToList();
		var first = await ReadAll(store, snapshots[0], key);
		var second = await ReadAll(store, snapshots[1], key);
		var verified = await store.VerifySnapshotAsync(snapshots[1].StorageId, key);

		Assert.Multiple(() =>
		{
			Assert.That(first, Is.EquivalentTo(Files(3, 1, false)));
			Assert.That(second, Is.EquivalentTo(Files(4, 2, true)));
			Assert.That(verified.IsIntact, Is.True);
		});
	}

	[Test]
	public async Task A_new_snapshot_reuses_the_store_and_its_content_and_keeps_the_layout()
	{
		using var store = OpenStoreCopy();
		using var key = RecoveryKey.FromBytes(_format, _keyBytes);
		var existing = (await store.ListSnapshotsAsync())[0].StoreId;
		var files = Files(4, 2, true);

		await using var draft = await store.PrepareSnapshotAsync(new SnapshotRequest
			{
				Manifest = new BackupManifest(),
				Files = [.. files.Select(file => Sources.Of(file.Key, file.Value))]
			},
			key);
		var newBytes = draft.NewBytes;
		var added = await draft.CommitAsync();
		var collected = await store.CollectGarbageAsync(key);
		var restored = await ReadAll(store, added, key);

		Assert.Multiple(() =>
		{
			Assert.That(newBytes, Is.Zero);
			Assert.That(added.StoreId, Is.EqualTo(existing));
			Assert.That(collected.RemovedObjects, Is.Zero);
			Assert.That(collected.SkippedStores, Is.Empty);
			Assert.That(restored, Is.EquivalentTo(files));
		});
	}

	[Test]
	public async Task A_new_archive_has_the_entry_names_and_index_properties_of_the_old_one()
	{
		using var key = RecoveryKey.FromBytes(_format, _keyBytes);
		using var written = new MemoryStream();
		await BackupArchive.WriteAsync(written,
			new ArchiveWriteRequest
			{
				Manifest = new BackupManifest(),
				Files = [.. Files(3, 1, false).Select(file => Sources.Of(file.Key, file.Value))]
			},
			key);

		var old = Payload(await File.ReadAllBytesAsync(Path.Combine(_fixtures, "archive.bin")));
		var current = Payload(written.ToArray());

		Assert.Multiple(() =>
		{
			Assert.That(Zip.Names(current), Is.EquivalentTo(Zip.Names(old)));
			Assert.That(SeparatePathInIndex(current), Is.EqualTo(SeparatePathInIndex(old)));
			Assert.That(SeparatePathInIndex(current), Is.EqualTo(_hasSeparateEntry ? SeparatePath : null));
		});
	}

	private byte[] Payload(byte[] archive)
	{
		return SpecStream.Decrypt(_keyBytes,
			Zip.Read(archive, "manifest.json"),
			Zip.Read(archive, "payload.enc"),
			_format.Name,
			_hasSeparateEntry ? "LGCY" : "SAMP");
	}

	private static string? SeparatePathInIndex(byte[] payload)
	{
		using var index = JsonDocument.Parse(Zip.Read(payload, "content.json"));

		return index.RootElement.TryGetProperty("database", out var entry) && entry.ValueKind == JsonValueKind.Object
			? entry.GetProperty("path").GetString()
			: null;
	}

	private static ContentEntry Entry(BackupContent content, string path)
	{
		return content.Index.Entries.Single(entry => entry.Path == path);
	}

	private SnapshotStore OpenStoreCopy()
	{
		var storage = Path.Combine(_work, "storage");
		var source = Path.Combine(_fixtures, "store");
		foreach (var file in Directory.GetFiles(source, "*", SearchOption.AllDirectories))
		{
			var target = Path.Combine(storage, "store", Path.GetRelativePath(source, file));
			Directory.CreateDirectory(Path.GetDirectoryName(target)!);
			File.Copy(file, target);
		}

		return new SnapshotStore(new LocalStorageProvider(storage), _format, Path.Combine(_work, "work"));
	}

	private static async Task<Dictionary<string, byte[]>> ReadAll(
		SnapshotStore store,
		StoredSnapshot snapshot,
		RecoveryKey key)
	{
		await using var content = await store.OpenSnapshotAsync(snapshot.StorageId, key);
		var files = new Dictionary<string, byte[]>(StringComparer.Ordinal);
		foreach (var entry in content.Index.Entries)
		{
			await using var stream = await content.OpenEntryAsync(entry);
			files[entry.Path] = await Sources.ReadAll(stream);
		}

		return files;
	}

	// The deterministic content the fixtures were made from.
	private Dictionary<string, byte[]> Files(int rows, int separateSeed, bool withCopy)
	{
		var files = new Dictionary<string, byte[]>(StringComparer.Ordinal)
		{
			["profiles/main.json"] = Encoding.UTF8.GetBytes($$"""{"rows":{{rows}}}"""),
			["icons/a.png"] = Pattern(12_000, 7),
			["empty.txt"] = []
		};
		if (_hasSeparateEntry)
		{
			files[SeparatePath] = Pattern(9_000, separateSeed);
		}

		if (withCopy)
		{
			files["copy/a.png"] = Pattern(12_000, 7);
		}

		return files;
	}

	private static byte[] Pattern(int length, int seed)
	{
		var bytes = new byte[length];
		var state = (uint)seed * 2654435761u;
		for (var i = 0; i < length; i++)
		{
			state = state * 1664525u + 1013904223u;
			bytes[i] = (byte)(state >> 24);
		}

		return bytes;
	}
}
