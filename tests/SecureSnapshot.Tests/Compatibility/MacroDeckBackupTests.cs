using System.Security.Cryptography;
using System.Text.Json;
using SecureSnapshot.Archives;
using SecureSnapshot.Storage;
using SecureSnapshot.Store;
using SecureSnapshot.Tests.TestSupport;

namespace SecureSnapshot.Tests.Compatibility;

// Written by the backup code of Macro Deck at commit bc995e765 on a throwaway installation; never regenerate them.
// The hashes are of the files on its disk, and for the database the one Macro Deck recorded in the backup.
[TestFixture]
public class MacroDeckBackupTests
{
	private const string DatabasePath = "db/database.db";

	private static readonly SnapshotFormat _format = SnapshotFormat.Create(new SnapshotFormatOptions
	{
		Name = "MacroDeck",
		SnapshotExtension = ".macroDeckSnapshot",
		StreamMagic = "MDBK",
		KeyTextPrefix = "MDBK1",
		SeparateEntry = new SeparateEntry(DatabasePath, "database")
	});

	private static readonly string _fixtures
		= Path.Combine(TestContext.CurrentContext.TestDirectory, "Fixtures", "MacroDeck");

	private string _work = null!;
	private RecoveryKey _key = null!;
	private List<(Guid BackupId, Dictionary<string, string> Files)> _expected = null!;

	[SetUp]
	public void SetUp()
	{
		_work = Path.Combine(Path.GetTempPath(), "securesnapshot-tests", Guid.NewGuid().ToString("N"));
		using var expected = JsonDocument.Parse(File.ReadAllText(Path.Combine(_fixtures, "expected.json")));
		var text = expected.RootElement.GetProperty("recoveryKey").GetString();
		Assert.That(RecoveryKey.TryParse(_format, text, out var key, out _), Is.True);
		_key = key!;
		_expected =
		[
			.. expected.RootElement.GetProperty("snapshots")
				.EnumerateArray()
				.Select(snapshot => (snapshot.GetProperty("backupId").GetGuid(),
					snapshot.GetProperty("files").Deserialize<Dictionary<string, string>>()!))
		];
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
	public async Task An_exported_backup_restores_every_file_to_the_disk()
	{
		await using var archive = File.OpenRead(Path.Combine(_fixtures, "archive.macroDeckBackup"));

		await using var content = await BackupArchive.OpenAsync(archive, _key, _work);
		var target = Path.Combine(_work, "restored");
		await content.ExtractAsync(target);

		Assert.Multiple(() =>
		{
			Assert.That(HashesOf(target), Is.EquivalentTo(_expected[1].Files));
			Assert.That(content.Manifest.BackupId, Is.EqualTo(_expected[1].BackupId));
			Assert.That(content.Manifest.Properties!["note"].GetString(), Is.EqualTo("second"));
			Assert.That(content.Index.Entries.Single(entry => entry.Path == DatabasePath)
					.Properties!["schemaVersion"]
					.GetString(),
				Is.EqualTo("20261207113431_AddDeviceIcon"));
		});
	}

	[Test]
	public async Task Every_snapshot_of_the_backup_folder_restores_and_verifies()
	{
		using var store = OpenStoreCopy();

		var snapshots = await store.ListSnapshotsAsync();

		Assert.That(snapshots.Select(snapshot => snapshot.Manifest!.BackupId),
			Is.EquivalentTo(_expected.Select(snapshot => snapshot.BackupId)));
		foreach (var snapshot in snapshots)
		{
			await ExpectRestores(store, snapshot, FilesOf(snapshot));
		}
	}

	[Test]
	public async Task Backing_up_the_restored_files_goes_on_in_the_same_store_without_storing_them_again()
	{
		using var store = OpenStoreCopy();
		var existing = (await store.ListSnapshotsAsync()).OrderBy(snapshot => snapshot.StorageId).ToList();
		var data = Path.Combine(_work, "data");
		await using (var latest = await store.OpenSnapshotAsync(existing[1].StorageId, _key))
		{
			await latest.ExtractAsync(data);
		}

		var unchanged = await BackUp(store, data);
		FileTree.Write(data, "data/scripts/new.json", [1, 2, 3]);
		var changed = await BackUp(store, data);
		await store.DeleteSnapshotAsync(existing[0].StorageId);
		var collected = await store.CollectGarbageAsync(_key);

		Assert.Multiple(() =>
		{
			Assert.That(unchanged.NewBytes, Is.Zero);
			Assert.That(changed.NewBytes, Is.EqualTo(3));
			Assert.That(changed.Snapshot.StoreId, Is.EqualTo(existing[0].StoreId));
			Assert.That(collected.SkippedStores, Is.Empty);
			// Only the old small.png and the deleted SVG belong to no other snapshot.
			Assert.That(collected.RemovedObjects, Is.EqualTo(2));
		});
		await ExpectRestores(store, existing[1], _expected[1].Files);
		await ExpectRestores(store, unchanged.Snapshot, _expected[1].Files);
		await ExpectRestores(store, changed.Snapshot, HashesOf(data));
	}

	private async Task<(StoredSnapshot Snapshot, long NewBytes)> BackUp(SnapshotStore store, string data)
	{
		await using var draft = await store.PrepareSnapshotAsync(
			new SnapshotRequest { Manifest = new BackupManifest(), Files = FileTree.Sources(data) },
			_key);
		var newBytes = draft.NewBytes;

		return (await draft.CommitAsync(), newBytes);
	}

	private async Task ExpectRestores(
		SnapshotStore store,
		StoredSnapshot snapshot,
		Dictionary<string, string> files)
	{
		var target = Path.Combine(_work, "restored", Guid.NewGuid().ToString("N"));
		await using var content = await store.OpenSnapshotAsync(snapshot.StorageId, _key);
		await content.ExtractAsync(target);
		var verified = await store.VerifySnapshotAsync(snapshot.StorageId, _key);

		Assert.Multiple(() =>
		{
			Assert.That(HashesOf(target), Is.EquivalentTo(files), snapshot.StorageId);
			Assert.That(verified.IsIntact, Is.True, snapshot.StorageId);
		});
	}

	private Dictionary<string, string> FilesOf(StoredSnapshot snapshot)
	{
		return _expected.Single(expected => expected.BackupId == snapshot.Manifest!.BackupId).Files;
	}

	private SnapshotStore OpenStoreCopy()
	{
		var storage = Path.Combine(_work, "backups");
		FileTree.Copy(Path.Combine(_fixtures, "store"), Path.Combine(storage, "store"));

		return new SnapshotStore(new LocalStorageProvider(storage), _format, Path.Combine(_work, "work"));
	}

	private static Dictionary<string, string> HashesOf(string directory)
	{
		return FileTree.Read(directory)
			.ToDictionary(file => file.Key, file => Convert.ToHexStringLower(SHA256.HashData(file.Value)));
	}
}
