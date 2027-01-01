using System.Text;
using SecureSnapshot.Storage;
using SecureSnapshot.Store;
using SecureSnapshot.Tests.TestSupport;

namespace SecureSnapshot.Tests.Store;

// The process dies at every single change to the storage. Whatever it leaves behind, every listed snapshot
// has to restore and the store has to go on working.
[TestFixture]
public class StoreCrashTests
{
	private string _root = null!;
	private RecoveryKey _key = null!;

	[SetUp]
	public void SetUp()
	{
		_root = Path.Combine(Path.GetTempPath(), "securesnapshot-tests", Guid.NewGuid().ToString("N"));
		_key = RecoveryKey.Generate(Formats.App);
	}

	[TearDown]
	public void TearDown()
	{
		_key.Dispose();
		if (Directory.Exists(_root))
		{
			Directory.Delete(_root, true);
		}
	}

	// A new store: both documents, three objects, the snapshot. An existing one: two objects, the snapshot.
	[TestCase(false, 6)]
	[TestCase(true, 3)]
	public async Task A_process_killed_at_any_write_of_a_snapshot_loses_only_that_snapshot(bool hasEarlier, int writes)
	{
		await ForEveryChange(writes,
			[CrashMoment.Before, CrashMoment.Midway, CrashMoment.After],
			async (root, change, moment) =>
			{
				var earlier = hasEarlier ? await Snapshot(root, ("a.txt", "shared"), ("old.txt", "old")) : null;

				Assert.That(await CrashProcess.Run(root, _key, CrashProcess.Snapshot, change, moment), Is.True);

				var isWritten = change == writes - 1 && moment == CrashMoment.After;
				var listed = await AssertEveryListedSnapshotRestores(root);
				Assert.That(listed, Is.EqualTo((hasEarlier ? 1 : 0) + (isWritten ? 1 : 0)));
				if (earlier is not null)
				{
					Assert.That(await Read(root, earlier), Is.EqualTo("shared,old"));
				}
			});
	}

	[Test]
	public async Task A_process_killed_at_any_delete_of_a_collection_loses_nothing_a_snapshot_needs()
	{
		// Three objects only the deleted snapshot had.
		await ForEveryChange(3,
			[CrashMoment.Before, CrashMoment.After],
			async (root, change, moment) =>
			{
				var kept = await Snapshot(root, ("a.txt", "shared"), ("b.txt", "kept"));
				var deleted = await Snapshot(root, ("a.txt", "shared"), ("1", "1"), ("2", "2"), ("3", "3"));
				using (var store = Store(root))
				{
					await store.DeleteSnapshotAsync(deleted.StorageId);
				}

				Assert.That(await CrashProcess.Run(root, _key, CrashProcess.Collect, change, moment), Is.True);

				Assert.That(await AssertEveryListedSnapshotRestores(root), Is.EqualTo(1));
				Assert.That(await Read(root, kept), Is.EqualTo("shared,kept"));
				Assert.That(Directory.GetFiles(Path.Combine(root, "storage/store", $"{kept.StoreId:N}", "objects")),
					Has.Length.EqualTo(2));
			});
	}

	[Test]
	public async Task An_operation_that_gets_past_every_change_completes()
	{
		await Snapshot(_root, ("a.txt", "shared"));

		Assert.Multiple(() =>
		{
			Assert.That(CrashProcess.Run(_root, _key, CrashProcess.Snapshot, 3, CrashMoment.Before).Result, Is.False);
			Assert.That(AssertEveryListedSnapshotRestores(_root).Result, Is.EqualTo(2));
		});
	}

	private Task ForEveryChange(int changes, CrashMoment[] moments, Func<string, int, CrashMoment, Task> run)
	{
		var crashes = Enumerable.Range(0, changes).SelectMany(change => moments.Select(moment => (change, moment)));

		return Parallel.ForEachAsync(crashes,
			new ParallelOptions { MaxDegreeOfParallelism = 4 },
			async (crash, _) => await run(Path.Combine(_root, $"{crash.change}-{crash.moment}"),
				crash.change,
				crash.moment));
	}

	// What an application does after a restart: clean up, look, back up again and collect.
	private async Task<int> AssertEveryListedSnapshotRestores(string root)
	{
		new LocalStorageProvider(Path.Combine(root, "storage")).RemoveIncompleteWrites();
		using var store = Store(root);
		var listed = await store.ListSnapshotsAsync();
		await Snapshot(root, ("a.txt", "shared"), ("b.txt", "new b"));
		var collected = await store.CollectGarbageAsync(_key);

		Assert.That(collected.SkippedStores, Is.Empty);
		foreach (var snapshot in await store.ListSnapshotsAsync())
		{
			var verified = await store.VerifySnapshotAsync(snapshot.StorageId, _key);
			Assert.That(verified.IsIntact, Is.True, snapshot.StorageId);
			if (!listed.Any(before => before.StorageId == snapshot.StorageId))
			{
				await store.DeleteSnapshotAsync(snapshot.StorageId);
			}
		}

		await store.CollectGarbageAsync(_key);

		return listed.Count;
	}

	private async Task<StoredSnapshot> Snapshot(string root, params (string Path, string Content)[] files)
	{
		using var store = Store(root);
		var request = new SnapshotRequest
		{
			Manifest = new BackupManifest(),
			Files = [.. files.Select(file => Sources.Of(file.Path, file.Content))]
		};
		await using var draft = await store.PrepareSnapshotAsync(request, _key);

		return await draft.CommitAsync();
	}

	private async Task<string> Read(string root, StoredSnapshot snapshot)
	{
		using var store = Store(root);
		await using var content = await store.OpenSnapshotAsync(snapshot.StorageId, _key);
		var read = new List<string>();
		foreach (var entry in content.Index.Entries)
		{
			await using var stream = await content.OpenEntryAsync(entry);
			read.Add(Encoding.UTF8.GetString(await Sources.ReadAll(stream)));
		}

		return string.Join(',', read);
	}

	private static SnapshotStore Store(string root)
	{
		return new SnapshotStore(new LocalStorageProvider(Path.Combine(root, "storage")),
			Formats.App,
			Path.Combine(root, "work"));
	}
}
