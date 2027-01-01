using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecureSnapshot.Storage;
using SecureSnapshot.Store;
using SecureSnapshot.Tests.TestSupport;

namespace SecureSnapshot.Tests.Store;

// More than one user of a storage: other instances, other formats, newer versions and overlapping calls.
[TestFixture]
public class SharedStorageTests
{
	private string _root = null!;
	private FaultyStorage _storage = null!;
	private SnapshotStore _store = null!;
	private RecoveryKey _key = null!;

	[SetUp]
	public void SetUp()
	{
		_root = Path.Combine(Path.GetTempPath(), "securesnapshot-tests", Guid.NewGuid().ToString("N"));
		_storage = new FaultyStorage(new LocalStorageProvider(Path.Combine(_root, "storage")));
		_store = new SnapshotStore(_storage, Formats.App, Path.Combine(_root, "work"));
		_key = RecoveryKey.Generate(Formats.App);
	}

	[TearDown]
	public void TearDown()
	{
		_store.Dispose();
		_key.Dispose();
		if (Directory.Exists(_root))
		{
			Directory.Delete(_root, true);
		}
	}

	// Another instance makes a whole snapshot at each write of the first one, with the same content and key.
	[Test]
	public async Task Snapshots_two_instances_make_at_once_both_restore([Range(0, 4)] int write)
	{
		using var other = new SnapshotStore(new LocalStorageProvider(Path.Combine(_root, "storage")),
			Formats.App,
			Path.Combine(_root, "other"));
		var files = new[] { Sources.Of("a.txt", "a"), Sources.Of("b.png", "b") };
		var remaining = write;
		StoredSnapshot? second = null;
		_storage.FailWrite = _ =>
		{
			if (remaining-- == 0)
			{
				second = Task.Run(() => Snapshot(other, [.. files, Sources.Of("same.bin", "b")])).Result;
			}

			return false;
		};

		var first = await Snapshot(_store, files);
		_storage.FailWrite = null;
		await _store.CollectGarbageAsync(_key);
		var later = await Snapshot(_store, files);

		Assert.Multiple(() =>
		{
			Assert.That(Read(first).Result, Is.EqualTo("a,b"));
			Assert.That(Read(second!).Result, Is.EqualTo("a,b,b"));
			Assert.That(Read(later).Result, Is.EqualTo("a,b"));
		});
	}

	[TestCase("OtherApp", ".other", null, 1)]
	[TestCase("OtherApp", ".other", "mine.other", 1)]
	[TestCase("OtherApp", ".other", "mine.other", 3_000_000)]
	[TestCase("TestApp", ".other", null, 1)]
	public async Task A_collection_never_touches_the_backups_of_another_format(
		string name,
		string extension,
		string? renamed,
		int indexBytes)
	{
		var format = SnapshotFormat.Create(name, extension);
		using var otherKey = RecoveryKey.Generate(format);
		using var other = new SnapshotStore(_storage, format, Path.Combine(_root, "other"));
		var request = new SnapshotRequest
		{
			Manifest = new BackupManifest(),
			Files = [Sources.Of("a.txt", "a")],
			CompleteIndex = index => index.Properties = new Dictionary<string, JsonElement>
			{
				["own"] = JsonSerializer.SerializeToElement(RandomNumberGenerator.GetBytes(indexBytes))
			}
		};
		await using var draft = await other.PrepareSnapshotAsync(request, otherKey);
		var storageId = (await draft.CommitAsync()).StorageId;
		if (renamed is not null)
		{
			var written = Path.Combine(_root, "storage", storageId);
			File.Move(written, Path.Combine(Path.GetDirectoryName(written)!, renamed));
			storageId = storageId[..(storageId.LastIndexOf('/') + 1)] + renamed;
		}

		var limits = SnapshotLimits.Default with { MaxContentIndexBytes = 1_000 };
		using var limited = new SnapshotStore(_storage,
			Formats.App,
			Path.Combine(_root, "limited"),
			new SnapshotStoreOptions { Limits = limits });

		var collected = await limited.CollectGarbageAsync(_key);

		Assert.Multiple(() =>
		{
			Assert.That(collected.RemovedStores, Is.Empty);
			Assert.That(other.VerifySnapshotAsync(storageId, otherKey).Result.IsIntact, Is.True);
		});
	}

	// An application that added a separate entry, next to an older build of itself on the same storage.
	[Test]
	public async Task A_collection_keeps_the_separate_entry_of_a_format_that_has_one()
	{
		var format = SnapshotFormat.Create(new SnapshotFormatOptions
		{
			Name = Formats.App.Name,
			SnapshotExtension = Formats.App.SnapshotExtension,
			SeparateEntry = new SeparateEntry("db.sqlite", "database")
		});
		RecoveryKey.TryParse(format, _key.Export(), out var sameKey, out _);
		using var disposed = sameKey;
		using var newer = new SnapshotStore(_storage, format, Path.Combine(_root, "other"));
		var snapshot = await Snapshot(newer, [Sources.Of("a.txt", "a"), Sources.Of("db.sqlite", "rows")], sameKey);

		await _store.CollectGarbageAsync(_key);

		Assert.That((await newer.VerifySnapshotAsync(snapshot.StorageId, sameKey!)).IsIntact, Is.True);
	}

	[Test]
	public async Task A_stray_file_beside_the_snapshots_does_not_keep_a_collection_from_working(
		[Values(20, 3_000_000)] int length)
	{
		var snapshot = await Snapshot(_store, [Sources.Of("a.txt", "a")]);
		var stray = Path.Combine(_root, "storage", Path.GetDirectoryName(snapshot.StorageId)!, ".DS_Store");
		await File.WriteAllBytesAsync(stray, new byte[length]);
		await _store.DeleteSnapshotAsync(snapshot.StorageId);
		var limits = SnapshotLimits.Default with { MaxContentIndexBytes = 1_000 };
		using var limited = new SnapshotStore(_storage,
			Formats.App,
			Path.Combine(_root, "other"),
			new SnapshotStoreOptions { Limits = limits });

		var collected = await limited.CollectGarbageAsync(_key);

		Assert.That(collected.RemovedStores, Is.EqualTo(new[] { snapshot.StoreId }));
	}

	// A newer version may give any property of the manifest another shape. Only the version is certain.
	[TestCase("""{"formatVersion":2,"recoveryKeyId":"KEY"}""")]
	[TestCase("""{"formatVersion":2,"recoveryKeyId":{"new":"shape"}}""")]
	[TestCase("""{"createdAt":{"new":"shape"},"formatVersion":2}""")]
	[TestCase("""{"formatVersion":1,"encryption":{"version":2,"cipher":["a","b"]}}""")]
	[TestCase("""{"formatVersion":2,"a":DEEP}""")]
	public async Task A_snapshot_of_a_newer_version_is_refused_and_survives_a_collection(string manifest)
	{
		await Snapshot(_store, [Sources.Of("a.txt", "a")]);
		var newer = await Snapshot(_store, [Sources.Of("b.txt", "b")]);
		var path = Path.Combine(_root, "storage", newer.StorageId);
		await File.WriteAllBytesAsync(path,
			Zip.Create([
				("manifest.json", Encoding.UTF8.GetBytes(manifest.Replace("KEY", _key.Id)
					.Replace("DEEP", new string('[', 500) + new string(']', 500)))),
				("payload.enc", new byte[200])
			]));

		var collected = await _store.CollectGarbageAsync(_key);
		var error = Assert.ThrowsAsync<SecureSnapshotException>(() => _store.OpenSnapshotAsync(newer.StorageId, _key));

		Assert.Multiple(() =>
		{
			Assert.That(File.Exists(path), Is.True);
			Assert.That(collected.RemovedObjects, Is.Zero);
			Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.Unsupported));
		});
	}

	// Whoever can write one file to the storage must not stop every backup in it.
	[TestCase("""{"\ud800":1}""")]
	[TestCase("""{"formatVersion":1,"createdAt":5}""")]
	[TestCase("LARGE")]
	public async Task A_planted_manifest_blocks_at_most_the_collection(string manifest)
	{
		var snapshot = await Snapshot(_store, [Sources.Of("a.txt", "a")]);
		var planted = Path.Combine(_root,
			"storage",
			Path.GetDirectoryName(snapshot.StorageId)!,
			"planted" + Formats.App.SnapshotExtension);
		var json = Encoding.UTF8.GetBytes(manifest.Replace("LARGE", new string(' ', 300_000)));
		await File.WriteAllBytesAsync(planted, Zip.Create([("manifest.json", json), ("payload.enc", new byte[200])]));

		var collected = await _store.CollectGarbageAsync(_key);
		await Snapshot(_store, [Sources.Of("a.txt", "a")]);
		var listed = await _store.ListSnapshotsAsync();

		Assert.Multiple(() =>
		{
			Assert.That(collected.RemovedObjects, Is.Zero);
			Assert.That(listed, Has.Count.EqualTo(3));
			Assert.That(listed.Count(item => item.Manifest is null), Is.EqualTo(1));
			Assert.That(Read(snapshot).Result, Is.EqualTo("a"));
		});
	}

	[Test]
	public async Task Content_deleted_while_a_snapshot_is_open_fails_as_missing()
	{
		var snapshot = await Snapshot(_store, [Sources.Of("a.txt", "a")]);
		await using var content = await _store.OpenSnapshotAsync(snapshot.StorageId, _key);
		await _store.DeleteSnapshotAsync(snapshot.StorageId);
		await _store.CollectGarbageAsync(_key);

		var error = Assert.ThrowsAsync<SecureSnapshotException>(() => content.ExtractAsync(Path.Combine(_root, "out")));

		Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.Corrupt));
	}

	[Test]
	public async Task Overlapping_calls_on_one_store_leave_only_whole_snapshots()
	{
		await Parallel.ForEachAsync(Enumerable.Range(0, 40),
			new ParallelOptions { MaxDegreeOfParallelism = 8 },
			async (i, token) =>
			{
				var snapshot = await Snapshot(_store,
					[Sources.Of("shared.txt", "shared"), Sources.Of("own.txt", $"{i % 5}")]);
				Assert.That((await _store.VerifySnapshotAsync(snapshot.StorageId, _key, null, token)).IsIntact,
					Is.True);
				if (i % 2 == 0)
				{
					await _store.DeleteSnapshotAsync(snapshot.StorageId, token);
				}

				await _store.CollectGarbageAsync(_key, token);
			});

		var left = await _store.ListSnapshotsAsync();
		Assert.That(left, Has.Count.EqualTo(20));
		foreach (var snapshot in left)
		{
			Assert.That((await _store.VerifySnapshotAsync(snapshot.StorageId, _key)).IsIntact, Is.True);
		}
	}

	[Test]
	public async Task A_call_cancelled_before_it_starts_changes_nothing_and_frees_the_store()
	{
		var snapshot = await Snapshot(_store, [Sources.Of("a.txt", "a")]);
		var cancelled = new CancellationToken(true);

		Assert.Multiple(() =>
		{
			Assert.CatchAsync<OperationCanceledException>(() => _store.ListSnapshotsAsync(cancelled));
			Assert.CatchAsync<OperationCanceledException>(() => _store.PrepareSnapshotAsync(
				new SnapshotRequest { Manifest = new BackupManifest() },
				_key,
				null,
				cancelled));
			Assert.CatchAsync<OperationCanceledException>(()
				=> _store.OpenSnapshotAsync(snapshot.StorageId, _key, cancelled));
			Assert.CatchAsync<OperationCanceledException>(()
				=> _store.VerifySnapshotAsync(snapshot.StorageId, _key, null, cancelled));
			Assert.CatchAsync<OperationCanceledException>(()
				=> _store.DeleteSnapshotAsync(snapshot.StorageId, cancelled));
			Assert.CatchAsync<OperationCanceledException>(() => _store.ApplyRetentionAsync(0, null, cancelled));
			Assert.CatchAsync<OperationCanceledException>(() => _store.CollectGarbageAsync(_key, cancelled));
		});

		Assert.That(await Read(snapshot).WaitAsync(TimeSpan.FromSeconds(10)), Is.EqualTo("a"));
	}

	[Test]
	public async Task An_object_the_storage_did_not_keep_whole_fails_the_snapshot_that_wrote_it()
	{
		_storage.CutRead = id => id.Contains("/objects/");

		Assert.CatchAsync<SecureSnapshotException>(() => Snapshot(_store, [Sources.Of("a.txt", "a")]));

		_storage.CutRead = null;
		Assert.That(await _store.ListSnapshotsAsync(), Is.Empty);
	}

	[Test]
	public async Task Retention_goes_by_the_instant_and_ignores_what_it_cannot_read()
	{
		var older = await Snapshot(_store, [Sources.Of("a.txt", "older")], createdAt: "2026-03-01T12:00:00+05:00");
		var newer = await Snapshot(_store, [Sources.Of("a.txt", "newer")], createdAt: "2026-03-01T10:00:00+00:00");
		var damaged = await Snapshot(_store, [Sources.Of("a.txt", "damaged")], createdAt: "2030-01-01T00:00:00+00:00");
		await File.WriteAllBytesAsync(Path.Combine(_root, "storage", damaged.StorageId), new byte[500]);

		var deleted = await _store.ApplyRetentionAsync(1);

		Assert.Multiple(() =>
		{
			Assert.That(deleted.Select(snapshot => snapshot.StorageId), Is.EqualTo(new[] { older.StorageId }));
			Assert.That(Read(newer).Result, Is.EqualTo("newer"));
			Assert.That(File.Exists(Path.Combine(_root, "storage", damaged.StorageId)), Is.True);
		});
	}

	private async Task<StoredSnapshot> Snapshot(
		SnapshotStore store,
		IReadOnlyList<SnapshotSource> files,
		RecoveryKey? key = null,
		string? createdAt = null)
	{
		var manifest = createdAt is null
			? new BackupManifest()
			: new BackupManifest
			{
				CreatedAt = DateTimeOffset.Parse(createdAt, CultureInfo.InvariantCulture)
			};
		await using var draft
			= await store.PrepareSnapshotAsync(new SnapshotRequest { Manifest = manifest, Files = files }, key ?? _key);

		return await draft.CommitAsync();
	}

	private async Task<string> Read(StoredSnapshot snapshot)
	{
		await using var content = await _store.OpenSnapshotAsync(snapshot.StorageId, _key);
		var read = new List<string>();
		foreach (var entry in content.Index.Entries)
		{
			await using var stream = await content.OpenEntryAsync(entry);
			read.Add(Encoding.UTF8.GetString(await Sources.ReadAll(stream)));
		}

		return string.Join(',', read);
	}
}
