using System.Security.Cryptography;
using System.Text;
using SecureSnapshot.Storage;
using SecureSnapshot.Store;
using SecureSnapshot.Tests.TestSupport;

namespace SecureSnapshot.Tests.Store;

[TestFixture]
public class StoreEdgeCaseTests
{
	private const int Segment = 1 << 20;

	private string _root = null!;
	private FaultyStorage _storage = null!;
	private SnapshotStore _store = null!;
	private RecoveryKey _key = null!;

	[SetUp]
	public void SetUp()
	{
		_root = Path.Combine(Path.GetTempPath(), "securesnapshot-tests", Guid.NewGuid().ToString("N"));
		_storage = new FaultyStorage(new LocalStorageProvider(StorageRoot));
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

	private string StorageRoot => Path.Combine(_root, "storage");

	[Test]
	public async Task A_snapshot_without_any_file_opens_and_keeps_its_store()
	{
		var snapshot = await Snapshot();
		var collected = await _store.CollectGarbageAsync(_key);

		Assert.Multiple(() =>
		{
			Assert.That(collected.RemovedStores, Is.Empty);
			Assert.That(ReadAll(snapshot).Result, Is.Empty);
		});
	}

	// The object holds one marker byte more than the content, so both sides of every segment edge are covered.
	[Test]
	public async Task Content_of_any_length_around_a_segment_edge_comes_back(
		[Values(0, 1, Segment - 2, Segment - 1, Segment, Segment + 1, 2 * Segment - 1)]
		int length,
		[Values("raw.png", "deflated.bin")] string path)
	{
		var content = RandomNumberGenerator.GetBytes(length);

		var snapshot = await Snapshot(Sources.Of(path, content));

		Assert.That((await ReadAll(snapshot))[path], Is.EqualTo(content));
	}

	[Test]
	public async Task A_source_that_changes_between_scan_and_commit_is_stored_as_it_reads_then(
		[Values("", "x", "the same length!", "much longer than what was there when it was scanned")]
		string later)
	{
		await Snapshot(Sources.Of("already-stored.txt", "x"));
		var current = "what was scanned";
		var request = Request(new SnapshotSource("a.txt", _ => Stream(current)),
			new SnapshotSource("copy.txt", _ => Stream(current)),
			Sources.Of("b.txt", "b"));

		await using var draft = await _store.PrepareSnapshotAsync(request, _key);
		current = later;
		var snapshot = await draft.CommitAsync();
		var restored = await ReadAll(snapshot);
		var verified = await _store.VerifySnapshotAsync(snapshot.StorageId, _key);

		Assert.Multiple(() =>
		{
			Assert.That(Encoding.UTF8.GetString(restored["a.txt"]), Is.EqualTo(later));
			Assert.That(Encoding.UTF8.GetString(restored["b.txt"]), Is.EqualTo("b"));
			Assert.That(verified.IsIntact, Is.True);
		});
	}

	[Test]
	public async Task A_source_that_vanishes_between_scan_and_commit_is_skipped_unless_it_is_required(
		[Values] bool isRequired)
	{
		var exists = true;
		var request = Request(Sources.Of("b.txt", "b"),
			new SnapshotSource("a.txt", _ => exists ? Stream("a") : throw new FileNotFoundException())
			{
				IsRequired = isRequired
			});

		var draft = await _store.PrepareSnapshotAsync(request, _key);
		exists = false;

		if (isRequired)
		{
			Assert.ThrowsAsync<FileNotFoundException>(() => draft.CommitAsync());
			Assert.That(await _store.ListSnapshotsAsync(), Is.Empty);
			return;
		}

		var snapshot = await draft.CommitAsync();
		await using var content = await _store.OpenSnapshotAsync(snapshot.StorageId, _key);
		Assert.Multiple(() =>
		{
			Assert.That(content.Index.Entries.Select(entry => entry.Path), Is.EqualTo(new[] { "b.txt" }));
			Assert.That(content.Index.Skipped.Single().Path, Is.EqualTo("a.txt"));
		});
	}

	[Test]
	public async Task A_source_that_fails_while_it_is_read_fails_the_snapshot_and_frees_the_store()
	{
		var failing = new SnapshotSource("a.bin",
			_ => ValueTask.FromResult<Stream>(new AwkwardStream(new MemoryStream(new byte[9_000]), 999, 3_000)));

		Assert.ThrowsAsync<IOException>(() => Snapshot(failing));

		await AssertUsable();
	}

	[Test]
	public async Task A_work_directory_that_cannot_be_created_fails_the_commit_and_frees_the_store()
	{
		Directory.CreateDirectory(_root);
		await File.WriteAllTextAsync(Path.Combine(_root, "work"), "a file where the directory should be");

		await using (var draft = await _store.PrepareSnapshotAsync(Request(Sources.Of("a.txt", "a")), _key))
		{
			Assert.CatchAsync<IOException>(() => draft.CommitAsync());
		}

		File.Delete(Path.Combine(_root, "work"));
		await AssertUsable();
	}

	[Test]
	public async Task Cancelling_at_any_point_leaves_no_snapshot_and_frees_the_store()
	{
		for (var step = 0; step < 6; step++)
		{
			using var cancellation = new CancellationTokenSource();
			var remaining = step;
			_storage.FailWrite = _ =>
			{
				if (remaining-- == 0)
				{
					cancellation.Cancel();
				}

				return false;
			};

			try
			{
				await using var draft = await _store.PrepareSnapshotAsync(
					Request(Sources.Of("a.txt", $"a{step}"), Sources.Of("b.txt", $"b{step}")),
					_key,
					cancellationToken: cancellation.Token);
				await draft.CommitAsync(cancellationToken: cancellation.Token);
			}
			catch (OperationCanceledException)
			{
			}

			_storage.FailWrite = null;
			foreach (var listed in await _store.ListSnapshotsAsync())
			{
				Assert.That((await _store.VerifySnapshotAsync(listed.StorageId, _key)).IsIntact,
					Is.True,
					$"step {step}");
			}
		}

		await AssertUsable();
	}

	[Test]
	public async Task The_storage_failing_at_any_write_leaves_earlier_snapshots_whole_and_the_next_one_works()
	{
		var first = await Snapshot(Sources.Of("a.txt", "a"), Sources.Of("b.txt", "b"));
		var interrupted = 0;

		for (var step = 0;; step++)
		{
			var remaining = step;
			_storage.FailWrite = _ => remaining-- <= 0;
			var run = step;
			var files = Enumerable.Range(0, 3).Select(i => Sources.Of($"{i}.txt", $"{run}-{i}")).ToArray();
			StoredSnapshot? written = null;
			try
			{
				written = await Snapshot(files);
			}
			catch (IOException)
			{
				interrupted++;
			}

			_storage.FailWrite = null;
			var kept = await ReadAll(first);
			Assert.That(Encoding.UTF8.GetString(kept["a.txt"]), Is.EqualTo("a"), $"write {step}");
			if (written is not null)
			{
				break;
			}

			var listed = await _store.ListSnapshotsAsync();
			Assert.That(listed, Has.Count.EqualTo(1), $"write {step}");
		}

		var collected = await _store.CollectGarbageAsync(_key);
		await AssertUsable();
		Assert.Multiple(() =>
		{
			Assert.That(interrupted, Is.EqualTo(4), "three objects and the snapshot file");
			Assert.That(collected.RemovedObjects, Is.Positive);
		});
	}

	[Test]
	public async Task The_first_snapshot_of_a_store_failing_at_any_write_does_not_stop_the_next_one()
	{
		for (var step = 0; step < 4; step++)
		{
			var remaining = step;
			_storage.FailWrite = _ => remaining-- <= 0;
			Assert.ThrowsAsync<IOException>(() => Snapshot(Sources.Of("a.txt", $"{Guid.NewGuid()}")));
			_storage.FailWrite = null;

			await AssertUsable();
			foreach (var store in Directory.GetDirectories(Path.Combine(StorageRoot, "store")))
			{
				Directory.Delete(store, true);
			}
		}
	}

	[Test]
	public async Task A_collection_failing_at_any_delete_leaves_the_rest_restorable_and_can_be_repeated()
	{
		var content = Enumerable.Range(0, 4).Select(i => Sources.Of($"{i}.txt", $"old {i}")).ToArray();
		var old = await Snapshot(content);
		var kept = await Snapshot(Sources.Of("0.txt", "old 0"), Sources.Of("new.txt", "new"));
		await _store.DeleteSnapshotAsync(old.StorageId);

		for (var step = 0; step < 3; step++)
		{
			var remaining = 1;
			_storage.FailDelete = _ => remaining-- <= 0;
			try
			{
				await _store.CollectGarbageAsync(_key);
			}
			catch (IOException)
			{
			}

			_storage.FailDelete = null;
			Assert.That((await _store.VerifySnapshotAsync(kept.StorageId, _key)).IsIntact, Is.True);
		}

		await _store.CollectGarbageAsync(_key);
		Assert.That(Files("objects"), Has.Count.EqualTo(2));
	}

	[Test]
	public async Task A_read_failing_at_any_point_of_a_collection_deletes_nothing_that_is_needed()
	{
		var snapshots = new List<StoredSnapshot>();
		for (var i = 0; i < 3; i++)
		{
			snapshots.Add(await Snapshot(Sources.Of("a.txt", "shared"), Sources.Of("b.txt", $"own {i}")));
		}

		for (var step = 0;; step++)
		{
			var remaining = step;
			_storage.FailRead = _ => remaining-- == 0;
			var completed = false;
			try
			{
				await _store.CollectGarbageAsync(_key);
				completed = remaining >= 0;
			}
			catch (IOException)
			{
			}

			_storage.FailRead = null;
			foreach (var snapshot in snapshots)
			{
				Assert.That((await _store.VerifySnapshotAsync(snapshot.StorageId, _key)).IsIntact,
					Is.True,
					$"read {step}");
			}

			if (completed)
			{
				break;
			}
		}
	}

	[TestCase("/snapshots/")]
	[TestCase("/objects/")]
	public async Task A_read_that_ends_early_never_gets_anything_deleted(string folder)
	{
		var snapshot = await Snapshot(Sources.Of("a.txt", "content"));
		var before = Files("objects").Concat(Files("snapshots")).ToList();

		_storage.CutRead = id => id.Contains(folder);
		if (folder == "/snapshots/")
		{
			Assert.ThrowsAsync<EndOfStreamException>(() => _store.CollectGarbageAsync(_key));
			Assert.ThrowsAsync<EndOfStreamException>(() => _store.CollectGarbageAsync(null));
		}
		else
		{
			Assert.ThrowsAsync<EndOfStreamException>(() => _store.VerifySnapshotAsync(snapshot.StorageId, _key));
		}

		_storage.CutRead = null;

		Assert.That(Files("objects").Concat(Files("snapshots")), Is.EquivalentTo(before));
		await AssertOnlyIntact(snapshot);
	}

	[TestCase("/snapshots/")]
	[TestCase("/store.json")]
	public async Task A_read_that_ends_early_says_nothing_about_the_snapshot(string cut)
	{
		var snapshot = await Snapshot(Sources.Of("a.txt", "content"));

		_storage.CutRead = id => id.Contains(cut);

		Assert.ThrowsAsync<EndOfStreamException>(() => _store.VerifySnapshotAsync(snapshot.StorageId, _key));
		Assert.ThrowsAsync<EndOfStreamException>(() => _store.OpenSnapshotAsync(snapshot.StorageId, _key));

		_storage.CutRead = null;
		await AssertOnlyIntact(snapshot);
	}

	[Test]
	public async Task A_snapshot_over_the_restore_limits_still_counts_for_deduplication_and_collection()
	{
		await Snapshot(Sources.Of("a.txt", "content that is long"));
		var unused = await Snapshot(Sources.Of("b.txt", "other"));
		await _store.DeleteSnapshotAsync(unused.StorageId);
		using var strict = new SnapshotStore(_storage,
			Formats.App,
			Path.Combine(_root, "work"),
			new SnapshotStoreOptions { Limits = new SnapshotLimits { MaxSnapshotBytes = 10 } });

		var collected = await strict.CollectGarbageAsync(_key);

		Assert.Multiple(() =>
		{
			Assert.That(collected.SkippedStores, Is.Empty);
			Assert.That(collected.RemovedObjects, Is.EqualTo(1));
			Assert.That(Files("objects").ToList(), Has.Count.EqualTo(1));
		});
	}

	[Test]
	public async Task A_store_folder_that_links_elsewhere_gets_nothing_there_deleted()
	{
		await Snapshot(Sources.Of("a.txt", "content"));
		var objects = Path.GetDirectoryName(Files("objects").Single())!;
		var elsewhere = Path.Combine(_root, "elsewhere");
		Directory.Move(objects, elsewhere);
		var foreign = Path.Combine(elsewhere, new string('a', 64));
		await File.WriteAllTextAsync(foreign, "not part of any backup");
		Directory.CreateSymbolicLink(objects, elsewhere);

		Assert.ThrowsAsync<IOException>(() => _store.CollectGarbageAsync(_key));

		Assert.That(Directory.GetFiles(elsewhere), Has.Length.EqualTo(2));
	}

	[Test]
	public async Task Removing_an_empty_store_keeps_files_that_are_not_part_of_it()
	{
		var snapshot = await Snapshot(Sources.Of("a.txt", "content"));
		var foreign = new[]
		{
			Path.Combine(Path.GetDirectoryName(Files("objects").Single())!, "holiday.jpg"),
			Path.Combine(Directory.GetDirectories(Path.Combine(StorageRoot, "store")).Single(), "notes.txt")
		};
		foreach (var path in foreign)
		{
			await File.WriteAllTextAsync(path, "someone else's");
		}

		await _store.DeleteSnapshotAsync(snapshot.StorageId);
		var first = await _store.CollectGarbageAsync(_key);
		var second = await _store.CollectGarbageAsync(_key);

		Assert.Multiple(() =>
		{
			Assert.That(first.RemovedStores, Is.EqualTo(new[] { snapshot.StoreId }));
			Assert.That(second.RemovedStores, Is.Empty);
			Assert.That(foreign, Has.All.Matches<string>(File.Exists));
			Assert.That(Files("objects"), Is.EqualTo(new[] { foreign[0] }));
		});
	}

	[Test]
	public async Task A_listing_is_refused_once_its_manifests_exceed_the_limit_together()
	{
		var first = await Snapshot(Sources.Of("a.txt", "a"));
		var limits = SnapshotLimits.Default with { MaxListedManifestBytes = 400 };
		using var limited = new SnapshotStore(_storage,
			Formats.App,
			Path.Combine(_root, "work"),
			new SnapshotStoreOptions { Limits = limits });

		var one = await limited.ListSnapshotsAsync();
		await Snapshot(Sources.Of("b.txt", "b"));
		var error = Assert.ThrowsAsync<SecureSnapshotException>(() => limited.ListSnapshotsAsync());

		Assert.Multiple(() =>
		{
			Assert.That(one.Select(snapshot => snapshot.StorageId), Is.EqualTo(new[] { first.StorageId }));
			Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.TooLarge));
		});
	}

	[Test]
	public async Task Two_snapshots_from_one_manifest_do_not_replace_each_other()
	{
		var manifest = new BackupManifest();
		var first = await Commit(new SnapshotRequest { Manifest = manifest, Files = [Sources.Of("a.txt", "1")] });

		StoredSnapshot? second = null;
		try
		{
			second = await Commit(new SnapshotRequest { Manifest = manifest, Files = [Sources.Of("a.txt", "2")] });
		}
		catch (InvalidOperationException)
		{
		}

		Assert.Multiple(() =>
		{
			Assert.That(second?.StorageId, Is.Not.EqualTo(first.StorageId));
			Assert.That(Encoding.UTF8.GetString(ReadAll(first).Result["a.txt"]), Is.EqualTo("1"));
		});
	}

	[Test]
	public async Task More_short_entries_than_a_reader_accepts_are_refused_before_anything_is_stored()
	{
		using var store = new SnapshotStore(_storage,
			Formats.App,
			Path.Combine(_root, "work"),
			new SnapshotStoreOptions { Limits = new SnapshotLimits { MaxEntries = 3 } });
		var files = Enumerable.Range(0, 4).Select(i => Sources.Of($"{i}", "x")).ToArray();

		var refused = Assert.ThrowsAsync<SecureSnapshotException>(() =>
			store.PrepareSnapshotAsync(Request(files), _key));

		Assert.Multiple(() =>
		{
			Assert.That(refused!.Error, Is.EqualTo(SecureSnapshotError.TooLarge));
			Assert.That(Files("objects"), Is.Empty);
		});
	}

	[TestCase("a", "a/b")]
	[TestCase("x/a/b/c", "x/a")]
	public void A_path_that_is_both_a_file_and_a_folder_is_refused(string first, string second)
	{
		Assert.ThrowsAsync<ArgumentException>(() => Snapshot(Sources.Of(first, "1"), Sources.Of(second, "2")));
	}

	[TestCaseSource(typeof(UnreadableDocuments), nameof(UnreadableDocuments.Manifests))]
	public async Task A_manifest_that_would_not_read_back_fails_the_snapshot_and_keeps_the_others(
		BackupManifest manifest)
	{
		var first = await Snapshot(Sources.Of("a.txt", "a"));

		UnreadableDocuments.AssertRefused(() => Commit(new SnapshotRequest { Manifest = manifest }));

		await AssertOnlyIntact(first);
	}

	[TestCaseSource(typeof(UnreadableDocuments), nameof(UnreadableDocuments.IndexChanges))]
	public async Task An_index_that_would_not_read_back_fails_the_snapshot_and_keeps_the_others(
		Action<ContentIndex> change)
	{
		var first = await Snapshot(Sources.Of("a.txt", "a"));

		UnreadableDocuments.AssertRefused(() => Commit(new SnapshotRequest
		{
			Manifest = new BackupManifest(),
			Files = [Sources.Of("a.txt", "a"), Sources.Of("b.txt", "b"), Sources.Unreadable("locked.txt")],
			CompleteIndex = change
		}));

		await AssertOnlyIntact(first);
	}

	[Test]
	public async Task Files_other_programs_leave_in_the_storage_are_ignored()
	{
		var snapshot = await Snapshot(Sources.Of("a.txt", "a"));
		var folder = Path.Combine(StorageRoot, "store", snapshot.StoreId.ToString("N"));
		foreach (var path in (string[])
			[
				"../.DS_Store", ".DS_Store", "store (conflicted copy).json", "objects/.DS_Store", "objects/Thumbs.db",
				"snapshots/desktop.ini", "snapshots/notes.txt"
			])
		{
			await File.WriteAllTextAsync(Path.Combine(folder, path), "not ours");
		}

		Directory.CreateDirectory(Path.Combine(StorageRoot, "store", "New Folder", "objects"));
		Directory.CreateDirectory(Path.Combine(folder, "objects", "@eaDir"));
		var copy = Path.Combine(folder, "snapshots", "copy of it.snapshot");
		File.Copy(Path.Combine(StorageRoot, snapshot.StorageId), copy);

		var collected = await _store.CollectGarbageAsync(_key);
		var listed = await _store.ListSnapshotsAsync();

		await Assert.MultipleAsync(async () =>
		{
			Assert.That(collected.RemovedObjects, Is.Zero);
			Assert.That(collected.RemovedSnapshots, Is.Empty);
			Assert.That(listed, Has.Count.EqualTo(2), "a copy a sync tool made of a snapshot is a snapshot");
			foreach (var entry in listed)
			{
				Assert.That((await ReadAll(entry))["a.txt"], Is.EqualTo("a"u8.ToArray()));
			}
		});
	}

	[Test]
	public async Task A_store_that_lost_both_documents_is_reported_and_kept_and_a_new_one_is_started()
	{
		var lost = await Snapshot(Sources.Of("a.txt", "a"));
		var folder = Path.Combine(StorageRoot, "store", lost.StoreId.ToString("N"));
		File.Delete(Path.Combine(folder, "store.json"));
		File.Delete(Path.Combine(folder, "store.json.bak"));

		var refused = Assert.ThrowsAsync<SecureSnapshotException>(() =>
			_store.OpenSnapshotAsync(lost.StorageId, _key));
		await AssertUsable();
		var collected = await _store.CollectGarbageAsync(_key);

		Assert.Multiple(() =>
		{
			Assert.That(refused!.Error, Is.EqualTo(SecureSnapshotError.Corrupt));
			Assert.That(collected.SkippedStores, Does.Contain(lost.StoreId));
			Assert.That(Directory.GetFiles(Path.Combine(folder, "objects")), Has.Length.EqualTo(1));
		});
	}

	[TestCase(
		"""{"version":1,"storeId":"ID","recoveryKeyId":"KEY","salt":null,"nonce":null,"ciphertext":null,"tag":null}""")]
	[TestCase("""{"version":1,"storeId":"ID","recoveryKeyId":null}""")]
	[TestCase("""{"version":1,"storeId":"ID","recoveryKeyId":"KEY","salt":"AAAA"}""")]
	[TestCase("""null""")]
	[TestCase("""[]""")]
	[TestCase("")]
	public async Task A_planted_store_document_does_not_stop_backups(string json)
	{
		// Planted before the real store exists, so every search for the key's store comes across it.
		var planted = Guid.Empty;
		var folder = Path.Combine(StorageRoot, "store", planted.ToString("N"));
		Directory.CreateDirectory(folder);
		await File.WriteAllTextAsync(Path.Combine(folder, "store.json"),
			json.Replace("ID", planted.ToString()).Replace("KEY", _key.Id));

		var snapshot = await Snapshot(Sources.Of("a.txt", "a"));
		await _store.CollectGarbageAsync(_key);

		Assert.That((await ReadAll(snapshot))["a.txt"], Is.EqualTo("a"u8.ToArray()));
	}

	[TestCase("""{"formatVersion":1,"recoveryKeyId":null,"encryption":null}""")]
	[TestCase("""{"formatVersion":1,"recoveryKeyId":null}""")]
	[TestCase("""{}""")]
	[TestCase("""{"formatVersion":99,"recoveryKeyId":{"new":"shape"}}""")]
	public async Task A_planted_snapshot_manifest_fails_as_damage_and_does_not_stop_the_others(string json)
	{
		var snapshot = await Snapshot(Sources.Of("a.txt", "a"));
		var id = snapshot.StorageId.Replace(Path.GetFileName(snapshot.StorageId), "planted.snapshot");
		await File.WriteAllBytesAsync(Path.Combine(StorageRoot, id),
			Zip.Create([("manifest.json", Encoding.UTF8.GetBytes(json)), ("payload.enc", new byte[200])]));

		Assert.ThrowsAsync<SecureSnapshotException>(() => _store.OpenSnapshotAsync(id, _key));
		await _store.ListSnapshotsAsync();
		await AssertUsable();
		await _store.CollectGarbageAsync(_key);
		Assert.That((await ReadAll(snapshot))["a.txt"], Is.EqualTo("a"u8.ToArray()));
	}

	// Each file of a store in turn, damaged at every byte: the snapshot either restores what was backed up or
	// reports damage, and with one good copy of the store document it always restores.
	[TestCase("store.json", true)]
	[TestCase("store.json.bak", true)]
	[TestCase("objects", false)]
	[TestCase("snapshots", false)]
	public async Task A_store_file_damaged_or_cut_at_any_byte_never_restores_something_else(
		string file,
		bool mustRestore)
	{
		var snapshot = await Snapshot(Sources.Of("a.txt", "content"));
		var path = file.Contains('.')
			? Path.Combine(StorageRoot, "store", snapshot.StoreId.ToString("N"), file)
			: Files(file).Single();
		var original = await File.ReadAllBytesAsync(path);

		foreach (var (bytes, description) in Damage.Of(original))
		{
			await File.WriteAllBytesAsync(path, bytes);
			await _store.ListSnapshotsAsync();
			await using (await _store.PrepareSnapshotAsync(Request(Sources.Of("b.txt", "b")), _key))
			{
			}

			try
			{
				Assert.That((await ReadAll(snapshot))["a.txt"], Is.EqualTo("content"u8.ToArray()), description);
			}
			catch (SecureSnapshotException) when (!mustRestore)
			{
			}
		}
	}

	private static ValueTask<Stream> Stream(string content)
	{
		return ValueTask.FromResult<Stream>(new MemoryStream(Encoding.UTF8.GetBytes(content)));
	}

	private static SnapshotRequest Request(params SnapshotSource[] files)
	{
		return new SnapshotRequest { Manifest = new BackupManifest(), Files = files };
	}

	private Task<StoredSnapshot> Snapshot(params SnapshotSource[] files)
	{
		return Commit(Request(files));
	}

	private async Task<StoredSnapshot> Commit(SnapshotRequest request)
	{
		await using var draft = await _store.PrepareSnapshotAsync(request, _key);

		return await draft.CommitAsync();
	}

	private async Task<Dictionary<string, byte[]>> ReadAll(StoredSnapshot snapshot)
	{
		await using var content = await _store.OpenSnapshotAsync(snapshot.StorageId, _key);
		var files = new Dictionary<string, byte[]>(StringComparer.Ordinal);
		foreach (var entry in content.Index.Entries)
		{
			await using var stream = await content.OpenEntryAsync(entry);
			files[entry.Path] = await Sources.ReadAll(stream);
		}

		return files;
	}

	// The lock of the store is not visible from outside: an operation that never released it makes the next one wait.
	private async Task AssertUsable()
	{
		var content = Guid.NewGuid().ToByteArray();
		var snapshot = await Snapshot(Sources.Of("probe.bin", content)).WaitAsync(TimeSpan.FromSeconds(10));

		Assert.That((await ReadAll(snapshot))["probe.bin"], Is.EqualTo(content));
	}

	private async Task AssertOnlyIntact(StoredSnapshot expected)
	{
		var collected = await _store.CollectGarbageAsync(_key);
		var listed = await _store.ListSnapshotsAsync();
		var verified = await _store.VerifySnapshotAsync(expected.StorageId, _key);

		Assert.Multiple(() =>
		{
			Assert.That(collected.SkippedStores, Is.Empty);
			Assert.That(listed.Select(snapshot => snapshot.StorageId), Is.EqualTo(new[] { expected.StorageId }));
			Assert.That(verified.IsIntact, Is.True);
		});
	}

	private List<string> Files(string folder)
	{
		return Directory.Exists(Path.Combine(StorageRoot, "store"))
			?
			[
				.. Directory.GetDirectories(Path.Combine(StorageRoot, "store"))
					.Select(store => Path.Combine(store, folder))
					.Where(Directory.Exists)
					.SelectMany(Directory.GetFiles)
			]
			: [];
	}
}
