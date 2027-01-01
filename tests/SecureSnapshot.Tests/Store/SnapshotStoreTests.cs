using System.Security.Cryptography;
using SecureSnapshot.Internal;
using SecureSnapshot.Storage;
using SecureSnapshot.Store;
using SecureSnapshot.Tests.TestSupport;

namespace SecureSnapshot.Tests.Store;

[TestFixture]
public class SnapshotStoreTests
{
	private string _root = null!;
	private FaultyStorage _storage = null!;
	private SnapshotStore _store = null!;
	private RecoveryKey _key = null!;
	private Dictionary<string, byte[]> _files = null!;

	[SetUp]
	public void SetUp()
	{
		_root = Path.Combine(Path.GetTempPath(), "securesnapshot-tests", Guid.NewGuid().ToString("N"));
		_storage = new FaultyStorage(new LocalStorageProvider(Path.Combine(_root, "storage")));
		_store = new SnapshotStore(_storage, Formats.App, Path.Combine(_root, "work"));
		_key = RecoveryKey.Generate(Formats.App);
		_files = new Dictionary<string, byte[]>(StringComparer.Ordinal);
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

	[Test]
	public async Task A_second_snapshot_stores_only_what_changed()
	{
		Seed("scripts/a.json", 40_000);
		Seed("icons/b.png", 40_000);
		await Snapshot();
		var objectsAfterFirst = ObjectFiles().Count;

		Seed("scripts/a.json", 40_000);
		await using var draft = await Prepare();
		var newBytes = draft.NewBytes;
		await draft.CommitAsync();

		Assert.Multiple(() =>
		{
			Assert.That(objectsAfterFirst, Is.EqualTo(2));
			Assert.That(newBytes, Is.EqualTo(40_000));
			Assert.That(ObjectFiles(), Has.Count.EqualTo(3));
		});
	}

	[Test]
	public async Task A_draft_counts_new_content_once_however_many_paths_have_it()
	{
		await using (var first = await _store.PrepareSnapshotAsync(new SnapshotRequest
			{
				Manifest = new BackupManifest(),
				Files = [Sources.Of("known.txt", "known")]
			},
			_key))
		{
			await first.CommitAsync();
		}

		await using var draft = await _store.PrepareSnapshotAsync(new SnapshotRequest
			{
				Manifest = new BackupManifest(),
				Files =
				[
					Sources.Of("known.txt", "known"),
					Sources.Of("a.txt", "new"),
					Sources.Of("b.txt", "new"),
					Sources.Of("empty.txt", "")
				]
			},
			_key);

		Assert.That(draft.NewObjects, Is.EqualTo(2));
	}

	[Test]
	public async Task The_same_content_under_two_paths_is_stored_once_and_restores_under_both()
	{
		var content = RandomNumberGenerator.GetBytes(30_000);
		_files["a.bin"] = content;
		_files["copy/a.bin"] = content;

		var snapshot = await Snapshot();
		var restored = await ReadAll(snapshot);

		Assert.Multiple(() =>
		{
			Assert.That(ObjectFiles(), Has.Count.EqualTo(1));
			Assert.That(restored["a.bin"], Is.EqualTo(content));
			Assert.That(restored["copy/a.bin"], Is.EqualTo(content));
		});
	}

	[Test]
	public async Task Application_fields_and_skipped_sources_come_back()
	{
		var request = new SnapshotRequest
		{
			Manifest = new BackupManifest { Properties = Json.Properties(("trigger", "Manual")) },
			Files = [Sources.Of("a.json", "a"), Sources.Unreadable("locked.json")],
			CompleteIndex = index => index.Properties = Json.Properties(("schema", "42"))
		};

		await using (var draft = await _store.PrepareSnapshotAsync(request, _key))
		{
			await draft.CommitAsync();
		}

		var snapshot = (await _store.ListSnapshotsAsync()).Single();
		await using var content = await _store.OpenSnapshotAsync(snapshot.StorageId, _key);
		var target = Path.Combine(_root, "restored");
		await content.ExtractAsync(target);
		var restoredFile = await File.ReadAllTextAsync(Path.Combine(target, "a.json"));

		Assert.Multiple(() =>
		{
			Assert.That(restoredFile, Is.EqualTo("a"));
			Assert.That(content.Index.Skipped.Single().Path, Is.EqualTo("locked.json"));
			Assert.That(content.Index.Properties!["schema"].GetString(), Is.EqualTo("42"));
			Assert.That(content.Manifest.Properties!["trigger"].GetString(), Is.EqualTo("Manual"));
			Assert.That(snapshot.StorageId, Does.EndWith(".snapshot"));
		});
	}

	[Test]
	public void A_required_source_that_cannot_be_opened_fails_the_snapshot()
	{
		var request = new SnapshotRequest
		{
			Manifest = new BackupManifest(),
			Files = [Sources.Of("a.json", "a"), Sources.Unreadable("main.db", true)]
		};

		Assert.ThrowsAsync<IOException>(() => _store.PrepareSnapshotAsync(request, _key));
	}

	[Test]
	public async Task Every_remaining_snapshot_restores_after_older_ones_were_deleted_and_collected()
	{
		var kept = new List<(StoredSnapshot Snapshot, Dictionary<string, byte[]> Files)>();
		for (var round = 0; round < 4; round++)
		{
			Seed("a.bin", 20_000);
			if (round % 2 == 0)
			{
				Seed($"round{round}.bin", 5_000);
			}

			kept.Add((await Snapshot(), new Dictionary<string, byte[]>(_files)));
		}

		await _store.DeleteSnapshotAsync(kept[0].Snapshot.StorageId);
		await _store.DeleteSnapshotAsync(kept[2].Snapshot.StorageId);
		var collected = await _store.CollectGarbageAsync(_key);

		Assert.That(collected.RemovedObjects, Is.EqualTo(2), "the two a.bin versions only the deleted ones held");
		foreach (var (snapshot, files) in new[] { kept[1], kept[3] })
		{
			var restored = await ReadAll(snapshot);
			Assert.That(restored, Is.EqualTo(files));
		}
	}

	[Test]
	public async Task Nothing_is_collected_while_a_snapshot_of_the_store_cannot_be_decrypted()
	{
		Seed("a.bin", 20_000);
		var first = await Snapshot();
		Seed("a.bin", 20_000);
		var second = await Snapshot();
		await _store.DeleteSnapshotAsync(first.StorageId);
		Tamper(second.StorageId, payload => payload[^40] ^= 1);

		var collected = await _store.CollectGarbageAsync(_key);

		Assert.Multiple(() =>
		{
			Assert.That(collected.RemovedObjects, Is.Zero);
			Assert.That(collected.SkippedStores, Has.Count.EqualTo(1));
			Assert.That(ObjectFiles(), Has.Count.EqualTo(2));
		});
	}

	[Test]
	public async Task A_snapshot_file_without_a_readable_manifest_is_removed_by_garbage_collection()
	{
		Seed("a.bin", 1_000);
		await Snapshot();
		var broken = await Snapshot();
		await File.WriteAllBytesAsync(StoragePath(broken.StorageId), [1, 2, 3]);

		var collected = await _store.CollectGarbageAsync(null);
		var listed = await _store.ListSnapshotsAsync();

		Assert.Multiple(() =>
		{
			Assert.That(collected.RemovedSnapshots, Is.EqualTo(new[] { broken.StorageId }));
			Assert.That(listed, Has.Count.EqualTo(1));
		});
	}

	[Test]
	public async Task An_interrupted_commit_leaves_the_earlier_snapshot_whole_and_its_leftovers_are_not_trusted()
	{
		var original = Seed("a.bin", 40_000);
		var first = await Snapshot();
		var objectsOfFirst = ObjectFiles();
		Seed("b.bin", 40_000);
		Seed("c.bin", 40_000);

		var objectWrites = 0;
		_storage.FailWrite = id => id.Contains("/objects/") && ++objectWrites > 1;
		Assert.ThrowsAsync<IOException>(() => Snapshot());
		_storage.FailWrite = null;

		var leftovers = ObjectFiles().Except(objectsOfFirst).ToList();
		foreach (var leftover in leftovers)
		{
			await File.WriteAllBytesAsync(leftover, [1, 2, 3]);
		}

		var listed = await _store.ListSnapshotsAsync();
		var firstVerified = await _store.VerifySnapshotAsync(first.StorageId, _key);
		var third = await Snapshot();
		var thirdVerified = await _store.VerifySnapshotAsync(third.StorageId, _key);
		var restored = await ReadAll(first);

		Assert.Multiple(() =>
		{
			Assert.That(leftovers, Is.Not.Empty, "the interrupted run had already stored content");
			Assert.That(listed.Select(snapshot => snapshot.StorageId), Is.EqualTo(new[] { first.StorageId }));
			Assert.That(firstVerified.IsIntact, Is.True);
			Assert.That(restored["a.bin"], Is.EqualTo(original));
			Assert.That(thirdVerified.IsIntact, Is.True, "content left by the interrupted run is written again");
		});
	}

	[Test]
	public async Task A_collection_that_stops_halfway_leaves_every_snapshot_restorable()
	{
		Seed("a.bin", 20_000);
		var first = await Snapshot();
		Seed("a.bin", 20_000);
		Seed("b.bin", 20_000);
		var second = await Snapshot();
		await _store.DeleteSnapshotAsync(first.StorageId);

		_storage.FailDelete = id => id.Contains("/objects/");
		Assert.ThrowsAsync<IOException>(() => _store.CollectGarbageAsync(_key));
		_storage.FailDelete = null;
		var verified = await _store.VerifySnapshotAsync(second.StorageId, _key);
		await _store.CollectGarbageAsync(_key);

		Assert.Multiple(() =>
		{
			Assert.That(verified.IsIntact, Is.True);
			Assert.That(ObjectFiles(), Has.Count.EqualTo(2), "the next collection finishes the job");
		});
	}

	[Test]
	public async Task A_new_recovery_key_starts_a_new_store_and_older_snapshots_keep_needing_their_key()
	{
		var original = Seed("a.bin", 10_000);
		var old = await Snapshot();
		using var newKey = RecoveryKey.Generate(Formats.App);
		await using (var draft = await _store.PrepareSnapshotAsync(Request(), newKey))
		{
			await draft.CommitAsync();
		}

		var wrongKey
			= Assert.ThrowsAsync<SecureSnapshotException>(() => _store.OpenSnapshotAsync(old.StorageId, newKey));
		var restored = await ReadAll(old);

		Assert.Multiple(() =>
		{
			Assert.That(StoreFolders(), Has.Count.EqualTo(2));
			Assert.That(wrongKey.Error, Is.EqualTo(SecureSnapshotError.WrongKey));
			Assert.That(restored["a.bin"], Is.EqualTo(original));
		});
	}

	[Test]
	public async Task The_store_of_an_earlier_key_goes_with_its_last_snapshot()
	{
		Seed("a.bin", 10_000);
		var old = await Snapshot();
		using var newKey = RecoveryKey.Generate(Formats.App);
		await using (var draft = await _store.PrepareSnapshotAsync(Request(), newKey))
		{
			await draft.CommitAsync();
		}

		await _store.DeleteSnapshotAsync(old.StorageId);
		var collected = await _store.CollectGarbageAsync(newKey);

		Assert.Multiple(() =>
		{
			Assert.That(collected.RemovedStores, Is.EqualTo(new[] { old.StoreId }));
			Assert.That(StoreFolders(), Has.Count.EqualTo(1));
		});
	}

	[Test]
	public async Task Missing_content_marks_every_snapshot_that_needs_it_and_the_next_snapshot_stores_it_again()
	{
		var shared = Seed("shared.bin", 20_000);
		var first = await Snapshot();
		Seed("other.bin", 5_000);
		var second = await Snapshot();
		var sharedObject = ObjectFiles().Single(path => new FileInfo(path).Length > 20_000);
		File.Delete(sharedObject);

		var verified = await _store.VerifySnapshotAsync(second.StorageId, _key);
		var third = await Snapshot();
		var thirdVerified = await _store.VerifySnapshotAsync(third.StorageId, _key);
		var restored = await ReadAll(third);

		Assert.Multiple(() =>
		{
			Assert.That(verified.IsIntact, Is.False);
			Assert.That(verified.DamagedEntries.Select(entry => entry.Path), Is.EqualTo(new[] { "shared.bin" }));
			Assert.That(verified.AffectedSnapshots, Is.EquivalentTo(new[] { first.StorageId, second.StorageId }));
			Assert.That(thirdVerified.IsIntact, Is.True);
			Assert.That(restored["shared.bin"], Is.EqualTo(shared));
		});
	}

	[TestCase(100)]
	[TestCase(-20)]
	public async Task Changed_object_bytes_are_reported_as_damage_and_the_object_is_removed(int offset)
	{
		Seed("a.bin", 60_000);
		var snapshot = await Snapshot();
		var target = ObjectFiles().Single();
		var bytes = await File.ReadAllBytesAsync(target);
		bytes[offset < 0 ? bytes.Length + offset : offset] ^= 1;
		await File.WriteAllBytesAsync(target, bytes);

		var verified = await _store.VerifySnapshotAsync(snapshot.StorageId, _key);

		Assert.Multiple(() =>
		{
			Assert.That(verified.IsReadable, Is.True);
			Assert.That(verified.DamagedEntries.Single().Path, Is.EqualTo("a.bin"));
			Assert.That(File.Exists(target), Is.False);
		});
	}

	[Test]
	public async Task An_object_replaced_by_another_object_of_the_store_fails_on_read()
	{
		Seed("a.bin", 20_000);
		Seed("b.bin", 20_000);
		var snapshot = await Snapshot();
		var objects = ObjectFiles();
		File.Copy(objects[1], objects[0], true);

		await using var content = await _store.OpenSnapshotAsync(snapshot.StorageId, _key);
		var errors = new List<SecureSnapshotError>();
		foreach (var entry in content.Index.Entries)
		{
			try
			{
				await using var stream = await content.OpenEntryAsync(entry);
				await stream.CopyToAsync(Stream.Null);
			}
			catch (SecureSnapshotException e)
			{
				errors.Add(e.Error);
			}
		}

		Assert.That(errors,
			Is.EqualTo(new[] { SecureSnapshotError.Corrupt }),
			"objects share one key and associated data, so only the keyed content id tells them apart");
	}

	[Test]
	public async Task A_snapshot_whose_index_was_changed_is_reported_as_unreadable()
	{
		Seed("a.bin", 1_000);
		var snapshot = await Snapshot();
		Tamper(snapshot.StorageId, payload => payload[^30] ^= 1);

		var verified = await _store.VerifySnapshotAsync(snapshot.StorageId, _key);
		var opened = Assert.ThrowsAsync<SecureSnapshotException>(()
			=> _store.OpenSnapshotAsync(snapshot.StorageId, _key));

		Assert.Multiple(() =>
		{
			Assert.That(verified.IsReadable, Is.False);
			Assert.That(opened.Error, Is.EqualTo(SecureSnapshotError.Corrupt));
		});
	}

	[Test]
	public async Task A_snapshot_copied_into_another_store_does_not_open_there()
	{
		Seed("a.bin", 1_000);
		var snapshot = await Snapshot();
		using var otherKey = RecoveryKey.Generate(Formats.App);
		await using (var draft = await _store.PrepareSnapshotAsync(Request(), otherKey))
		{
			await draft.CommitAsync();
		}

		var otherStore = StoreFolders().Single(folder => !snapshot.StorageId.Contains(Path.GetFileName(folder)));
		var moved = $"store/{Path.GetFileName(otherStore)}/snapshots/{Path.GetFileName(snapshot.StorageId)}";
		File.Copy(StoragePath(snapshot.StorageId), StoragePath(moved));

		var error = Assert.ThrowsAsync<SecureSnapshotException>(() => _store.OpenSnapshotAsync(moved, _key));

		Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.Corrupt));
	}

	[Test]
	public async Task Content_that_cannot_be_read_right_now_is_neither_removed_nor_called_damaged()
	{
		Seed("a.bin", 60_000);
		var snapshot = await Snapshot();
		var target = ObjectFiles().Single();

		_storage.FailRead = id => id.Contains("/objects/");
		Assert.ThrowsAsync<IOException>(() => _store.VerifySnapshotAsync(snapshot.StorageId, _key));
		_storage.FailRead = null;
		var afterwards = await _store.VerifySnapshotAsync(snapshot.StorageId, _key);

		Assert.Multiple(() =>
		{
			Assert.That(File.Exists(target), Is.True);
			Assert.That(afterwards.IsIntact, Is.True);
		});
	}

	[Test]
	public async Task A_store_whose_document_was_cut_off_while_written_still_opens()
	{
		var content = Seed("a.bin", 40_000);
		var first = await Snapshot();
		await File.WriteAllTextAsync(Path.Combine(StoreFolders().Single(), "store.json"), "{");

		await Snapshot();
		var restored = await ReadAll(first);

		Assert.Multiple(() =>
		{
			Assert.That(StoreFolders(), Has.Count.EqualTo(1), "no second store was started");
			Assert.That(ObjectFiles(), Has.Count.EqualTo(1));
			Assert.That(restored["a.bin"], Is.EqualTo(content));
		});
	}

	[Test]
	public void More_entries_than_a_snapshot_may_hold_are_refused_before_anything_is_stored()
	{
		using var store = new SnapshotStore(_storage,
			Formats.App,
			Path.Combine(_root, "work"),
			new SnapshotStoreOptions { Limits = SnapshotLimits.Default with { MaxContentIndexBytes = 2_000 } });
		for (var i = 0; i < 40; i++)
		{
			Seed($"folder/with/a/rather/long/name/file{i}.json", 10);
		}

		var error = Assert.ThrowsAsync<SecureSnapshotException>(() => store.PrepareSnapshotAsync(Request(), _key));

		Assert.Multiple(() =>
		{
			Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.TooLarge));
			Assert.That(ObjectFiles(), Is.Empty);
		});
	}

	[Test]
	public void An_entry_larger_than_an_entry_may_be_is_refused()
	{
		using var store = new SnapshotStore(_storage,
			Formats.App,
			Path.Combine(_root, "work"),
			new SnapshotStoreOptions { Limits = SnapshotLimits.Default with { MaxEntryBytes = 1_000 } });
		Seed("a.bin", 1_001);

		var error = Assert.ThrowsAsync<SecureSnapshotException>(() => store.PrepareSnapshotAsync(Request(), _key));

		Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.TooLarge));
	}

	[Test]
	public async Task Retention_keeps_the_latest_snapshots_and_never_deletes_an_exempt_one()
	{
		Seed("a.bin", 100);
		var created = new List<StoredSnapshot>();
		for (var i = 0; i < 4; i++)
		{
			var manifest = new BackupManifest
			{
				CreatedAt = new DateTimeOffset(2026, 1, 1 + i, 0, 0, 0, TimeSpan.Zero),
				Properties = i == 0 ? Json.Properties(("imported", true)) : null
			};
			created.Add(await Snapshot(manifest));
		}

		var deleted = await _store.ApplyRetentionAsync(2,
			snapshot => snapshot.Manifest!.Properties?.ContainsKey("imported") == true);
		var remaining = await _store.ListSnapshotsAsync();

		Assert.Multiple(() =>
		{
			Assert.That(deleted.Select(snapshot => snapshot.StorageId), Is.EqualTo(new[] { created[1].StorageId }));
			Assert.That(remaining.Select(snapshot => snapshot.StorageId),
				Is.EquivalentTo(new[] { created[0].StorageId, created[2].StorageId, created[3].StorageId }));
		});
	}

	[TestCase("../../outside")]
	[TestCase("0123")]
	[TestCase("0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF")]
	public async Task A_snapshot_referring_to_content_by_anything_but_a_content_id_is_refused(string contentId)
	{
		Seed("a.bin", 100);
		var snapshot = await Snapshot();
		await RewriteIndex(snapshot, index => index.Entries[0].ContentId = contentId);

		var error = Assert.ThrowsAsync<SecureSnapshotException>(()
			=> _store.OpenSnapshotAsync(snapshot.StorageId, _key));

		Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.Corrupt));
	}

	[TestCase("../escape.txt")]
	[TestCase("/etc/escape.txt")]
	public async Task A_snapshot_with_an_entry_path_that_could_leave_the_restore_directory_is_refused(string path)
	{
		Seed("a.bin", 100);
		var snapshot = await Snapshot();
		await RewriteIndex(snapshot, index => index.Entries[0].Path = path);

		var error = Assert.ThrowsAsync<SecureSnapshotException>(()
			=> _store.OpenSnapshotAsync(snapshot.StorageId, _key));

		Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.UnsafePath));
	}

	[Test]
	public async Task A_path_that_is_a_file_and_a_folder_in_the_index_is_refused_on_opening()
	{
		Seed("a.bin", 100);
		Seed("b.bin", 100);
		var snapshot = await Snapshot();
		await RewriteIndex(snapshot,
			index =>
			{
				index.Entries[0].Path = "a";
				index.Entries[1].Path = "a/b";
			});

		var error = Assert.ThrowsAsync<SecureSnapshotException>(()
			=> _store.OpenSnapshotAsync(snapshot.StorageId, _key));

		Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.UnsafePath));
	}

	[Test]
	public async Task A_snapshot_that_does_not_open_is_not_reported_as_intact()
	{
		Seed("a.bin", 100);
		var snapshot = await Snapshot();
		await RewriteIndex(snapshot, index => index.Entries[0].Path = "../escape.txt");

		var verified = await _store.VerifySnapshotAsync(snapshot.StorageId, _key);

		Assert.Multiple(() =>
		{
			Assert.That(verified.IsReadable, Is.False);
			Assert.That(verified.IsIntact, Is.False);
		});
	}

	[Test]
	public async Task Content_recorded_with_two_sizes_is_refused_and_costs_no_object([Values] bool rightSizeLast)
	{
		Seed("a.bin", 100);
		_files["b.bin"] = _files["a.bin"];
		var snapshot = await Snapshot();
		await RewriteIndex(snapshot, index => index.Entries[rightSizeLast ? 0 : 1].Size = 99);

		var verified = await _store.VerifySnapshotAsync(snapshot.StorageId, _key);
		var error = Assert.ThrowsAsync<SecureSnapshotException>(()
			=> _store.OpenSnapshotAsync(snapshot.StorageId, _key));

		Assert.Multiple(() =>
		{
			Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.Corrupt));
			Assert.That(verified.IsReadable, Is.False);
			Assert.That(ObjectFiles(), Has.Count.EqualTo(1));
		});
	}

	[Test]
	public async Task An_index_property_that_is_no_text_does_not_stop_the_store()
	{
		Seed("a.bin", 100);
		var damaged = await Snapshot();
		await WriteIndex(damaged, [.. "{\"entries\":[],\"x\":{\"contentId\":\""u8, 0xff, .. "\"}}"u8]);

		await _store.CollectGarbageAsync(_key);
		var later = await Snapshot();

		Assert.That((await _store.VerifySnapshotAsync(later.StorageId, _key)).IsIntact, Is.True);
	}

	// Many entries sharing one small object: the store is tiny, what it claims to hold is not.
	[Test]
	public async Task A_snapshot_claiming_more_than_the_disk_holds_is_refused_before_anything_is_extracted()
	{
		Seed("a.bin", 100);
		var snapshot = await Snapshot();
		await RewriteIndex(snapshot,
			index =>
			{
				var contentId = index.Entries[0].ContentId;
				index.Entries.Clear();
				index.Entries.AddRange(Enumerable.Range(0, 100_000)
					.Select(i => new ContentEntry
					{
						Path = $"{i}",
						Size = SnapshotLimits.Default.MaxEntryBytes,
						ContentId = contentId
					}));
			});
		var target = Path.Combine(_root, "restored");

		await using (var content = await _store.OpenSnapshotAsync(snapshot.StorageId, _key))
		{
			Assert.ThrowsAsync<IOException>(() => content.ExtractAsync(target));
		}

		using var limited = new SnapshotStore(_storage,
			Formats.App,
			Path.Combine(_root, "work"),
			new SnapshotStoreOptions { Limits = SnapshotLimits.Default with { MaxSnapshotBytes = 1L << 40 } });
		var error = Assert.ThrowsAsync<SecureSnapshotException>(()
			=> limited.OpenSnapshotAsync(snapshot.StorageId, _key));

		Assert.Multiple(() =>
		{
			Assert.That(Directory.Exists(target) && Directory.EnumerateFileSystemEntries(target).Any(), Is.False);
			Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.TooLarge));
		});
	}

	[TestCase("store/../x.snapshot")]
	[TestCase("store/0123/snapshots/x.snapshot")]
	[TestCase("elsewhere/0123456789abcdef0123456789abcdef/snapshots/x.snapshot")]
	public void A_storage_id_that_does_not_name_a_snapshot_is_refused(string storageId)
	{
		Assert.ThrowsAsync<ArgumentException>(() => _store.OpenSnapshotAsync(storageId, _key));
	}

	private SnapshotRequest Request(BackupManifest? manifest = null)
	{
		return new SnapshotRequest
		{
			Manifest = manifest ?? new BackupManifest(),
			Files = [.. _files.Select(file => Sources.Of(file.Key, file.Value))]
		};
	}

	private Task<SnapshotDraft> Prepare()
	{
		return _store.PrepareSnapshotAsync(Request(), _key);
	}

	private async Task<StoredSnapshot> Snapshot(BackupManifest? manifest = null)
	{
		await using var draft = await _store.PrepareSnapshotAsync(Request(manifest), _key);

		return await draft.CommitAsync();
	}

	private byte[] Seed(string path, int length)
	{
		var content = RandomNumberGenerator.GetBytes(length);
		_files[path] = content;

		return content;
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

	// Rebuilds the snapshot as someone holding the key could, with an index of their choosing.
	private async Task RewriteIndex(StoredSnapshot snapshot, Action<ContentIndex> change)
	{
		ContentIndex index;
		await using (var content = await _store.OpenSnapshotAsync(snapshot.StorageId, _key))
		{
			index = content.Index;
		}

		change(index);
		await WriteIndex(snapshot, SnapshotJson.Serialize(index));
	}

	private async Task WriteIndex(StoredSnapshot snapshot, byte[] index)
	{
		var storeFolder = Path.Combine(_root, "storage", "store", snapshot.StoreId.ToString("N"));
		var document = SnapshotJson.TryDeserialize<StoreDocument>(
			await File.ReadAllBytesAsync(Path.Combine(storeFolder, "store.json")))!;
		var storeKey = document.TryOpen(_key)!;
		using var keys = StoreKeys.Derive(storeKey, _key.Format);

		await using var destination = File.Create(StoragePath(snapshot.StorageId));
		await SnapshotFile.Write(destination,
			snapshot.Manifest!,
			index,
			keys,
			CancellationToken.None);
	}

	private void Tamper(string storageId, Action<byte[]> change)
	{
		var path = StoragePath(storageId);
		File.WriteAllBytes(path,
			Zip.Rewrite(File.ReadAllBytes(path),
				"payload.enc",
				payload =>
				{
					change(payload);
					return payload;
				}));
	}

	private string StoragePath(string storageId)
	{
		return Path.Combine(_root, "storage", storageId.Replace('/', Path.DirectorySeparatorChar));
	}

	private List<string> StoreFolders()
	{
		var stores = Path.Combine(_root, "storage", "store");

		return Directory.Exists(stores) ? [.. Directory.GetDirectories(stores)] : [];
	}

	private List<string> ObjectFiles()
	{
		return
		[
			.. StoreFolders()
				.Select(folder => Path.Combine(folder, "objects"))
				.Where(Directory.Exists)
				.SelectMany(Directory.GetFiles)
				.Order(StringComparer.Ordinal)
		];
	}
}
