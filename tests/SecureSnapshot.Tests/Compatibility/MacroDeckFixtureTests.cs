using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecureSnapshot.Archives;
using SecureSnapshot.Storage;
using SecureSnapshot.Store;

namespace SecureSnapshot.Tests.Compatibility;

// The fixtures were written by Macro Deck's own backup code (archive, content store and recovery key
// format) with the key 00 01 .. 1f. They must keep reading unchanged; never regenerate them.
[TestFixture]
public class MacroDeckFixtureTests
{
	private static readonly string _fixtures = Path.Combine(TestContext.CurrentContext.TestDirectory,
		"Fixtures",
		"MacroDeck");

	private static readonly byte[] _keyBytes = [.. Enumerable.Range(0, 32).Select(value => (byte)value)];

	private string _work = null!;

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
	public void The_recovery_key_id_and_export_match_what_Macro_Deck_derives()
	{
		using var vectors = JsonDocument.Parse(File.ReadAllText(Path.Combine(_fixtures, "recovery-key.json")));
		var root = vectors.RootElement;
		using var key = RecoveryKey.FromBytes(SnapshotFormat.MacroDeck,
			Convert.FromHexString(root.GetProperty("recoveryKey").GetString()!));

		var parsed = RecoveryKey.TryParse(SnapshotFormat.MacroDeck,
			root.GetProperty("export").GetString(),
			out var imported,
			out _);
		using (imported)
		{
			var importedBytes = new byte[RecoveryKey.Length];
			imported?.CopyTo(importedBytes);

			Assert.Multiple(() =>
			{
				Assert.That(key.Id, Is.EqualTo(root.GetProperty("recoveryKeyId").GetString()));
				Assert.That(key.Export(), Is.EqualTo(root.GetProperty("export").GetString()));
				Assert.That(parsed, Is.True);
				Assert.That(importedBytes, Is.EqualTo(_keyBytes));
			});
		}
	}

	[Test]
	public async Task A_Macro_Deck_archive_restores_byte_for_byte_with_its_fields_kept()
	{
		using var key = RecoveryKey.FromBytes(SnapshotFormat.MacroDeck, _keyBytes);
		await using var archive = File.OpenRead(Path.Combine(_fixtures, "archive.macroDeckBackup"));

		await using var content = await BackupArchive.OpenAsync(archive, key, _work);
		var target = Path.Combine(_work, "restored");
		await content.ExtractAsync(target);
		var database = await File.ReadAllBytesAsync(Path.Combine(target, "db", "database.db"));
		var profile = await File.ReadAllTextAsync(Path.Combine(target, "profiles", "main.json"));
		var icon = await File.ReadAllBytesAsync(Path.Combine(target, "icons", "pack", "a.png"));

		Assert.Multiple(() =>
		{
			Assert.That(content.Manifest.BackupId, Is.EqualTo(Guid.Parse("11111111-1111-1111-1111-111111111111")));
			Assert.That(content.Manifest.Properties!["macroDeckVersion"].GetString(), Is.EqualTo("3.0.0-harness"));
			Assert.That(content.Index.Entries[0].Properties!["component"].GetString(), Is.Not.Empty);
			Assert.That(content.Index.Properties!.ContainsKey("components"), Is.True);
			Assert.That(content.Index.Skipped.Single().Path, Is.EqualTo("plugins/locked.dll"));
			Assert.That(database, Is.EqualTo(Pattern(50_000, 1)));
			Assert.That(profile, Is.EqualTo("{\"name\":\"Main\",\"rows\":3}"));
			Assert.That(icon, Is.EqualTo(Pattern(70_000, 7)));
		});
	}

	[Test]
	public async Task Both_snapshots_of_a_Macro_Deck_store_restore_and_verify()
	{
		using var store = OpenStoreCopy();
		using var key = RecoveryKey.FromBytes(SnapshotFormat.MacroDeck, _keyBytes);

		var snapshots = (await store.ListSnapshotsAsync()).OrderBy(snapshot => snapshot.StorageId).ToList();
		var first = await ReadAll(store, snapshots[0], key);
		var second = await ReadAll(store, snapshots[1], key);
		var verified = await store.VerifySnapshotAsync(snapshots[1].StorageId, key);

		Assert.Multiple(() =>
		{
			Assert.That(snapshots.Select(snapshot => snapshot.Manifest!.BackupId),
				Is.EqualTo(new[]
				{
					Guid.Parse("22222222-2222-2222-2222-222222222222"),
					Guid.Parse("33333333-3333-3333-3333-333333333333")
				}));
			Assert.That(first[ContentIndex.DatabasePath], Is.EqualTo(Pattern(50_000, 1)));
			Assert.That(Encoding.UTF8.GetString(first["profiles/main.json"]),
				Is.EqualTo("{\"name\":\"Main\",\"rows\":3}"));
			Assert.That(second[ContentIndex.DatabasePath], Is.EqualTo(Pattern(50_000, 2)));
			Assert.That(Encoding.UTF8.GetString(second["profiles/main.json"]),
				Is.EqualTo("{\"name\":\"Main\",\"rows\":4}"));
			Assert.That(second["scripts/copy-of-hello.js"], Is.EqualTo(second["scripts/hello.js"]));
			Assert.That(second["icons/pack/a.png"], Is.EqualTo(Pattern(70_000, 7)));
			Assert.That(verified.IsIntact, Is.True);
		});
	}

	[Test]
	public async Task A_snapshot_added_to_a_Macro_Deck_store_reuses_its_store_and_its_content()
	{
		using var store = OpenStoreCopy();
		using var key = RecoveryKey.FromBytes(SnapshotFormat.MacroDeck, _keyBytes);
		var unchanged = new SnapshotRequest
		{
			Manifest = new BackupManifest(),
			Database = Source("db", Pattern(50_000, 2)),
			Files = [Source("icons/pack/a.png", Pattern(70_000, 7))]
		};

		await using var draft = await store.PrepareSnapshotAsync(unchanged, key);
		var newBytes = draft.NewBytes;
		var added = await draft.CommitAsync();
		var collected = await store.CollectGarbageAsync(key);

		Assert.Multiple(() =>
		{
			Assert.That(newBytes, Is.Zero);
			Assert.That(added.StoreId, Is.EqualTo(Guid.Parse("19423c4547344d64b322bdf0a5bc017b")));
			Assert.That(collected.RemovedObjects, Is.Zero);
			Assert.That(collected.SkippedStores, Is.Empty);
		});
	}

	private SnapshotStore OpenStoreCopy()
	{
		var storage = Path.Combine(_work, "storage");
		foreach (var file in Directory.GetFiles(Path.Combine(_fixtures, "store"), "*", SearchOption.AllDirectories))
		{
			var target = Path.Combine(storage, "store", Path.GetRelativePath(Path.Combine(_fixtures, "store"), file));
			Directory.CreateDirectory(Path.GetDirectoryName(target)!);
			File.Copy(file, target);
		}

		return new SnapshotStore(new LocalStorageProvider(storage),
			SnapshotFormat.MacroDeck,
			Path.Combine(_work, "work"));
	}

	private static async Task<Dictionary<string, byte[]>> ReadAll(
		SnapshotStore store,
		StoredSnapshot snapshot,
		RecoveryKey key)
	{
		await using var content = await store.OpenSnapshotAsync(snapshot.StorageId, key);
		var files = new Dictionary<string, byte[]>(StringComparer.Ordinal);
		foreach (var entry in content.Index.Entries.Append(content.Index.Database!))
		{
			await using var stream = await content.OpenEntryAsync(entry);
			using var buffer = new MemoryStream();
			await stream.CopyToAsync(buffer);
			files[ReferenceEquals(entry, content.Index.Database) ? ContentIndex.DatabasePath : entry.Path]
				= buffer.ToArray();
		}

		return files;
	}

	private static SnapshotSource Source(string path, byte[] content)
	{
		return new SnapshotSource(path, _ => ValueTask.FromResult<Stream>(new MemoryStream(content)));
	}

	// The deterministic content the fixture generator wrote.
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
