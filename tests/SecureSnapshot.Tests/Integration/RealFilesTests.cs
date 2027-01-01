using System.Security.Cryptography;
using System.Text;
using SecureSnapshot.Archives;
using SecureSnapshot.Storage;
using SecureSnapshot.Store;
using SecureSnapshot.Tests.TestSupport;

namespace SecureSnapshot.Tests.Integration;

[TestFixture]
public class RealFilesTests
{
	private string _root = null!;
	private string _data = null!;
	private string _keyText = null!;

	[SetUp]
	public void SetUp()
	{
		_root = Path.Combine(Path.GetTempPath(), "securesnapshot-tests", Guid.NewGuid().ToString("N"));
		_data = Path.Combine(_root, "data");
		using var key = RecoveryKey.Generate(Formats.App);
		_keyText = key.Export();

		FileTree.Write(_data, "settings.json", Encoding.UTF8.GetBytes("""{"theme":"dark"}"""));
		FileTree.Write(_data, "empty.txt", []);
		FileTree.Write(_data, "logs/2026/12/app.log", Encoding.UTF8.GetBytes(new string('x', 200_000)));
		FileTree.Write(_data, "media/Übergröße – 日本語.bin", RandomNumberGenerator.GetBytes(70_000));
		FileTree.Write(_data, "media/video.mp4", RandomNumberGenerator.GetBytes(3 * 1024 * 1024 + 17));
		FileTree.Write(_data, ".hidden/no extension", RandomNumberGenerator.GetBytes(1));
	}

	[TearDown]
	public void TearDown()
	{
		if (Directory.Exists(_root))
		{
			Directory.Delete(_root, true);
		}
	}

	[Test]
	public async Task A_folder_comes_back_from_an_archive_file_with_only_the_written_down_key()
	{
		var archive = Path.Combine(_root, "backup.snapshot");
		using (var key = ReadKey())
		{
			await using var destination = File.Create(archive);
			await BackupArchive.WriteAsync(destination,
				new ArchiveWriteRequest { Manifest = new BackupManifest(), Files = FileTree.Sources(_data) },
				key);
		}

		var original = FileTree.Read(_data);
		Directory.Delete(_data, true);

		using var writtenDown = ReadKey();
		await using var source = File.OpenRead(archive);
		await using var content = await BackupArchive.OpenAsync(source, writtenDown, Path.Combine(_root, "work"));
		await content.ExtractAsync(_data);

		Assert.That(FileTree.Read(_data), Is.EquivalentTo(original));
	}

	[Test]
	public async Task Every_day_of_a_changing_folder_comes_back_after_restarts_and_cleaning_up()
	{
		var days = new List<(string StorageId, Dictionary<string, byte[]> Files)> { await BackUp() };

		FileTree.Write(_data, "settings.json", Encoding.UTF8.GetBytes("""{"theme":"light"}"""));
		File.AppendAllText(Path.Combine(_data, "logs/2026/12/app.log"), "one more line");
		days.Add(await BackUp());

		File.Move(Path.Combine(_data, "media/video.mp4"), Path.Combine(_data, "media/renamed.mp4"));
		File.Delete(Path.Combine(_data, "empty.txt"));
		days.Add(await BackUp());

		Directory.Delete(Path.Combine(_data, "media"), true);
		FileTree.Write(_data, "media", RandomNumberGenerator.GetBytes(5_000));
		days.Add(await BackUp());

		await ExpectRestores(days);

		using (var store = OpenStore())
		using (var key = ReadKey())
		{
			await store.DeleteSnapshotAsync(days[0].StorageId);
			await store.DeleteSnapshotAsync(days[2].StorageId);
			var collected = await store.CollectGarbageAsync(key);
			Assert.That(collected.SkippedStores, Is.Empty);
		}

		await ExpectRestores([days[1], days[3]]);
	}

	[Test]
	public async Task Renaming_and_copying_large_files_takes_no_space_in_the_storage()
	{
		await BackUp();
		var before = ObjectBytes();

		File.Move(Path.Combine(_data, "media/video.mp4"), Path.Combine(_data, "renamed.mp4"));
		File.Copy(Path.Combine(_data, "renamed.mp4"), Path.Combine(_data, "copy.mp4"));
		await BackUp();

		Assert.That(ObjectBytes(), Is.EqualTo(before));
	}

	[Test]
	public async Task A_file_another_program_holds_open_is_skipped_and_the_rest_comes_back()
	{
		var expected = FileTree.Read(_data);
		expected.Remove("settings.json");
		using var store = OpenStore();
		using var key = ReadKey();

		StoredSnapshot snapshot;
		await using (new FileStream(Path.Combine(_data, "settings.json"),
			FileMode.Open,
			FileAccess.ReadWrite,
			FileShare.None))
		{
			await using var draft = await store.PrepareSnapshotAsync(Request(), key);
			snapshot = await draft.CommitAsync();
		}

		await using var content = await store.OpenSnapshotAsync(snapshot.StorageId, key);
		var target = Path.Combine(_root, "restored");
		await content.ExtractAsync(target);

		Assert.Multiple(() =>
		{
			Assert.That(content.Index.Skipped.Select(skipped => skipped.Path), Is.EqualTo(["settings.json"]));
			Assert.That(FileTree.Read(target), Is.EquivalentTo(expected));
		});
	}

	// The storage is copied like a user copies it to another drive, and the original is gone.
	[Test]
	public async Task A_copied_storage_folder_restores_on_its_own()
	{
		var day = await BackUp();
		var copy = Path.Combine(_root, "other drive");
		FileTree.Copy(StorageDirectory, copy);
		Directory.Delete(StorageDirectory, true);
		Directory.Move(copy, StorageDirectory);

		await ExpectRestores([day]);
	}

	private string StorageDirectory => Path.Combine(_root, "storage");

	private async Task<(string StorageId, Dictionary<string, byte[]> Files)> BackUp()
	{
		using var store = OpenStore();
		using var key = ReadKey();
		await using var draft = await store.PrepareSnapshotAsync(Request(), key);
		var snapshot = await draft.CommitAsync();

		return (snapshot.StorageId, FileTree.Read(_data));
	}

	private async Task ExpectRestores(IReadOnlyList<(string StorageId, Dictionary<string, byte[]> Files)> days)
	{
		using var store = OpenStore();
		using var key = ReadKey();
		var listed = await store.ListSnapshotsAsync();
		Assert.That(listed.Select(snapshot => snapshot.StorageId),
			Is.EquivalentTo(days.Select(day => day.StorageId)));

		foreach (var (storageId, files) in days)
		{
			var target = Path.Combine(_root, "restored", Guid.NewGuid().ToString("N"));
			await using var content = await store.OpenSnapshotAsync(storageId, key);
			await content.ExtractAsync(target);
			var verified = await store.VerifySnapshotAsync(storageId, key);

			Assert.Multiple(() =>
			{
				Assert.That(FileTree.Read(target), Is.EquivalentTo(files), storageId);
				Assert.That(verified.IsIntact, Is.True, storageId);
			});
		}
	}

	private SnapshotRequest Request()
	{
		return new SnapshotRequest { Manifest = new BackupManifest(), Files = FileTree.Sources(_data) };
	}

	private SnapshotStore OpenStore()
	{
		return new SnapshotStore(new LocalStorageProvider(StorageDirectory),
			Formats.App,
			Path.Combine(_root, "work"));
	}

	private RecoveryKey ReadKey()
	{
		Assert.That(RecoveryKey.TryParse(Formats.App, _keyText, out var key, out _), Is.True);

		return key!;
	}

	private long ObjectBytes()
	{
		return Directory.EnumerateFiles(StorageDirectory, "*", SearchOption.AllDirectories)
			.Where(file => Path.GetFileName(Path.GetDirectoryName(file)) == "objects")
			.Sum(file => new FileInfo(file).Length);
	}
}
