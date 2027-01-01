using SecureSnapshot.Storage;

namespace SecureSnapshot.Tests.Storage;

[TestFixture]
public class LocalStorageProviderTests
{
	private string _root = null!;
	private LocalStorageProvider _storage = null!;

	[SetUp]
	public void SetUp()
	{
		_root = Path.Combine(Path.GetTempPath(), "securesnapshot-tests", Guid.NewGuid().ToString("N"));
		_storage = new LocalStorageProvider(_root);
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
	public async Task A_written_object_is_listed_under_its_prefix_and_reads_back_unchanged()
	{
		await Write("store/a/objects/one", [1, 2, 3]);
		await Write("store/a/store.json", [4]);

		var objects = await List("store/a/objects/");
		var prefixes = await _storage.ListPrefixesAsync("store/").ToListAsync();
		var content = await Read("store/a/objects/one");

		Assert.Multiple(() =>
		{
			Assert.That(objects.Select(item => (item.StorageId, item.Name, item.Length)),
				Is.EqualTo(new[] { ("store/a/objects/one", "one", 3L) }));
			Assert.That(prefixes, Is.EqualTo(new[] { "store/a/" }));
			Assert.That(content, Is.EqualTo(new byte[] { 1, 2, 3 }));
		});
	}

	[Test]
	public async Task A_missing_object_opens_as_null()
	{
		Assert.That(await _storage.OpenReadAsync("store/missing"), Is.Null);
	}

	[Test]
	public async Task An_interrupted_write_leaves_the_previous_object_and_nothing_listed_beside_it()
	{
		await Write("snapshots/one", [1]);

		Assert.ThrowsAsync<IOException>(() => _storage.WriteAsync(new StorageWriteRequest("snapshots/one",
			10,
			async (stream, token) =>
			{
				await stream.WriteAsync(new byte[5], token);
				throw new IOException("disk gone");
			})));

		var objects = await List("snapshots/");
		var content = await Read("snapshots/one");

		Assert.Multiple(() =>
		{
			Assert.That(objects.Select(item => item.StorageId), Is.EqualTo(new[] { "snapshots/one" }));
			Assert.That(content, Is.EqualTo(new byte[] { 1 }));
		});
	}

	[Test]
	public async Task A_write_of_another_length_than_announced_is_refused_and_not_stored()
	{
		Assert.ThrowsAsync<IOException>(() => _storage.WriteAsync(new StorageWriteRequest("a",
			3,
			(stream, token) => stream.WriteAsync(new byte[2], token).AsTask())));

		Assert.That(await _storage.OpenReadAsync("a"), Is.Null);
	}

	[Test]
	public async Task The_staging_directory_is_never_listed_and_cannot_be_addressed()
	{
		Directory.CreateDirectory(Path.Combine(_root, LocalStorageProvider.DefaultStagingDirectoryName));
		await File.WriteAllBytesAsync(Path.Combine(_root, LocalStorageProvider.DefaultStagingDirectoryName, "x"),
			[1]);

		var prefixes = await _storage.ListPrefixesAsync("").ToListAsync();

		Assert.Multiple(() =>
		{
			Assert.That(prefixes, Is.Empty);
			Assert.ThrowsAsync<ArgumentException>(() => _storage.OpenReadAsync(".staging/x"));
		});
	}

	[TestCase("../outside")]
	[TestCase("/etc/passwd")]
	[TestCase("a/../../outside")]
	[TestCase("a//b")]
	[TestCase("a\\b")]
	public void A_storage_id_that_could_leave_the_root_is_refused(string storageId)
	{
		Assert.Multiple(() =>
		{
			Assert.ThrowsAsync<ArgumentException>(() => _storage.OpenReadAsync(storageId));
			Assert.ThrowsAsync<ArgumentException>(() => Write(storageId, [1]));
			Assert.ThrowsAsync<ArgumentException>(() => _storage.DeleteAsync(storageId));
		});
	}

	[Test]
	[Platform("Win")]
	public void A_storage_id_with_a_colon_is_refused_on_windows()
	{
		Assert.That(StorageIds.IsValid("folder/file:stream"), Is.False);
	}

	[TestCase("line\nbreak")]
	[TestCase("folder/\u001b[2Jname")]
	public void A_storage_id_with_control_characters_is_refused(string storageId)
	{
		Assert.ThrowsAsync<ArgumentException>(() => _storage.OpenReadAsync(storageId));
	}

	[Test]
	public async Task A_link_below_the_root_is_not_followed([Values("store/", "store/objects/")] string linked)
	{
		await Write("store/objects/one", [1]);
		var folder = Path.Combine(_root, linked.TrimEnd('/').Replace('/', Path.DirectorySeparatorChar));
		var target = Path.Combine(_root, "elsewhere");
		Directory.Move(folder, target);
		Directory.CreateSymbolicLink(folder, target);

		Assert.Multiple(() =>
		{
			Assert.ThrowsAsync<IOException>(() => List("store/objects/"));
			Assert.ThrowsAsync<IOException>(() => _storage.ListPrefixesAsync(linked).ToListAsync().AsTask());
			Assert.ThrowsAsync<IOException>(() => Read("store/objects/one"));
			Assert.ThrowsAsync<IOException>(() => Write("store/objects/two", [2]));
			Assert.ThrowsAsync<IOException>(() => _storage.DeleteAsync("store/objects/one"));
			Assert.That(Directory.GetFiles(target, "*", SearchOption.AllDirectories), Has.Length.EqualTo(1));
		});
	}

	[Test]
	public async Task A_linked_staging_directory_is_not_emptied()
	{
		var elsewhere = Path.Combine(_root, "elsewhere");
		Directory.CreateDirectory(elsewhere);
		await File.WriteAllBytesAsync(Path.Combine(elsewhere, "file"), [1]);
		Directory.CreateSymbolicLink(Path.Combine(_root, LocalStorageProvider.DefaultStagingDirectoryName), elsewhere);

		Assert.Multiple(() =>
		{
			Assert.Throws<IOException>(() => _storage.RemoveIncompleteWrites());
			Assert.That(Directory.GetFiles(elsewhere), Has.Length.EqualTo(1));
		});
	}

	[Test]
	public async Task The_root_itself_may_be_a_link()
	{
		await Write("store/one", [1]);
		var link = _root + "-link";
		Directory.CreateSymbolicLink(link, _root);
		try
		{
			var storage = new LocalStorageProvider(link);

			Assert.That(await storage.ListAsync("store/").ToListAsync(), Has.Count.EqualTo(1));
		}
		finally
		{
			Directory.Delete(link);
		}
	}

	[Test]
	public async Task A_staging_directory_beside_the_root_may_be_a_link()
	{
		var target = _root + "-target";
		var staging = _root + "-staging";
		Directory.CreateDirectory(target);
		Directory.CreateSymbolicLink(staging, target);
		try
		{
			var storage = new LocalStorageProvider(_root, staging);
			await storage.WriteAsync(new StorageWriteRequest("store/one",
				1,
				(destination, token) => destination.WriteAsync(new byte[] { 1 }, token).AsTask()));

			Assert.That(await storage.ListAsync("store/").ToListAsync(), Has.Count.EqualTo(1));
		}
		finally
		{
			Directory.Delete(staging);
			Directory.Delete(target, true);
		}
	}

	[Test]
	public async Task Deleting_removes_the_object_and_the_folders_it_leaves_empty()
	{
		await Write("store/a/objects/one", [1]);

		await _storage.DeleteAsync("store/a/objects/one");
		await _storage.DeleteAsync("store/a/objects/one");

		Assert.That(Directory.Exists(Path.Combine(_root, "store")), Is.False);
	}

	[Test]
	public async Task A_staged_file_on_the_same_volume_is_taken_over_as_the_object()
	{
		var staged = Path.Combine(_root, "work", "snapshot");
		Directory.CreateDirectory(Path.GetDirectoryName(staged)!);
		await File.WriteAllBytesAsync(staged, [7, 8]);

		await _storage.WriteAsync(new StorageWriteRequest("snapshots/one",
			2,
			(_, _) => throw new InvalidOperationException("The staged file should have been used."))
		{
			StagedFilePath = staged
		});

		var content = await Read("snapshots/one");

		Assert.Multiple(() =>
		{
			Assert.That(content, Is.EqualTo(new byte[] { 7, 8 }));
			Assert.That(File.Exists(staged), Is.False);
		});
	}

	[Test]
	public async Task Removing_incomplete_writes_empties_the_staging_directory()
	{
		var staging = Path.Combine(_root, LocalStorageProvider.DefaultStagingDirectoryName);
		Directory.CreateDirectory(staging);
		await File.WriteAllBytesAsync(Path.Combine(staging, "leftover"), [1]);

		_storage.RemoveIncompleteWrites();

		Assert.That(Directory.EnumerateFiles(staging), Is.Empty);
	}

	private Task<StorageObject> Write(string storageId, byte[] content)
	{
		return _storage.WriteAsync(new StorageWriteRequest(storageId,
			content.Length,
			(stream, token) => stream.WriteAsync(content, token).AsTask()));
	}

	private async Task<byte[]> Read(string storageId)
	{
		await using var stream = await _storage.OpenReadAsync(storageId);
		using var buffer = new MemoryStream();
		await stream!.CopyToAsync(buffer);

		return buffer.ToArray();
	}

	private Task<List<StorageObject>> List(string prefix)
	{
		return _storage.ListAsync(prefix).ToListAsync().AsTask();
	}
}
