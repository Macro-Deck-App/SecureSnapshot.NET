using System.Security.Cryptography;
using System.Text.Json;
using SecureSnapshot.Archives;
using SecureSnapshot.Tests.TestSupport;

namespace SecureSnapshot.Tests.Archives;

[TestFixture]
public class ArchiveEdgeCaseTests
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
	public async Task An_archive_without_any_file_opens_as_an_empty_backup()
	{
		var archive = await Write([]);

		await using var content = await Open(archive);
		var target = Path.Combine(_work, "restored");
		await content.ExtractAsync(target);

		Assert.Multiple(() =>
		{
			Assert.That(content.Index.Entries, Is.Empty);
			Assert.That(Directory.EnumerateFileSystemEntries(target), Is.Empty);
		});
	}

	[Test]
	public async Task Names_that_look_internal_or_unusual_come_back_as_they_are()
	{
		string[] names =
		[
			"content.json", "manifest.json", "payload.enc", "files/files/a", ".hidden", " leading and trailing ",
			"line\nbreak", "ünïcödé/日本語.txt", "👩‍👩‍👧.png", "\u00e9", "e\u0301", "case", "CASE", "con", "a.", "a..b",
			"..c", new('x', 300), "%2e%2e", "a+b&c=d?.txt"
		];

		var archive = await Write([.. names.Select(name => Sources.Of(name, "content of " + name))]);

		await using var content = await Open(archive);
		var read = new Dictionary<string, string>(StringComparer.Ordinal);
		foreach (var entry in content.Index.Entries)
		{
			await using var stream = await content.OpenEntryAsync(entry);
			read[entry.Path] = System.Text.Encoding.UTF8.GetString(await Sources.ReadAll(stream));
		}

		Assert.That(read, Is.EquivalentTo(names.ToDictionary(name => name, name => "content of " + name)));
	}

	[TestCase("a.txt", "A.TXT")]
	[TestCase("\u00e9", "e\u0301")]
	public async Task Names_the_file_system_takes_for_one_never_overwrite_each_other(string first, string second)
	{
		var archive = await Write([Sources.Of(first, "first"), Sources.Of(second, "second")]);
		await using var content = await Open(archive);
		var target = Path.Combine(_work, "restored");

		var failed = false;
		try
		{
			await content.ExtractAsync(target);
		}
		catch (IOException)
		{
			failed = true;
		}

		var files = Directory.GetFiles(target);
		Assert.Multiple(() =>
		{
			Assert.That(files, Has.Length.EqualTo(failed ? 1 : 2));
			Assert.That(File.ReadAllText(Path.Combine(target, first)), Is.EqualTo("first"));
		});
	}

	[TestCase("a", "a/b")]
	[TestCase("x/a/b/c", "x/a")]
	public void A_path_that_is_both_a_file_and_a_folder_is_refused_when_writing(string first, string second)
	{
		Assert.ThrowsAsync<ArgumentException>(() => Write([Sources.Of(first, "1"), Sources.Of(second, "2")]));
	}

	[Test]
	public void A_path_that_utf8_cannot_hold_is_refused()
	{
		Assert.Throws<ArgumentException>(() => Sources.Of("broken\ud800name", "1"));
	}

	[Test]
	public async Task Sources_and_archives_that_arrive_a_few_bytes_at_a_time_read_completely()
	{
		var content = RandomNumberGenerator.GetBytes(50_000);
		var source = new SnapshotSource("a.bin",
			_ => ValueTask.FromResult<Stream>(new AwkwardStream(new MemoryStream(content), 999)));
		using var written = new MemoryStream();
		await BackupArchive.WriteAsync(new AwkwardStream(written), Request([source]), _key);

		await using var opened = await BackupArchive.OpenAsync(new AwkwardStream(new MemoryStream(written.ToArray())),
			_key,
			_work);
		await using var stream = await opened.OpenEntryAsync(opened.Index.Entries.Single());

		Assert.That(await Sources.ReadAll(stream), Is.EqualTo(content));
	}

	[Test]
	public async Task A_backup_whose_source_fails_midway_does_not_verify_as_an_archive()
	{
		var failing = new SnapshotSource("b.bin",
			_ => ValueTask.FromResult<Stream>(new AwkwardStream(new MemoryStream(new byte[5_000]), 999, 2_000)));
		using var written = new MemoryStream();

		Assert.ThrowsAsync<IOException>(() => BackupArchive.WriteAsync(written,
			Request([Sources.Of("a.txt", "a"), failing]),
			_key));

		await AssertUnusable(written.ToArray());
	}

	[Test]
	public async Task A_cancelled_backup_does_not_verify_as_an_archive()
	{
		using var cancellation = new CancellationTokenSource();
		var cancelling = new SnapshotSource("b.bin",
			_ =>
			{
				cancellation.Cancel();
				return ValueTask.FromResult<Stream>(new MemoryStream(new byte[100]));
			});
		using var written = new MemoryStream();

		Assert.CatchAsync<OperationCanceledException>(() => BackupArchive.WriteAsync(written,
			Request([Sources.Of("a.txt", "a"), cancelling]),
			_key,
			cancellation.Token));

		await AssertUnusable(written.ToArray());
	}

	[Test]
	public async Task A_destination_that_runs_full_reports_that_at_any_point()
	{
		var complete = await Write([Sources.Of("a.txt", "some content")]);

		for (var capacity = 0; capacity < complete.Length; capacity += 13)
		{
			using var written = new MemoryStream();
			Assert.ThrowsAsync<IOException>(() => BackupArchive.WriteAsync(new AwkwardStream(written, 999, capacity),
					Request([Sources.Of("a.txt", "some content")]),
					_key),
				$"full after {capacity} bytes");
		}
	}

	[Test]
	public async Task Content_up_to_the_archive_limit_is_either_refused_or_can_be_opened()
	{
		const int limit = 20_000;
		var limits = new SnapshotLimits { MaxArchiveBytes = limit };
		var written = 0;

		foreach (var size in Enumerable.Range(0, 60).Select(step => limit - step * 50))
		{
			using var archive = new MemoryStream();
			try
			{
				await BackupArchive.WriteAsync(archive,
					new ArchiveWriteRequest
					{
						Manifest = new BackupManifest(),
						Files = [Sources.Of("a.png", RandomNumberGenerator.GetBytes(size))],
						Limits = limits
					},
					_key);
			}
			catch (SecureSnapshotException e) when (e.Error == SecureSnapshotError.TooLarge)
			{
				continue;
			}

			archive.Position = 0;
			await using var content = await BackupArchive.OpenAsync(archive, _key, _work, limits);
			Assert.That(content.ContentBytes, Is.EqualTo(size));
			written++;
		}

		Assert.That(written, Is.Positive);
	}

	[Test]
	public async Task An_archive_refused_for_its_size_is_not_left_behind_as_a_valid_one()
	{
		using var written = new MemoryStream();
		var request = new ArchiveWriteRequest
		{
			Manifest = new BackupManifest(),
			Files =
				[new SnapshotSource("a.zip", _ => ValueTask.FromResult<Stream>(new MemoryStream(new byte[19_900])))],
			Limits = new SnapshotLimits { MaxArchiveBytes = 20_000 }
		};

		var refusal = Assert.ThrowsAsync<SecureSnapshotException>(() =>
			BackupArchive.WriteAsync(written, request, _key));

		Assert.That(refusal!.Error, Is.EqualTo(SecureSnapshotError.TooLarge));
		await AssertUnusable(written.ToArray());
	}

	[TestCaseSource(typeof(UnreadableDocuments), nameof(UnreadableDocuments.Manifests))]
	public void A_manifest_that_would_not_read_back_is_refused_when_writing(BackupManifest manifest)
	{
		UnreadableDocuments.AssertRefused(() => BackupArchive.WriteAsync(new MemoryStream(),
			new ArchiveWriteRequest { Manifest = manifest },
			_key));
	}

	[TestCaseSource(typeof(UnreadableDocuments), nameof(UnreadableDocuments.IndexChanges))]
	public void An_index_that_would_not_read_back_is_refused_when_writing(Action<ContentIndex> change)
	{
		UnreadableDocuments.AssertRefused(() => BackupArchive.WriteAsync(new MemoryStream(),
			new ArchiveWriteRequest
			{
				Manifest = new BackupManifest(),
				Files = [Sources.Of("a.txt", "a"), Sources.Of("b.txt", "b"), Sources.Unreadable("locked.txt")],
				CompleteIndex = change
			},
			_key));
	}

	[Test]
	public async Task An_archive_damaged_or_cut_at_any_byte_never_restores_something_else()
	{
		var archive = await Write([Sources.Of("a.txt", "content"), Sources.Of("b.png", "more content")]);

		await Parallel.ForEachAsync(Damage.Of(archive),
			async (damaged, _) =>
			{
				Dictionary<string, string> restored;
				try
				{
					restored = await ReadAll(damaged.Bytes);
				}
				catch (SecureSnapshotException)
				{
					return;
				}

				Assert.That(restored["a.txt"] + restored["b.png"],
					Is.EqualTo("contentmore content"),
					damaged.Description);
			});
	}

	private async Task<Dictionary<string, string>> ReadAll(byte[] archive)
	{
		await using var content = await Open(archive);
		var read = new Dictionary<string, string>(StringComparer.Ordinal);
		foreach (var entry in content.Index.Entries)
		{
			await using var stream = await content.OpenEntryAsync(entry);
			read[entry.Path] = System.Text.Encoding.UTF8.GetString(await Sources.ReadAll(stream));
		}

		return read;
	}

	private async Task AssertUnusable(byte[] archive)
	{
		await Assert.MultipleAsync(async () =>
		{
			Assert.ThrowsAsync<SecureSnapshotException>(()
				=> BackupArchive.VerifyAsync(new MemoryStream(archive), _key));
			Assert.ThrowsAsync<SecureSnapshotException>(() => Open(archive));
			await Task.CompletedTask;
		});
	}

	private async Task<byte[]> Write(IReadOnlyList<SnapshotSource> files)
	{
		using var destination = new MemoryStream();
		await BackupArchive.WriteAsync(destination, Request(files), _key);

		return destination.ToArray();
	}

	private Task<BackupContent> Open(byte[] archive)
	{
		return BackupArchive.OpenAsync(new MemoryStream(archive), _key, _work);
	}

	private static ArchiveWriteRequest Request(IReadOnlyList<SnapshotSource> files)
	{
		return new ArchiveWriteRequest { Manifest = new BackupManifest(), Files = files };
	}
}
