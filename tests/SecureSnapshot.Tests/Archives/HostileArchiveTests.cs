using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using SecureSnapshot.Archives;
using SecureSnapshot.Tests.TestSupport;

namespace SecureSnapshot.Tests.Archives;

// Archives someone with the key made to break the reader: everything below the encryption is theirs to choose.
[TestFixture]
public partial class HostileArchiveTests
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
	public async Task A_payload_zip_damaged_at_any_byte_fails_only_as_a_damaged_backup()
	{
		var payload = Zip.Create([("files/a.txt", "content"u8.ToArray()), ("content.json", Index("a.txt", "content"))]);

		await Parallel.ForEachAsync(Damage.Of(payload),
			async (damaged, _) =>
			{
				try
				{
					await ReadAll(ForeignArchive.Build(_key, damaged.Bytes));
				}
				catch (SecureSnapshotException)
				{
				}
				catch (Exception e)
				{
					Assert.Fail($"{damaged.Description}: {e}");
				}
			});

		Assert.That(Directory.GetFiles(_work), Is.Empty, "decrypted payloads left behind");
	}

	[Test]
	public async Task An_index_with_any_value_replaced_fails_only_as_a_damaged_backup()
	{
		var index = Encoding.UTF8.GetString(Index("a.txt", "content"));
		string[] replacements =
		[
			"null", "true", "-1", "1e400", "1.5", "9223372036854775807", "9223372036854775808", "\"\"", "\"\\ud800\"",
			"\"\\u0000\"", "[]", "{}", "[null]", new('[', 100_000), "\"" + new string('x', 100_000) + "\""
		];

		foreach (Match value in JsonValue().Matches(index))
		{
			foreach (var replacement in replacements)
			{
				var changed = index[..value.Index] + replacement + index[(value.Index + value.Length)..];
				try
				{
					var payload = Zip.Create([
						("files/a.txt", "content"u8.ToArray()), ("content.json", Encoding.UTF8.GetBytes(changed))
					]);
					await ReadAll(ForeignArchive.Build(_key, payload));
				}
				catch (SecureSnapshotException)
				{
				}
				catch (Exception e)
				{
					Assert.Fail($"{value.Value} replaced by {replacement[..Math.Min(20, replacement.Length)]}: {e}");
				}
			}
		}
	}

	[TestCase("""{"formatVersion":1,"formatVersion":2,"backupId":"00000000-0000-0000-0000-000000000000"}""")]
	[TestCase("""{"formatVersion":1,"createdAt":"9999-12-31T23:59:59.9999999-14:00"}""")]
	[TestCase("""{"formatVersion":1,"backupId":"\ud800"}""")]
	[TestCase("""{"formatVersion":1,"encryption":[]}""")]
	public async Task A_manifest_no_writer_makes_is_read_or_refused_without_another_error(string json)
	{
		var archive = Zip.Create([("manifest.json", Encoding.UTF8.GetBytes(json)), ("payload.enc", new byte[200])]);

		await BackupArchive.ReadManifestAsync(new MemoryStream(archive));

		Assert.ThrowsAsync<SecureSnapshotException>(() => Open(archive));
	}

	[TestCase("""{"formatVersion":2,"createdAt":{"new":"shape"}}""")]
	[TestCase("""{"formatVersion":2147483648}""")]
	public async Task A_manifest_of_a_newer_version_is_reported_as_unsupported_when_opened(string json)
	{
		var archive = Zip.Create([("manifest.json", Encoding.UTF8.GetBytes(json)), ("payload.enc", new byte[200])]);

		var manifest = await BackupArchive.ReadManifestAsync(new MemoryStream(archive));
		var error = Assert.ThrowsAsync<SecureSnapshotException>(() => Open(archive));

		Assert.Multiple(() =>
		{
			Assert.That(manifest, Is.Null);
			Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.Unsupported));
		});
	}

	[Test]
	public async Task A_manifest_nested_endlessly_is_no_manifest()
	{
		var manifest = Encoding.UTF8.GetBytes(new string('[', 200_000));
		var archive = Zip.Create([("manifest.json", manifest), ("payload.enc", new byte[200])]);

		Assert.That(await BackupArchive.ReadManifestAsync(new MemoryStream(archive)), Is.Null);
	}

	// 300 MB of zeros in 300 KB. The size the ZIP declares is either true or a small lie.
	[Test]
	public async Task A_manifest_that_inflates_endlessly_is_not_read([Values(null, 100u)] uint? declaredSize)
	{
		var archive = Zip.Create([("manifest.json", new byte[300 << 20]), ("payload.enc", new byte[200])]);
		DeclareSize(archive, "manifest.json", declaredSize);
		var before = GC.GetAllocatedBytesForCurrentThread();

		var manifest = await BackupArchive.ReadManifestAsync(new MemoryStream(archive));

		Assert.Multiple(() =>
		{
			Assert.That(manifest, Is.Null);
			Assert.That(GC.GetAllocatedBytesForCurrentThread() - before, Is.LessThan(20 << 20));
		});
	}

	[Test]
	public void An_index_that_inflates_beyond_its_limit_is_refused([Values(null, 100u)] uint? declaredSize)
	{
		var index = Encoding.UTF8.GetBytes("{\"entries\":[" + new string(' ', 5 << 20) + "]}");
		var payload = Zip.Create([("content.json", index)]);
		DeclareSize(payload, "content.json", declaredSize);
		var limits = SnapshotLimits.Default with { MaxContentIndexBytes = 100_000 };

		var error = Assert.ThrowsAsync<SecureSnapshotException>(()
			=> BackupArchive.OpenAsync(new MemoryStream(ForeignArchive.Build(_key, payload)), _key, _work, limits));

		Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.TooLarge).Or.EqualTo(SecureSnapshotError.Corrupt));
	}

	// Which of two entries with one name counts must not differ between what is authenticated and what is used.
	[Test]
	public async Task A_second_manifest_or_payload_never_replaces_the_authentic_one(
		[Values("manifest.json", "payload.enc")]
		string name,
		[Values] bool first)
	{
		var archive = ForeignArchive.Build(_key, Zip.Create([("content.json", "{\"entries\":[]}"u8.ToArray())]));
		await using var original = await Open(archive);
		var entries = Zip.Names(archive).Select(entry => (entry, Zip.Read(archive, entry))).ToList();
		var forged = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(Zip.Read(archive, "manifest.json"))
			.Replace(original.Manifest.BackupId.ToString(), Guid.Empty.ToString()));
		entries.Insert(first ? 0 : entries.Count, (name, name == "manifest.json" ? forged : new byte[200]));

		try
		{
			await using var content = await Open(Zip.Create(entries));
			Assert.That(content.Manifest.BackupId, Is.EqualTo(original.Manifest.BackupId));
		}
		catch (SecureSnapshotException)
		{
		}
	}

	[Test]
	public void Sizes_that_overflow_together_are_refused()
	{
		var limits = SnapshotLimits.Default with { MaxEntryBytes = long.MaxValue, MaxArchiveBytes = long.MaxValue };
		var archive = ForeignArchive.Build(_key,
			$$"""
			  {"entries":[{"path":"a","size":{{long.MaxValue}},"sha256":"00"},
			  {"path":"b","size":{{long.MaxValue}},"sha256":"00"},{"path":"c","size":2,"sha256":"00"}]}
			  """);

		var error = Assert.ThrowsAsync<SecureSnapshotException>(()
			=> BackupArchive.OpenAsync(new MemoryStream(archive), _key, _work, limits));

		Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.TooLarge));
	}

	[Test]
	public async Task Exactly_as_many_entries_as_allowed_open_again_and_one_more_is_refused()
	{
		var limits = SnapshotLimits.Default with { MaxEntries = 10 };

		ArchiveWriteRequest Request(int count)
		{
			return new ArchiveWriteRequest
			{
				Manifest = new BackupManifest(),
				Files = [.. Enumerable.Range(0, count).Select(i => Sources.Of($"{i}", ""))],
				Limits = limits
			};
		}

		using var archive = new MemoryStream();
		await BackupArchive.WriteAsync(archive, Request(10), _key);
		archive.Position = 0;
		await using var content = await BackupArchive.OpenAsync(archive, _key, _work, limits);
		var error = Assert.ThrowsAsync<SecureSnapshotException>(()
			=> BackupArchive.WriteAsync(new MemoryStream(), Request(11), _key));

		Assert.Multiple(() =>
		{
			Assert.That(content.Index.Entries, Has.Count.EqualTo(10));
			Assert.That(error.Error, Is.EqualTo(SecureSnapshotError.TooLarge));
		});
	}

	// A device name would take the content and keep nothing, or block. Refused or a real file, never in between.
	[TestCase("NUL")]
	[TestCase("con.txt")]
	[TestCase("folder/aux")]
	[TestCase("COM1")]
	[TestCase("lpt1.log")]
	[TestCase("PRN ")]
	[TestCase("nul.")]
	[TestCase("a\uff0fb")]
	[TestCase("\uff0e\uff0e/a")]
	[TestCase("..\u2215a")]
	public async Task A_name_with_another_meaning_becomes_a_file_in_the_directory_or_is_refused(string name)
	{
		var target = Path.Combine(_work, "restored");
		await using var content = await Open(ForeignArchive.Build(_key,
			Zip.Create([("files/" + name, "content"u8.ToArray()), ("content.json", Index(name, "content"))])));

		try
		{
			await content.ExtractAsync(target);
		}
		catch (Exception e) when (e is SecureSnapshotException or IOException)
		{
			Assert.That(!Directory.Exists(target) || Directory.GetFiles(target, "*", SearchOption.AllDirectories) is [],
				Is.True);
			return;
		}

		var file = Directory.GetFiles(target, "*", SearchOption.AllDirectories).Single();
		Assert.Multiple(() =>
		{
			Assert.That(File.ReadAllText(file), Is.EqualTo("content"));
			Assert.That(Path.GetRelativePath(target, file).Replace('\\', '/'), Is.EqualTo(name));
		});
	}

	[Test]
	public async Task Entries_read_in_turns_do_not_mix()
	{
		var contents = Enumerable.Range(0, 3)
			.Select(i => RandomNumberGenerator.GetBytes(200_000 + i))
			.ToArray();
		using var archive = new MemoryStream();
		await BackupArchive.WriteAsync(archive,
			new ArchiveWriteRequest
			{
				Manifest = new BackupManifest(),
				Files = [.. contents.Select((content, i) => Sources.Of($"{i}.bin", content))]
			},
			_key);
		await using var opened = await Open(archive.ToArray());
		var streams = opened.Index.Entries.Select(entry => opened.OpenEntryAsync(entry).Result).ToList();
		var read = streams.Select(_ => new MemoryStream()).ToList();
		var buffer = new byte[9_999];

		for (var open = true; open;)
		{
			open = false;
			for (var i = 0; i < streams.Count; i++)
			{
				var count = await streams[i].ReadAsync(buffer);
				read[i].Write(buffer, 0, count);
				open |= count > 0;
			}
		}

		Assert.That(read.Select(stream => stream.ToArray()), Is.EqualTo(contents));
	}

	[Test]
	public async Task A_cancelled_extraction_frees_its_files_and_the_backup_extracts_again()
	{
		using var archive = new MemoryStream();
		await BackupArchive.WriteAsync(archive,
			new ArchiveWriteRequest
			{
				Manifest = new BackupManifest(),
				Files = [Sources.Of("a.txt", "a"), Sources.Of("b.txt", "b"), Sources.Of("c.txt", "c")]
			},
			_key);
		await using var content = await Open(archive.ToArray());
		using var cancellation = new CancellationTokenSource();
		var cancelled = Path.Combine(_work, "cancelled");
		var complete = Path.Combine(_work, "complete");

		Assert.CatchAsync<OperationCanceledException>(()
			=> content.ExtractAsync(cancelled, new CancelAfter(2, cancellation), cancellation.Token));
		Directory.Delete(cancelled, true);
		await content.ExtractAsync(complete);

		Assert.That(Directory.GetFiles(complete).Order().Select(File.ReadAllText), Is.EqualTo(new[] { "a", "b", "c" }));
	}

	private static byte[] Index(string path, string content)
	{
		var hash = ForeignArchive.Sha256(Encoding.UTF8.GetBytes(content));

		var json = $$$"""
					  {"entries":[{"path":"{{{path}}}","size":{{{content.Length}}},"sha256":"{{{hash}}}","contentId":null,
					  "storedLength":null,"own":7}],"skipped":[{"path":"b","reason":"c"}],"own":{"x":1}}
					  """;

		return Encoding.UTF8.GetBytes(json);
	}

	// Overwrites the uncompressed size in the central directory, which is what a reader is told.
	private static void DeclareSize(byte[] zip, string name, uint? size)
	{
		if (size is null)
		{
			return;
		}

		var directoryName = zip.AsSpan().LastIndexOf(Encoding.ASCII.GetBytes(name));
		BinaryPrimitives.WriteUInt32LittleEndian(zip.AsSpan(directoryName - 46 + 24), size.Value);
	}

	private async Task ReadAll(byte[] archive)
	{
		await using var content = await Open(archive);
		foreach (var entry in content.Index.Entries)
		{
			await using var stream = await content.OpenEntryAsync(entry);
			await Sources.ReadAll(stream);
		}
	}

	private Task<BackupContent> Open(byte[] archive)
	{
		return BackupArchive.OpenAsync(new MemoryStream(archive), _key, _work);
	}

	// The values of the index above: what follows a colon and is a string, a number or a literal.
	[GeneratedRegex("""(?<=":)("[^"]*"|\d+|null)""")]
	private static partial Regex JsonValue();

	private sealed class CancelAfter(int reports, CancellationTokenSource cancellation) : IProgress<long>
	{
		private int _reports;

		public void Report(long value)
		{
			if (++_reports == reports)
			{
				cancellation.Cancel();
			}
		}
	}
}
