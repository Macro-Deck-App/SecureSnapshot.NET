using System.Text;
using System.Text.Json;
using SecureSnapshot.Internal;
using SecureSnapshot.Storage;

namespace SecureSnapshot.Store;

/// <summary>
/// A snapshot that has been scanned but not written. It holds the store's lock until it is committed or
/// disposed, so dispose it on every path.
/// </summary>
public sealed class SnapshotDraft : IAsyncDisposable
{
	private readonly SnapshotStore _owner;
	private readonly OpenStore _store;
	private readonly SnapshotRequest _request;
	private readonly List<Item> _items;
	private readonly StoreContents _contents;
	private readonly Dictionary<string, long> _objects;

	private bool _finished;

	internal SnapshotDraft(
		SnapshotStore owner,
		OpenStore store,
		SnapshotRequest request,
		List<Item> items,
		StoreContents contents,
		Dictionary<string, long> objects,
		long newBytes,
		int newObjects)
	{
		_owner = owner;
		_store = store;
		_request = request;
		_items = items;
		_contents = contents;
		_objects = objects;
		NewBytes = newBytes;
		NewObjects = newObjects;
	}

	/// <summary>
	/// Plaintext bytes of content the store does not hold yet, counted once per distinct content. What the
	/// commit writes is about this much, less what compression saves.
	/// </summary>
	public long NewBytes { get; }

	/// <summary>
	/// Distinct contents the store does not hold yet. The commit opens one source for each, unless a source
	/// changed since it was scanned.
	/// </summary>
	public int NewObjects { get; }

	/// <summary>
	/// Plaintext bytes of everything the snapshot refers to.
	/// </summary>
	public long ContentBytes => _items.Where(item => !item.Skipped).Sum(item => item.Size);

	/// <summary>
	/// Encrypts and writes the new content, reads each new object back to authenticate it, and only then
	/// writes the snapshot file. A failure before that last step leaves no snapshot behind, only objects that
	/// garbage collection removes and that no later snapshot trusts.
	/// </summary>
	/// <remarks>
	/// A source that changed since it was scanned is stored as it reads now. One that can no longer be opened
	/// is recorded as skipped, unless it is required.
	/// </remarks>
	/// <exception cref="InvalidOperationException">
	/// The manifest was already used for another snapshot, the application's fields in the manifest or the index
	/// keep it from reading back as it was written, or <see cref="SnapshotRequest.CompleteIndex"/> changed more
	/// than those fields.
	/// </exception>
	public async Task<StoredSnapshot> CommitAsync(
		IProgress<long>? bytesWritten = null,
		CancellationToken cancellationToken = default)
	{
		ObjectDisposedException.ThrowIf(_finished, this);
		_finished = true;

		string? workDirectory = null;
		try
		{
			workDirectory = _owner.CreateWorkDirectory();
			var written = await WriteNewContent(workDirectory, bytesWritten, cancellationToken);
			await ValidateNewContent(written, cancellationToken);

			var index = BuildIndex();
			var writtenIndex = new WrittenIndex(index);
			_request.CompleteIndex?.Invoke(index);
			var limits = _owner.Options.Limits;
			var indexBytes
				= Container.SerializeIndex(index, writtenIndex, _owner.Format, limits, limits.MaxSnapshotBytes);

			var manifest = _request.Manifest;
			manifest.RecoveryKeyId = _store.RecoveryKeyId;
			manifest.Encryption = new ManifestEncryption();

			var stagedPath = Path.Combine(workDirectory, "snapshot");
			await using (var staged = new FileStream(stagedPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
			{
				await SnapshotFile.Write(staged, manifest, indexBytes, _store.Keys, cancellationToken);
				await staged.FlushAsync(cancellationToken);
				staged.Flush(true);
			}

			var storageId = _owner.SnapshotId(_store, manifest);
			if (_contents.Snapshots.Contains(storageId))
			{
				throw new InvalidOperationException(
					"A snapshot with this backup id and creation time exists. Use a new manifest for every snapshot.");
			}

			var stored = await WriteStaged(storageId, stagedPath, cancellationToken);

			return new StoredSnapshot(storageId, _store.StoreId, stored.Length, manifest);
		}
		finally
		{
			if (workDirectory is not null)
			{
				TryDeleteDirectory(workDirectory);
			}

			Finish();
		}
	}

	public ValueTask DisposeAsync()
	{
		if (!_finished)
		{
			_finished = true;
			Finish();
		}

		return ValueTask.CompletedTask;
	}

	internal static bool IndexIsTooLarge(List<Item> items, SnapshotLimits limits)
	{
		var bound = items.Sum(item => 6L * Encoding.UTF8.GetByteCount(item.Source.Path) + 400);
		if (bound <= limits.MaxContentIndexBytes)
		{
			return false;
		}

		var index = new ContentIndex
		{
			Entries =
			[
				.. items.Select(item => new ContentEntry
				{
					Path = item.Source.Path,
					Size = item.Size,
					ContentId = item.ContentId,
					StoredLength = long.MaxValue,
					Properties = item.Source.Properties
				})
			]
		};

		return SnapshotJson.Serialize(index).LongLength > limits.MaxContentIndexBytes;
	}

	private async Task<Dictionary<string, (long Size, long StoredLength)>> WriteNewContent(
		string workDirectory,
		IProgress<long>? bytesWritten,
		CancellationToken cancellationToken)
	{
		var written = new Dictionary<string, (long Size, long StoredLength)>(StringComparer.Ordinal);
		var stagedPath = Path.Combine(workDirectory, "object");

		foreach (var item in _items)
		{
			if (item.Skipped || item.StoredLength is not null)
			{
				continue;
			}

			cancellationToken.ThrowIfCancellationRequested();

			if (written.TryGetValue(item.ContentId, out var known))
			{
				item.StoredLength = known.StoredLength;
				continue;
			}

			await using (var source = await SnapshotStore.Reopen(item, cancellationToken))
			{
				if (source is null)
				{
					continue;
				}

				await using var staged = new FileStream(stagedPath, FileMode.Create, FileAccess.Write, FileShare.None);
				(item.ContentId, item.Size) = await ObjectCodec.Encode(source,
					staged,
					_store.Keys,
					item.Compress,
					_owner.Options.Limits.MaxEntryBytes,
					bytesWritten,
					cancellationToken);
				await staged.FlushAsync(cancellationToken);

				// On the disk before it gets its final name, so an object listed in the store is complete.
				staged.Flush(true);
			}

			if (written.TryGetValue(item.ContentId, out known))
			{
				item.StoredLength = known.StoredLength;
			}
			else if (SnapshotStore.IsStored(_contents, _objects, item.ContentId, out var storedLength))
			{
				item.StoredLength = storedLength;
			}
			else
			{
				var stored = await WriteStaged(_store.ObjectId(item.ContentId), stagedPath, cancellationToken);
				item.StoredLength = stored.Length;
				written[item.ContentId] = (item.Size, stored.Length);
			}
		}

		return written;
	}

	private async Task ValidateNewContent(
		Dictionary<string, (long Size, long StoredLength)> written,
		CancellationToken cancellationToken)
	{
		var buffer = new byte[81_920];

		foreach (var (contentId, content) in written)
		{
			cancellationToken.ThrowIfCancellationRequested();

			await using var stream = await _owner.OpenObject(_store, contentId, content.Size, cancellationToken);
			while (await stream.ReadAsync(buffer, cancellationToken) > 0)
			{
			}
		}
	}

	private ContentIndex BuildIndex()
	{
		var index = new ContentIndex();

		foreach (var item in _items)
		{
			if (item.Skipped)
			{
				index.Skipped.Add(new SkippedEntry { Path = item.Source.Path, Reason = "unreadable" });
				continue;
			}

			index.Entries.Add(new ContentEntry
			{
				Path = item.Source.Path,
				Size = item.Size,
				ContentId = item.ContentId,
				StoredLength = item.StoredLength,
				Properties = item.Source.Properties is null
					? null
					: new Dictionary<string, JsonElement>(item.Source.Properties)
			});
		}

		return index;
	}

	private Task<StorageObject> WriteStaged(string storageId, string stagedPath, CancellationToken cancellationToken)
	{
		return _owner.Storage.WriteAsync(new StorageWriteRequest(storageId,
				new FileInfo(stagedPath).Length,
				async (destination, token) =>
				{
					await using var source = File.OpenRead(stagedPath);
					await source.CopyToAsync(destination, token);
				})
			{
				StagedFilePath = stagedPath
			},
			cancellationToken);
	}

	private void Finish()
	{
		_store.Dispose();
		_owner.Release();
	}

	private static void TryDeleteDirectory(string directory)
	{
		try
		{
			Directory.Delete(directory, true);
		}
		catch (Exception e) when (e is IOException or UnauthorizedAccessException)
		{
		}
	}

	internal sealed class Item(SnapshotSource source)
	{
		public SnapshotSource Source { get; } = source;

		public bool Compress { get; } = EntryCompression.ShouldCompress(source.Path);

		public long Size { get; set; }

		public string ContentId { get; set; } = string.Empty;

		public long? StoredLength { get; set; }

		public bool Skipped { get; set; }
	}
}
