namespace SecureSnapshot;

/// <summary>
/// The authenticated content of one archive or snapshot, opened with its key.
/// </summary>
/// <remarks>
/// <see cref="Manifest"/> and <see cref="Index"/> are authentic. Every stream <see cref="OpenEntryAsync"/>
/// returns checks its content against the index and throws <see cref="SecureSnapshotException"/> once the
/// recorded length has been read if it does not match; content read before that point is unverified, so
/// stage it and act on it only after the stream ended without an exception, as <see cref="ExtractAsync"/> does.
/// </remarks>
public abstract class BackupContent : IAsyncDisposable
{
	private readonly HashSet<ContentEntry> _entries;

	private protected BackupContent(BackupManifest manifest, ContentIndex index)
	{
		Manifest = manifest;
		Index = index;
		_entries = new HashSet<ContentEntry>(SnapshotEntries(index), ReferenceEqualityComparer.Instance);
	}

	public BackupManifest Manifest { get; }

	public ContentIndex Index { get; }

	public long ContentBytes => Index.Entries.Sum(entry => entry.Size) + (Index.Database?.Size ?? 0);

	/// <summary>
	/// Opens one entry of <see cref="ContentIndex.Entries"/>, or <see cref="ContentIndex.Database"/>.
	/// </summary>
	public abstract Task<Stream> OpenEntryAsync(ContentEntry entry, CancellationToken cancellationToken = default);

	/// <summary>
	/// Writes every entry to <paramref name="directory"/> under its path, and the database to
	/// <see cref="ContentIndex.DatabasePath"/>. The directory must not exist or be empty: files are created,
	/// never overwritten, so a symbolic link placed there beforehand cannot redirect a write.
	/// </summary>
	public async Task ExtractAsync(
		string directory,
		IProgress<long>? bytesWritten = null,
		CancellationToken cancellationToken = default)
	{
		if (Directory.Exists(directory) && Directory.EnumerateFileSystemEntries(directory).Any())
		{
			throw new IOException($"'{directory}' is not empty.");
		}

		Directory.CreateDirectory(directory);

		if (Index.Database is { } database)
		{
			await Extract(directory, ContentIndex.DatabasePath, database, bytesWritten, cancellationToken);
		}

		foreach (var entry in Index.Entries)
		{
			await Extract(directory, entry.Path, entry, bytesWritten, cancellationToken);
		}
	}

	public abstract ValueTask DisposeAsync();

	private protected bool Contains(ContentEntry entry)
	{
		return _entries.Contains(entry);
	}

	private static IEnumerable<ContentEntry> SnapshotEntries(ContentIndex index)
	{
		return index.Database is null ? index.Entries : index.Entries.Append(index.Database);
	}

	// Applied to every index before it is handed out: the index is input written by whoever held the key.
	private protected static void Validate(ContentIndex index, SnapshotLimits limits, long? maxTotalBytes)
	{
		if (index.Entries.Count > limits.MaxEntries)
		{
			throw new SecureSnapshotException(SecureSnapshotError.TooLarge, "The backup holds too many entries.");
		}

		var seen = new HashSet<string>(StringComparer.Ordinal);
		var total = 0L;

		foreach (var entry in SnapshotEntries(index))
		{
			if (!SafePaths.IsSafeEntryPath(entry.Path) || !seen.Add(entry.Path))
			{
				throw new SecureSnapshotException(SecureSnapshotError.UnsafePath,
					$"The backup entry '{entry.Path}' cannot be restored safely.");
			}

			if (entry.Size < 0 || entry.Size > limits.MaxEntryBytes)
			{
				throw new SecureSnapshotException(SecureSnapshotError.TooLarge,
					$"The backup entry '{entry.Path}' is too large.");
			}

			total += entry.Size;
			if (total > maxTotalBytes)
			{
				throw new SecureSnapshotException(SecureSnapshotError.TooLarge, "The backup is too large.");
			}
		}
	}

	private async Task Extract(
		string directory,
		string path,
		ContentEntry entry,
		IProgress<long>? bytesWritten,
		CancellationToken cancellationToken)
	{
		var target = SafePaths.ResolveInside(directory, path)
			?? throw new SecureSnapshotException(SecureSnapshotError.UnsafePath,
				$"The backup entry '{path}' cannot be restored safely.");
		Directory.CreateDirectory(Path.GetDirectoryName(target)!);

		await using var source = await OpenEntryAsync(entry, cancellationToken);
		await using var destination = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None);

		var buffer = new byte[81_920];
		while (true)
		{
			var read = await source.ReadAsync(buffer, cancellationToken);
			if (read == 0)
			{
				break;
			}

			await destination.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
			bytesWritten?.Report(read);
		}

		await destination.FlushAsync(cancellationToken);
	}
}
