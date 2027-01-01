using SecureSnapshot.Internal;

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
		_entries = new HashSet<ContentEntry>(index.Entries, ReferenceEqualityComparer.Instance);
	}

	public BackupManifest Manifest { get; }

	public ContentIndex Index { get; }

	public long ContentBytes => Index.Entries.Sum(entry => entry.Size);

	/// <summary>
	/// Opens one entry of <see cref="ContentIndex.Entries"/>.
	/// </summary>
	public abstract Task<Stream> OpenEntryAsync(ContentEntry entry, CancellationToken cancellationToken = default);

	/// <summary>
	/// Writes every entry to <paramref name="directory"/> under its path. The directory must not exist or be
	/// empty: files are created, never overwritten, so a symbolic link placed there beforehand cannot redirect
	/// a write. Nothing is written when an entry cannot have its name there or the volume has less space left
	/// than <see cref="ContentBytes"/>.
	/// </summary>
	/// <exception cref="SecureSnapshotException">
	/// <see cref="SecureSnapshotError.UnsafePath"/> for a name this file system would change, otherwise as
	/// <see cref="OpenEntryAsync"/>.
	/// </exception>
	/// <exception cref="IOException">The directory is not empty, or the volume is too full.</exception>
	public async Task ExtractAsync(
		string directory,
		IProgress<long>? bytesWritten = null,
		CancellationToken cancellationToken = default)
	{
		if (Directory.Exists(directory) && Directory.EnumerateFileSystemEntries(directory).Any())
		{
			throw new IOException($"'{directory}' is not empty.");
		}

		var targets = Index.Entries.Select(entry => (Entry: entry, Path: TargetOf(directory, entry))).ToList();
		Directory.CreateDirectory(directory);
		if (VolumeSpace.Available(directory) < ContentBytes)
		{
			throw new IOException($"The volume of '{directory}' has not enough space for the backup.");
		}

		foreach (var (entry, path) in targets)
		{
			await Extract(entry, path, bytesWritten, cancellationToken);
		}
	}

	public abstract ValueTask DisposeAsync();

	private protected bool Contains(ContentEntry entry)
	{
		return _entries.Contains(entry);
	}

	// Applied to every index before it is handed out: the index is input written by whoever held the key.
	internal static void Validate(ContentIndex index, SnapshotLimits limits, long? maxTotalBytes)
	{
		if (index.Entries.Count > limits.MaxEntries)
		{
			throw new SecureSnapshotException(SecureSnapshotError.TooLarge, "The backup holds too many entries.");
		}

		var seen = new HashSet<string>(StringComparer.Ordinal);
		var total = 0L;

		foreach (var entry in index.Entries)
		{
			if (!SafePaths.IsSafeEntryPath(entry.Path) || !seen.Add(entry.Path))
			{
				throw new SecureSnapshotException(SecureSnapshotError.UnsafePath,
					$"The backup entry '{entry.Path}' cannot be restored safely.");
			}

			if (entry.Size < 0)
			{
				throw new SecureSnapshotException(SecureSnapshotError.Corrupt,
					$"The backup entry '{entry.Path}' has an impossible size.");
			}

			if (entry.Size > limits.MaxEntryBytes)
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

		if (SafePaths.FindFolderConflict(seen) is { } conflict)
		{
			throw new SecureSnapshotException(SecureSnapshotError.UnsafePath,
				$"The backup entry '{conflict}' is a file and a folder.");
		}
	}

	private static string TargetOf(string directory, ContentEntry entry)
	{
		return SafePaths.ResolveInside(directory, entry.Path)
			?? throw new SecureSnapshotException(SecureSnapshotError.UnsafePath,
				$"The backup entry '{entry.Path}' cannot be restored safely.");
	}

	private async Task Extract(
		ContentEntry entry,
		string target,
		IProgress<long>? bytesWritten,
		CancellationToken cancellationToken)
	{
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
