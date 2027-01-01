using System.Runtime.CompilerServices;

namespace SecureSnapshot.Storage;

/// <summary>
/// Stores objects as files below a root directory, one folder per prefix segment.
/// </summary>
/// <remarks>
/// A write goes to a file in the staging directory, is flushed to disk and then renamed into place, so a
/// listed object is always complete. The staging directory must be on the same volume as the root for that
/// rename to be atomic; it defaults to <c>.staging</c> inside the root and is never listed. Files left there
/// by an interrupted process are removed by <see cref="RemoveIncompleteWrites"/>.
/// <para>
/// The root directory may be a symbolic link or a junction, but nothing below it is followed: an operation on
/// a path that leads through one throws an <see cref="IOException"/>. That protects against a folder someone
/// else prepared, not against a process that changes it during the operation.
/// </para>
/// </remarks>
public sealed class LocalStorageProvider : IStorageProvider
{
	public const string DefaultStagingDirectoryName = ".staging";

	private readonly string _root;
	private readonly string _staging;

	public LocalStorageProvider(string rootDirectory, string? stagingDirectory = null)
	{
		_root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(rootDirectory));
		_staging = Path.TrimEndingDirectorySeparator(Path.GetFullPath(stagingDirectory
			?? Path.Combine(_root, DefaultStagingDirectoryName)));
	}

	public string RootDirectory => _root;

	public async IAsyncEnumerable<StorageObject> ListAsync(
		string prefix,
		[EnumeratorCancellation] CancellationToken cancellationToken = default)
	{
		StorageIds.EnsureValidPrefix(prefix);

		var directory = ResolveFolder(prefix);
		if (directory is null || !Directory.Exists(directory))
		{
			yield break;
		}

		foreach (var path in Directory.EnumerateFiles(directory))
		{
			cancellationToken.ThrowIfCancellationRequested();

			var info = new FileInfo(path);
			if (!StorageIds.IsValid(prefix + info.Name))
			{
				continue;
			}

			yield return new StorageObject(prefix + info.Name,
				info.Length,
				new DateTimeOffset(info.CreationTimeUtc, TimeSpan.Zero));

			await Task.Yield();
		}
	}

	public async IAsyncEnumerable<string> ListPrefixesAsync(
		string prefix,
		[EnumeratorCancellation] CancellationToken cancellationToken = default)
	{
		StorageIds.EnsureValidPrefix(prefix);

		var directory = ResolveFolder(prefix);
		if (directory is null || !Directory.Exists(directory))
		{
			yield break;
		}

		foreach (var path in Directory.EnumerateDirectories(directory))
		{
			cancellationToken.ThrowIfCancellationRequested();

			var child = prefix + Path.GetFileName(path) + "/";
			if (IsStaging(path) || !StorageIds.IsValidPrefix(child))
			{
				continue;
			}

			yield return child;

			await Task.Yield();
		}
	}

	public Task<Stream?> OpenReadAsync(string storageId, CancellationToken cancellationToken = default)
	{
		var path = Resolve(storageId);
		if (!File.Exists(path))
		{
			return Task.FromResult<Stream?>(null);
		}

		try
		{
			return Task.FromResult<Stream?>(new FileStream(path,
				FileMode.Open,
				FileAccess.Read,
				FileShare.Read | FileShare.Delete,
				81920,
				FileOptions.Asynchronous));
		}
		catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
		{
			return Task.FromResult<Stream?>(null);
		}
	}

	public async Task<StorageObject> WriteAsync(
		StorageWriteRequest request,
		CancellationToken cancellationToken = default)
	{
		ArgumentNullException.ThrowIfNull(request);
		ArgumentOutOfRangeException.ThrowIfNegative(request.ExpectedLength);

		var finalPath = Resolve(request.StorageId);
		var incompletePath = Path.Combine(_staging, Guid.NewGuid().ToString("N"));

		try
		{
			EnsureNoLink(_staging);
			Directory.CreateDirectory(_staging);

			if (CanAdopt(request))
			{
				File.Move(request.StagedFilePath!, incompletePath);

				// Between two volumes the move is a copy, and on Unix the paths do not show that.
				await using var moved = new FileStream(incompletePath, FileMode.Open, FileAccess.Write, FileShare.None);
				moved.Flush(true);
			}
			else
			{
				await using var destination = new FileStream(incompletePath,
					FileMode.CreateNew,
					FileAccess.Write,
					FileShare.None,
					81920,
					FileOptions.Asynchronous);
				await request.WriteContent(destination, cancellationToken);
				await destination.FlushAsync(cancellationToken);
				destination.Flush(true);
			}

			var length = new FileInfo(incompletePath).Length;
			if (length != request.ExpectedLength)
			{
				throw new IOException($"Wrote {length} bytes where {request.ExpectedLength} were expected.");
			}

			Directory.CreateDirectory(Path.GetDirectoryName(finalPath)!);
			File.Move(incompletePath, finalPath, true);
			request.BytesWritten?.Report(length);

			return new StorageObject(request.StorageId,
				length,
				new DateTimeOffset(File.GetCreationTimeUtc(finalPath), TimeSpan.Zero));
		}
		catch
		{
			TryDelete(incompletePath);
			throw;
		}
	}

	public Task DeleteAsync(string storageId, CancellationToken cancellationToken = default)
	{
		var path = Resolve(storageId);
		try
		{
			File.Delete(path);
		}
		catch (DirectoryNotFoundException)
		{
			return Task.CompletedTask;
		}

		RemoveEmptyFolders(Path.GetDirectoryName(path)!);

		return Task.CompletedTask;
	}

	/// <summary>
	/// Deletes what interrupted writes left in the staging directory. Call it only while no write of this or
	/// any other provider on the same staging directory is running.
	/// </summary>
	public void RemoveIncompleteWrites()
	{
		EnsureNoLink(_staging);
		if (!Directory.Exists(_staging))
		{
			return;
		}

		foreach (var file in Directory.EnumerateFiles(_staging))
		{
			TryDelete(file);
		}
	}

	private bool CanAdopt(StorageWriteRequest request)
	{
		return request.StagedFilePath is not null
			&& File.Exists(request.StagedFilePath)
			&& string.Equals(Path.GetPathRoot(Path.GetFullPath(request.StagedFilePath)),
				Path.GetPathRoot(_staging),
				StringComparison.OrdinalIgnoreCase);
	}

	private string Resolve(string storageId)
	{
		StorageIds.EnsureValid(storageId);

		var path = SafePaths.ResolveInside(_root, storageId);
		if (path is null || IsStaging(path) || IsInsideStaging(path))
		{
			throw new ArgumentException("The storage id is not valid.", nameof(storageId));
		}

		EnsureNoLink(path);

		return path;
	}

	private string? ResolveFolder(string prefix)
	{
		var path = prefix.Length == 0 ? _root : SafePaths.ResolveInside(_root, prefix[..^1]);
		EnsureNoLink(path);

		return path;
	}

	private void EnsureNoLink(string? path)
	{
		for (var current = path;
			current?.StartsWith(Path.TrimEndingDirectorySeparator(_root) + Path.DirectorySeparatorChar,
				PathComparison)
			== true;
			current = Path.GetDirectoryName(current))
		{
			if ((new FileInfo(current).LinkTarget ?? new DirectoryInfo(current).LinkTarget) is not null)
			{
				throw new IOException($"'{current}' is a link, which the storage does not follow.");
			}
		}
	}

	private bool IsStaging(string path)
	{
		return string.Equals(Path.TrimEndingDirectorySeparator(path), _staging, PathComparison);
	}

	private bool IsInsideStaging(string path)
	{
		return path.StartsWith(_staging + Path.DirectorySeparatorChar, PathComparison);
	}

	private void RemoveEmptyFolders(string directory)
	{
		while (directory.Length > _root.Length
			&& Directory.Exists(directory)
			&& !Directory.EnumerateFileSystemEntries(directory).Any())
		{
			Directory.Delete(directory);
			directory = Path.GetDirectoryName(directory)!;
		}
	}

	private static StringComparison PathComparison => OperatingSystem.IsWindows() || OperatingSystem.IsMacOS()
		? StringComparison.OrdinalIgnoreCase
		: StringComparison.Ordinal;

	private static void TryDelete(string path)
	{
		try
		{
			File.Delete(path);
		}
		catch (Exception e) when (e is IOException or UnauthorizedAccessException)
		{
		}
	}
}
