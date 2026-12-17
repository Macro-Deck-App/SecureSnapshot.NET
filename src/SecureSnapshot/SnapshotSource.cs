using System.Text.Json;

namespace SecureSnapshot;

/// <summary>
/// One piece of content to back up. <see cref="Open"/> may be called more than once, and every call must
/// return the content from its start.
/// </summary>
/// <remarks>
/// A source whose <see cref="Open"/> throws <see cref="IOException"/> or <see cref="UnauthorizedAccessException"/>
/// is recorded in <see cref="ContentIndex.Skipped"/> and the backup goes on without it. The database source is
/// the exception: it must open, and its failure fails the backup.
/// </remarks>
public sealed class SnapshotSource
{
	public SnapshotSource(string path, Func<CancellationToken, ValueTask<Stream>> open)
	{
		if (!SafePaths.IsSafeEntryPath(path))
		{
			throw new ArgumentException($"'{path}' is not a safe relative entry path.", nameof(path));
		}

		Path = path;
		Open = open;
	}

	public string Path { get; }

	public Func<CancellationToken, ValueTask<Stream>> Open { get; }

	/// <summary>
	/// Copied to <see cref="ContentEntry.Properties"/> of the entry this source becomes.
	/// </summary>
	public Dictionary<string, JsonElement>? Properties { get; init; }

	public static SnapshotSource FromFile(
		string path,
		string filePath,
		Dictionary<string, JsonElement>? properties = null)
	{
		return new SnapshotSource(path,
			_ => ValueTask.FromResult<Stream>(new FileStream(filePath,
				FileMode.Open,
				FileAccess.Read,
				FileShare.Read,
				81_920,
				FileOptions.SequentialScan)))
		{
			Properties = properties
		};
	}
}
