using System.Text.Json;

namespace SecureSnapshot;

/// <summary>
/// One piece of content to back up. <see cref="Open"/> may be called more than once, and every call must
/// return the content from its start.
/// </summary>
/// <remarks>
/// A source whose <see cref="Open"/> throws <see cref="IOException"/> or <see cref="UnauthorizedAccessException"/>
/// is recorded in <see cref="ContentIndex.Skipped"/> and the backup goes on without it, unless the source
/// <see cref="IsRequired"/>.
/// </remarks>
public sealed class SnapshotSource
{
	/// <exception cref="ArgumentException">
	/// The path is not a <see cref="SafePaths.IsSafeEntryPath">safe entry path</see> or holds half of a surrogate
	/// pair, which a Windows file name can.
	/// </exception>
	public SnapshotSource(string path, Func<CancellationToken, ValueTask<Stream>> open)
	{
		if (!SafePaths.IsSafeEntryPath(path))
		{
			throw new ArgumentException($"'{path}' is not a safe relative entry path.", nameof(path));
		}

		// JSON and ZIP replace what UTF-8 cannot hold, so the entry would come back under another name.
		if (!IsWellFormed(path))
		{
			throw new ArgumentException("The path holds half of a surrogate pair.", nameof(path));
		}

		Path = path;
		Open = open;
	}

	public string Path { get; }

	public Func<CancellationToken, ValueTask<Stream>> Open { get; }

	/// <summary>
	/// Whether the backup fails with the source's exception when it cannot be opened, instead of skipping it.
	/// </summary>
	public bool IsRequired { get; init; }

	/// <summary>
	/// Copied to <see cref="ContentEntry.Properties"/> of the entry this source becomes.
	/// </summary>
	public Dictionary<string, JsonElement>? Properties { get; init; }

	internal static void EnsureDistinctPaths(IReadOnlyList<SnapshotSource> sources, string parameterName)
	{
		var seen = new HashSet<string>(StringComparer.Ordinal);
		foreach (var source in sources)
		{
			if (!seen.Add(source.Path))
			{
				throw new ArgumentException($"'{source.Path}' is listed more than once.", parameterName);
			}
		}

		foreach (var path in seen)
		{
			for (var end = path.LastIndexOf('/'); end > 0; end = path.LastIndexOf('/', end - 1))
			{
				if (seen.Contains(path[..end]))
				{
					throw new ArgumentException($"'{path[..end]}' is listed as a file and as a folder.", parameterName);
				}
			}
		}
	}

	private static bool IsWellFormed(string value)
	{
		for (var i = 0; i < value.Length; i++)
		{
			if (char.IsSurrogate(value[i]) && !(i + 1 < value.Length && char.IsSurrogatePair(value[i], value[++i])))
			{
				return false;
			}
		}

		return true;
	}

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
