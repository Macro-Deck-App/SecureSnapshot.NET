namespace SecureSnapshot;

/// <summary>
/// The path checks applied to every entry before it is restored. Entry paths come from the encrypted index,
/// which whoever holds the key wrote, so a backup made with a foreign key is treated as hostile input.
/// </summary>
public static class SafePaths
{
	/// <summary>
	/// True for a relative path of non-empty segments separated by forward slashes, without a drive, a root,
	/// a backslash, a NUL, or a . or .. segment. On Windows a colon is refused too, because it addresses a
	/// drive or an alternate data stream there.
	/// </summary>
	public static bool IsSafeEntryPath(string? path)
	{
		if (string.IsNullOrEmpty(path) || path.Contains('\0') || Path.IsPathRooted(path) || path.Contains('\\'))
		{
			return false;
		}

		var segments = path.Split('/');
		if (segments[0].Length >= 2 && segments[0][1] == ':' && char.IsAsciiLetter(segments[0][0]))
		{
			return false;
		}

		foreach (var segment in segments)
		{
			if (segment is "" or "." or ".." || OperatingSystem.IsWindows() && segment.Contains(':'))
			{
				return false;
			}
		}

		return true;
	}

	/// <summary>
	/// The full path of <paramref name="relativePath"/> under <paramref name="root"/>, or null when it is not a
	/// safe entry path, would resolve outside the root or would get another name there, as Windows does by
	/// removing dots and spaces at the end. Symbolic links already inside the root are not resolved, so restore
	/// into a directory nothing else writes to.
	/// </summary>
	public static string? ResolveInside(string root, string? relativePath)
	{
		if (!IsSafeEntryPath(relativePath))
		{
			return null;
		}

		var fullRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)) + Path.DirectorySeparatorChar;
		var path = fullRoot + relativePath!.Replace('/', Path.DirectorySeparatorChar);

		return string.Equals(Path.GetFullPath(path), path, StringComparison.Ordinal) ? path : null;
	}

	// The first path that is also a folder of another one. No directory can hold both.
	internal static string? FindFolderConflict(HashSet<string> paths)
	{
		foreach (var path in paths)
		{
			for (var end = path.LastIndexOf('/'); end > 0; end = path.LastIndexOf('/', end - 1))
			{
				if (paths.Contains(path[..end]))
				{
					return path[..end];
				}
			}
		}

		return null;
	}
}
