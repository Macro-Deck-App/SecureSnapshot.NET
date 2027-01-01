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
		return IsRelativeEntryPath(path) && !(OperatingSystem.IsWindows() && path!.Contains(':'));
	}

	// The same check on every system, so a backup opens wherever it was made. It does not say that the name can
	// be written here: IsSafeEntryPath and ResolveInside do.
	internal static bool IsRelativeEntryPath(string? path)
	{
		if (string.IsNullOrEmpty(path) || path.Contains('\0') || Path.IsPathRooted(path) || path.Contains('\\'))
		{
			return false;
		}

		if (path.Length >= 2 && path[1] == ':' && char.IsAsciiLetter(path[0]))
		{
			return false;
		}

		var characters = path.AsSpan();
		foreach (var range in characters.Split('/'))
		{
			var segment = characters[range];
			if (segment is "" or "." or "..")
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

	// A path that is also a folder of another one. No directory can hold both. Sorted with the separator
	// first, whatever is inside a path follows it directly, so the cost does not grow with the nesting.
	internal static string? FindFolderConflict(IEnumerable<string> paths)
	{
		var sorted = paths.ToArray();
		Array.Sort(sorted, CompareSeparatorFirst);

		for (var i = 1; i < sorted.Length; i++)
		{
			var folder = sorted[i - 1];
			if (sorted[i].Length > folder.Length
				&& sorted[i][folder.Length] == '/'
				&& sorted[i].StartsWith(folder, StringComparison.Ordinal))
			{
				return folder;
			}
		}

		return null;
	}

	private static int CompareSeparatorFirst(string left, string right)
	{
		var common = left.AsSpan().CommonPrefixLength(right);
		if (common == left.Length || common == right.Length)
		{
			return left.Length.CompareTo(right.Length);
		}

		return Rank(left[common]).CompareTo(Rank(right[common]));
	}

	private static int Rank(char character)
	{
		return character == '/' ? -1 : character;
	}
}
