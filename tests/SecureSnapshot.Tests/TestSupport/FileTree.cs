namespace SecureSnapshot.Tests.TestSupport;

// A folder of real files, compared and backed up by the relative paths and bytes that are on the disk.
internal static class FileTree
{
	public static Dictionary<string, byte[]> Read(string directory)
	{
		return Files(directory).ToDictionary(file => file.Path, file => File.ReadAllBytes(file.FullPath));
	}

	public static IReadOnlyList<SnapshotSource> Sources(string directory)
	{
		return [.. Files(directory).Select(file => SnapshotSource.FromFile(file.Path, file.FullPath))];
	}

	public static void Write(string directory, string path, byte[] content)
	{
		var target = Path.Combine(directory, path);
		Directory.CreateDirectory(Path.GetDirectoryName(target)!);
		File.WriteAllBytes(target, content);
	}

	public static void Copy(string from, string to)
	{
		foreach (var (path, fullPath) in Files(from))
		{
			var target = Path.Combine(to, path);
			Directory.CreateDirectory(Path.GetDirectoryName(target)!);
			File.Copy(fullPath, target);
		}
	}

	private static IEnumerable<(string Path, string FullPath)> Files(string directory)
	{
		return Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories)
			.Select(file => (Path.GetRelativePath(directory, file).Replace('\\', '/'), file));
	}
}
