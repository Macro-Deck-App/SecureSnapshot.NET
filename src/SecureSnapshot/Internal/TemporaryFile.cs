namespace SecureSnapshot.Internal;

internal static class TemporaryFile
{
	// Deleted on close, and readable by this user only: it may hold the plaintext of a backup.
	public static FileStream Create(string directory)
	{
		var options = new FileStreamOptions
		{
			Mode = FileMode.CreateNew,
			Access = FileAccess.ReadWrite,
			Share = FileShare.None,
			BufferSize = 81_920,
			Options = FileOptions.DeleteOnClose
		};
		if (!OperatingSystem.IsWindows())
		{
			options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
		}

		return new FileStream(Path.Combine(directory, $"{Guid.NewGuid():N}.payload"), options);
	}
}
