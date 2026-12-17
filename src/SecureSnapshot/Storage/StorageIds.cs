namespace SecureSnapshot.Storage;

public static class StorageIds
{
	public static bool IsValid(string storageId)
	{
		return SafePaths.IsSafeEntryPath(storageId);
	}

	public static bool IsValidPrefix(string prefix)
	{
		return prefix.Length == 0 || prefix.EndsWith('/') && SafePaths.IsSafeEntryPath(prefix[..^1]);
	}

	internal static void EnsureValid(string storageId)
	{
		if (!IsValid(storageId))
		{
			throw new ArgumentException("The storage id is not valid.", nameof(storageId));
		}
	}

	internal static void EnsureValidPrefix(string prefix)
	{
		if (!IsValidPrefix(prefix))
		{
			throw new ArgumentException("The storage prefix is not valid.", nameof(prefix));
		}
	}
}
