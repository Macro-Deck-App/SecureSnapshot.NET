namespace SecureSnapshot.Storage;

public sealed record StorageObject(string StorageId, long Length, DateTimeOffset CreatedAt)
{
	public string Name => StorageId[(StorageId.LastIndexOf('/') + 1)..];
}
