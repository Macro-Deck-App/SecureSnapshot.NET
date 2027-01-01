namespace SecureSnapshot.Store;

internal sealed class OpenStore : IDisposable
{
	public const string ObjectsFolder = "objects/";
	public const string SnapshotsFolder = "snapshots/";

	public OpenStore(Guid storeId, string prefix, string recoveryKeyId, StoreKeys keys)
	{
		StoreId = storeId;
		Prefix = prefix;
		RecoveryKeyId = recoveryKeyId;
		Keys = keys;
	}

	public Guid StoreId { get; }

	public string Prefix { get; }

	public string RecoveryKeyId { get; }

	public StoreKeys Keys { get; }

	public string ObjectId(string contentId)
	{
		return Prefix + ObjectsFolder + contentId;
	}

	public void Dispose()
	{
		Keys.Dispose();
	}
}

internal sealed record StoreLocation(Guid StoreId, string Prefix, IReadOnlyList<StoreDocument> Documents)
{
	public OpenStore? Open(RecoveryKey key)
	{
		foreach (var document in Documents)
		{
			if (!string.Equals(document.RecoveryKeyId, key.Id, StringComparison.Ordinal))
			{
				continue;
			}

			var storeKey = document.TryOpen(key);
			if (storeKey is null)
			{
				continue;
			}

			try
			{
				return new OpenStore(StoreId, Prefix, key.Id, StoreKeys.Derive(storeKey, key.Format));
			}
			finally
			{
				System.Security.Cryptography.CryptographicOperations.ZeroMemory(storeKey);
			}
		}

		return null;
	}
}

internal sealed record IndexedSnapshot(string StorageId, BackupManifest Manifest, ContentIndex Index);

internal sealed class StoreContents
{
	public List<IndexedSnapshot> Snapshots { get; } = [];

	public List<string> Undecryptable { get; } = [];

	public HashSet<string> Live { get; } = new(StringComparer.Ordinal);

	public HashSet<(string ContentId, long StoredLength)> Recorded { get; } = [];

	public bool Contains(string storageId)
	{
		return Undecryptable.Contains(storageId) || Snapshots.Exists(snapshot => snapshot.StorageId == storageId);
	}
}
