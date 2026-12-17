namespace SecureSnapshot.Store;

/// <summary>
/// A snapshot file found in a store.
/// </summary>
/// <param name="Manifest">
/// The manifest as read without a key, so unauthenticated; null when it cannot be read, in which case the
/// snapshot can never be opened.
/// </param>
public sealed record StoredSnapshot(string StorageId, Guid StoreId, long Length, BackupManifest? Manifest);
