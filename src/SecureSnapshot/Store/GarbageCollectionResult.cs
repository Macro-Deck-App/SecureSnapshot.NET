namespace SecureSnapshot.Store;

/// <param name="RemovedSnapshots">Snapshot files deleted because their manifest could not be read.</param>
/// <param name="RemovedObjects">Objects no readable snapshot refers to.</param>
/// <param name="RemovedStores">Stores deleted because they held no snapshot.</param>
/// <param name="SkippedStores">
/// Stores whose objects were left alone: the key did not open them, or one of their snapshots could not be
/// decrypted or is of another format, so what it refers to is unknown.
/// </param>
public sealed record GarbageCollectionResult(
	IReadOnlyList<string> RemovedSnapshots,
	int RemovedObjects,
	IReadOnlyList<Guid> RemovedStores,
	IReadOnlyList<Guid> SkippedStores);
