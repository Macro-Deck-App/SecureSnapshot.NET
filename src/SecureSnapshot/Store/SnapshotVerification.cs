namespace SecureSnapshot.Store;

/// <param name="IsReadable">
/// False when the snapshot's manifest, store or index could not be authenticated with the key; nothing else
/// was checked then.
/// </param>
/// <param name="DamagedEntries">Entries whose stored content is missing or failed authentication.</param>
/// <param name="AffectedSnapshots">Every snapshot in the store that refers to damaged content, this one included.</param>
public sealed record SnapshotVerification(
	bool IsReadable,
	IReadOnlyList<ContentEntry> DamagedEntries,
	IReadOnlyList<string> AffectedSnapshots)
{
	public bool IsIntact => IsReadable && DamagedEntries.Count == 0;
}
