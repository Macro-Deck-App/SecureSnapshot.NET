namespace SecureSnapshot;

/// <summary>
/// Bounds applied to everything read, because a backup opened with someone else's key is input like any
/// other. The defaults are those Macro Deck applies; writers refuse what a reader with them would refuse.
/// </summary>
public sealed record SnapshotLimits
{
	public static SnapshotLimits Default { get; } = new();

	public int MaxEntries { get; init; } = 200_000 - 3;

	public long MaxEntryBytes { get; init; } = 2L << 30;

	/// <summary>
	/// Bounds an archive: its payload, the plaintext it decrypts to, and the content it may be built from.
	/// A snapshot in a store is not bounded by it.
	/// </summary>
	public long MaxArchiveBytes { get; init; } = 32L << 30;

	public long MaxContentIndexBytes { get; init; } = 64L << 20;
}
