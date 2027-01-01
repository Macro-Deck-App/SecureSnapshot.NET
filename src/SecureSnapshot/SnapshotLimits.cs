namespace SecureSnapshot;

/// <summary>
/// Bounds applied to everything read, because a backup opened with someone else's key is input like any
/// other. Writers refuse what a reader with them would refuse.
/// </summary>
public sealed record SnapshotLimits
{
	public static SnapshotLimits Default { get; } = new();

	public int MaxEntries { get; init; } = 200_000;

	public long MaxEntryBytes { get; init; } = 2L << 30;

	/// <summary>
	/// Bounds an archive: its payload, the plaintext it decrypts to, and the content it may be built from.
	/// A snapshot in a store is not bounded by it but by <see cref="MaxSnapshotBytes"/>.
	/// </summary>
	public long MaxArchiveBytes { get; init; } = 32L << 30;

	/// <summary>
	/// Bounds the content of one snapshot in a store, which is not limited by default. The size of a store says
	/// nothing about it, because any number of entries can share one small object. Set it before opening a
	/// store someone else made.
	/// </summary>
	public long MaxSnapshotBytes { get; init; } = long.MaxValue;

	public long MaxContentIndexBytes { get; init; } = 64L << 20;

	/// <summary>
	/// Bounds the JSON values in a content index, because a few bytes of JSON can take many times their size in
	/// memory. An entry has up to six values of its own, and the application's fields count as well.
	/// </summary>
	public long MaxContentIndexValues { get; init; } = 3_000_000;

	/// <summary>
	/// Bounds the manifests one listing of a store returns, all together.
	/// </summary>
	public long MaxListedManifestBytes { get; init; } = 32L << 20;
}
