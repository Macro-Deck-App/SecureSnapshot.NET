namespace SecureSnapshot.Store;

public sealed record SnapshotStoreOptions
{
	public static SnapshotStoreOptions Default { get; } = new();

	/// <summary>
	/// The prefix every store lives under, ending in <c>/</c>. Macro Deck uses <c>store/</c>.
	/// </summary>
	public string Prefix { get; init; } = "store/";

	/// <summary>
	/// The file extension of snapshot files, which is how they are told apart from anything else in a store's
	/// snapshots folder. Macro Deck uses <c>.macroDeckSnapshot</c>.
	/// </summary>
	public string SnapshotExtension { get; init; } = ".snapshot";

	public SnapshotLimits Limits { get; init; } = SnapshotLimits.Default;
}
