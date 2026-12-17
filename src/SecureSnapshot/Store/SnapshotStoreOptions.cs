namespace SecureSnapshot.Store;

public sealed record SnapshotStoreOptions
{
	public static SnapshotStoreOptions Default { get; } = new();

	/// <summary>
	/// The prefix every store lives under, ending in <c>/</c>. Macro Deck uses <c>store/</c>.
	/// </summary>
	public string Prefix { get; init; } = "store/";

	public SnapshotLimits Limits { get; init; } = SnapshotLimits.Default;
}
