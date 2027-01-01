using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecureSnapshot;

/// <summary>
/// The encrypted list of everything a backup holds. In an archive it is the content.json entry of the
/// payload; in a snapshot it is the whole payload.
/// </summary>
public sealed class ContentIndex
{
	/// <summary>
	/// Every entry of the backup, the format's <see cref="SnapshotFormat.SeparateEntry"/> included.
	/// </summary>
	public List<ContentEntry> Entries { get; set; } = [];

	/// <summary>
	/// Sources that could not be opened while the backup was made. The backup is complete apart from them.
	/// </summary>
	public List<SkippedEntry> Skipped { get; set; } = [];

	[JsonExtensionData]
	public Dictionary<string, JsonElement>? Properties { get; set; }
}

public sealed class ContentEntry
{
	/// <summary>
	/// Relative path with forward slashes, without an empty, . or .. segment. It can hold a name this system does
	/// not allow, such as one with a colon on Windows, so turn it into a file path only with
	/// <see cref="SafePaths.ResolveInside"/>.
	/// </summary>
	public string Path { get; set; } = string.Empty;

	public long Size { get; set; }

	/// <summary>
	/// Hex SHA-256 of the content. Recorded in archives; empty in snapshots, which verify by <see cref="ContentId"/>.
	/// </summary>
	public string Sha256 { get; set; } = string.Empty;

	/// <summary>
	/// The keyed content id of the object in a store; null in archives.
	/// </summary>
	public string? ContentId { get; set; }

	/// <summary>
	/// Length of the stored object when the snapshot was made; null in archives.
	/// </summary>
	public long? StoredLength { get; set; }

	[JsonExtensionData]
	public Dictionary<string, JsonElement>? Properties { get; set; }
}

public sealed class SkippedEntry
{
	public string Path { get; set; } = string.Empty;

	public string Reason { get; set; } = string.Empty;
}
