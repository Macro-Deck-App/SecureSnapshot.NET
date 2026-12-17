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
	/// Where <see cref="Database"/> is kept inside an archive and restored to by <see cref="BackupContent.ExtractAsync"/>.
	/// </summary>
	public const string DatabasePath = "db/database.db";

	public List<ContentEntry> Entries { get; set; } = [];

	/// <summary>
	/// An optional entry kept apart from <see cref="Entries"/>. Macro Deck stores its database there; the
	/// format keeps the slot so its backups stay readable. It is stored, verified and restored like any entry.
	/// </summary>
	public ContentEntry? Database { get; set; }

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
	/// Relative path with forward slashes, checked by <see cref="SafePaths.IsSafeEntryPath"/> before anything is restored.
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
