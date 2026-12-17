namespace SecureSnapshot.Store;

public sealed class SnapshotRequest
{
	/// <summary>
	/// Written in plaintext beside the encrypted index. <see cref="BackupManifest.RecoveryKeyId"/> and
	/// <see cref="BackupManifest.Encryption"/> are set by the store.
	/// </summary>
	public required BackupManifest Manifest { get; init; }

	/// <summary>
	/// Entries whose source cannot be opened are recorded in <see cref="ContentIndex.Skipped"/>.
	/// </summary>
	public IReadOnlyList<SnapshotSource> Files { get; init; } = [];

	/// <summary>
	/// Stored as <see cref="ContentIndex.Database"/> under <see cref="ContentIndex.DatabasePath"/>; its own path
	/// is not used. A database that cannot be opened fails the snapshot.
	/// </summary>
	public SnapshotSource? Database { get; init; }

	/// <summary>
	/// Called with the finished index before it is encrypted, to add the application's own fields.
	/// </summary>
	public Action<ContentIndex>? CompleteIndex { get; init; }
}
