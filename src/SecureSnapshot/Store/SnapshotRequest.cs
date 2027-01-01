namespace SecureSnapshot.Store;

public sealed class SnapshotRequest
{
	/// <summary>
	/// Written in plaintext beside the encrypted index. <see cref="BackupManifest.RecoveryKeyId"/> and
	/// <see cref="BackupManifest.Encryption"/> are set by the store.
	/// </summary>
	public required BackupManifest Manifest { get; init; }

	/// <summary>
	/// Sources that cannot be opened are recorded in <see cref="ContentIndex.Skipped"/>, unless they are required.
	/// </summary>
	public IReadOnlyList<SnapshotSource> Files { get; init; } = [];

	/// <summary>
	/// Called with the finished index before it is encrypted, to add the application's own fields. The paths,
	/// sizes and checksums in it describe what was written, so the backup fails when they are changed.
	/// </summary>
	public Action<ContentIndex>? CompleteIndex { get; init; }
}
