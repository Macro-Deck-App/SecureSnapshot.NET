namespace SecureSnapshot.Archives;

public sealed class ArchiveWriteRequest
{
	/// <summary>
	/// Serialized before any content is read, so a field that depends on the content must be set beforehand.
	/// </summary>
	public required BackupManifest Manifest { get; init; }

	public IReadOnlyList<SnapshotSource> Files { get; init; } = [];

	/// <summary>
	/// Sources the application already knows it could not read, added to <see cref="ContentIndex.Skipped"/>.
	/// </summary>
	public IReadOnlyList<SkippedEntry> Skipped { get; init; } = [];

	/// <summary>
	/// Called with the finished index right before it is encrypted, to add the application's own fields. The paths,
	/// sizes and checksums in it describe what was written, so the backup fails when they are changed.
	/// </summary>
	public Action<ContentIndex>? CompleteIndex { get; init; }

	public SnapshotLimits Limits { get; init; } = SnapshotLimits.Default;

	public IProgress<long>? BytesProcessed { get; init; }

	public IProgress<int>? EntriesProcessed { get; init; }
}
