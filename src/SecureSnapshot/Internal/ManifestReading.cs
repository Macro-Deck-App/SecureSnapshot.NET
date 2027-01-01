namespace SecureSnapshot.Internal;

// Without a manifest and without a refusal there is none at all, so the container can never be opened.
// A refusal means there is one this version does not read, which proves nothing about the backup.
internal readonly record struct ManifestReading(
	BackupManifest? Manifest,
	int Bytes = 0,
	SecureSnapshotException? Refusal = null)
{
	public bool IsAbsent => Manifest is null && Refusal is null;
}
