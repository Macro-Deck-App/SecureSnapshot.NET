using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecureSnapshot;

/// <summary>
/// The plaintext description of an archive or snapshot, readable without any key so a backup can be
/// listed and its key asked for. Its exact serialized bytes are the associated data of the key wrap.
/// </summary>
/// <remarks>
/// A manifest read without a key (<see cref="Archives.BackupArchive.ReadManifestAsync"/>, or a snapshot
/// listed in a store) is unauthenticated: anyone with write access to
/// the storage can change it. It becomes authentic only once the content it describes was opened with
/// the key; <see cref="BackupContent.Manifest"/> is that authenticated copy.
/// </remarks>
public sealed class BackupManifest
{
	public const int CurrentFormatVersion = 1;

	// Additive only: an older reader tolerates new optional fields and refuses a newer FormatVersion outright.
	public int FormatVersion { get; set; } = CurrentFormatVersion;

	public Guid BackupId { get; set; } = Guid.NewGuid();

	public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

	/// <summary>
	/// <see cref="RecoveryKey.Id"/> of the key the backup is encrypted under. Set by the writer.
	/// </summary>
	public string RecoveryKeyId { get; set; } = string.Empty;

	public ManifestEncryption Encryption { get; set; } = new();

	/// <summary>
	/// The application's own top-level fields, written and read back unchanged.
	/// </summary>
	[JsonExtensionData]
	public Dictionary<string, JsonElement>? Properties { get; set; }
}

public sealed class ManifestEncryption
{
	public const int CurrentVersion = 1;
	public const string Aes256GcmStream = "AES-256-GCM-STREAM";
	public const string HkdfSha256 = "HKDF-SHA256";

	public int Version { get; set; } = CurrentVersion;

	public string Cipher { get; set; } = Aes256GcmStream;

	public string Kdf { get; set; } = HkdfSha256;

	internal bool IsSupported => Version == CurrentVersion
		&& string.Equals(Cipher, Aes256GcmStream, StringComparison.Ordinal)
		&& string.Equals(Kdf, HkdfSha256, StringComparison.Ordinal);
}
