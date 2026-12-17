using System.Security.Cryptography;

namespace SecureSnapshot.Cryptography;

// The labels are part of the format. They name Macro Deck because the format was defined there, and
// changing one would make every existing backup unreadable. See docs/format.md, Key derivation.
internal static class KeyDerivation
{
	public const int KeyBytes = 32;
	public const int SaltBytes = 16;
	public const int KeyIdBytes = 16;

	public static ReadOnlySpan<byte> StreamKekLabel => "MacroDeck.Backup.v1.kek"u8;

	public static ReadOnlySpan<byte> KeyIdLabel => "MacroDeck.Backup.v1.keyid"u8;

	public static ReadOnlySpan<byte> ChecksumLabel => "MacroDeck.Backup.v1.checksum"u8;

	public static ReadOnlySpan<byte> StoreWrapLabel => "MacroDeck.BackupStore.v1.wrap"u8;

	public static ReadOnlySpan<byte> ContentIdLabel => "MacroDeck.BackupStore.v1.content-id"u8;

	public static ReadOnlySpan<byte> ObjectLabel => "MacroDeck.BackupStore.v1.object"u8;

	public static ReadOnlySpan<byte> SnapshotLabel => "MacroDeck.BackupStore.v1.snapshot"u8;

	public static byte[] Derive(ReadOnlySpan<byte> inputKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> label)
	{
		var key = new byte[KeyBytes];
		HKDF.DeriveKey(HashAlgorithmName.SHA256, inputKey, key, salt, label);

		return key;
	}
}
