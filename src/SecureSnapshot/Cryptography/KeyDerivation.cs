using System.Security.Cryptography;

namespace SecureSnapshot.Cryptography;

internal static class KeyDerivation
{
	public const int KeyBytes = 32;
	public const int SaltBytes = 16;
	public const int KeyIdBytes = 16;

	public static byte[] Derive(ReadOnlySpan<byte> inputKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> label)
	{
		var key = new byte[KeyBytes];
		HKDF.DeriveKey(HashAlgorithmName.SHA256, inputKey, key, salt, label);

		return key;
	}
}
