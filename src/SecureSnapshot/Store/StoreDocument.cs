using System.Security.Cryptography;
using System.Text;
using SecureSnapshot.Cryptography;

namespace SecureSnapshot.Store;

// store.json: the store key, wrapped under a key derived from the recovery key. See docs/format.md, Store document.
internal sealed class StoreDocument
{
	public const int CurrentVersion = 1;

	private const int NonceBytes = 12;
	private const int TagBytes = 16;

	public int Version { get; set; } = CurrentVersion;

	public Guid StoreId { get; set; }

	public string RecoveryKeyId { get; set; } = string.Empty;

	public DateTimeOffset CreatedAt { get; set; }

	public string Salt { get; set; } = string.Empty;

	public string Nonce { get; set; } = string.Empty;

	public string Ciphertext { get; set; } = string.Empty;

	public string Tag { get; set; } = string.Empty;

	public static StoreDocument Create(Guid storeId, ReadOnlySpan<byte> storeKey, RecoveryKey recoveryKey)
	{
		var salt = RandomNumberGenerator.GetBytes(KeyDerivation.SaltBytes);
		var nonce = RandomNumberGenerator.GetBytes(NonceBytes);
		var ciphertext = new byte[storeKey.Length];
		var tag = new byte[TagBytes];
		var wrappingKey = KeyDerivation.Derive(recoveryKey.Span, salt, recoveryKey.Format.StoreWrapLabel);

		try
		{
			using var aes = new AesGcm(wrappingKey, TagBytes);
			aes.Encrypt(nonce, storeKey, ciphertext, tag, AssociatedData(CurrentVersion, storeId, recoveryKey.Id));
		}
		finally
		{
			CryptographicOperations.ZeroMemory(wrappingKey);
		}

		return new StoreDocument
		{
			StoreId = storeId,
			RecoveryKeyId = recoveryKey.Id,
			CreatedAt = DateTimeOffset.UtcNow,
			Salt = Convert.ToBase64String(salt),
			Nonce = Convert.ToBase64String(nonce),
			Ciphertext = Convert.ToBase64String(ciphertext),
			Tag = Convert.ToBase64String(tag)
		};
	}

	public byte[]? TryOpen(RecoveryKey recoveryKey)
	{
		// The document is input: a property that is null in the JSON is null here as well.
		if (Version != CurrentVersion || Salt is null || Nonce is null || Ciphertext is null || Tag is null)
		{
			return null;
		}

		byte[] salt, nonce, ciphertext, tag;
		try
		{
			salt = Convert.FromBase64String(Salt);
			nonce = Convert.FromBase64String(Nonce);
			ciphertext = Convert.FromBase64String(Ciphertext);
			tag = Convert.FromBase64String(Tag);
		}
		catch (FormatException)
		{
			return null;
		}

		if (salt.Length != KeyDerivation.SaltBytes
			|| nonce.Length != NonceBytes
			|| tag.Length != TagBytes
			|| ciphertext.Length != KeyDerivation.KeyBytes)
		{
			return null;
		}

		var wrappingKey = KeyDerivation.Derive(recoveryKey.Span, salt, recoveryKey.Format.StoreWrapLabel);
		var storeKey = new byte[ciphertext.Length];
		try
		{
			using var aes = new AesGcm(wrappingKey, TagBytes);
			aes.Decrypt(nonce, ciphertext, tag, storeKey, AssociatedData(Version, StoreId, RecoveryKeyId));

			return storeKey;
		}
		catch (AuthenticationTagMismatchException)
		{
			CryptographicOperations.ZeroMemory(storeKey);

			return null;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(wrappingKey);
		}
	}

	// Binds the wrap to its store and to the recovery key it names, so it cannot be moved to another store.
	private static byte[] AssociatedData(int version, Guid storeId, string recoveryKeyId)
	{
		return Encoding.UTF8.GetBytes($"{version}:{storeId:N}:{recoveryKeyId}");
	}
}
