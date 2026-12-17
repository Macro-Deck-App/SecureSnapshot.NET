using System.Security.Cryptography;
using SecureSnapshot.Cryptography;

namespace SecureSnapshot.Store;

internal sealed class StoreKeys : IDisposable
{
	private readonly byte[] _contentIdKey;

	private StoreKeys(byte[] contentIdKey, byte[] objectKey, byte[] snapshotKey)
	{
		_contentIdKey = contentIdKey;
		ObjectKey = objectKey;
		SnapshotKey = snapshotKey;
	}

	public byte[] ObjectKey { get; }

	public byte[] SnapshotKey { get; }

	public static ReadOnlySpan<byte> ObjectAssociatedData => KeyDerivation.ObjectLabel;

	public static StoreKeys Derive(ReadOnlySpan<byte> storeKey)
	{
		return new StoreKeys(KeyDerivation.Derive(storeKey, default, KeyDerivation.ContentIdLabel),
			KeyDerivation.Derive(storeKey, default, KeyDerivation.ObjectLabel),
			KeyDerivation.Derive(storeKey, default, KeyDerivation.SnapshotLabel));
	}

	// Keyed, so two stores never give the same id to the same content and an id says nothing about the
	// content to someone who only sees the store.
	public IncrementalHash CreateContentIdHash()
	{
		return IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, _contentIdKey);
	}

	public void Dispose()
	{
		CryptographicOperations.ZeroMemory(_contentIdKey);
		CryptographicOperations.ZeroMemory(ObjectKey);
		CryptographicOperations.ZeroMemory(SnapshotKey);
	}
}
