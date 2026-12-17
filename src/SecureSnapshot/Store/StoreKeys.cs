using System.Security.Cryptography;
using SecureSnapshot.Cryptography;

namespace SecureSnapshot.Store;

internal sealed class StoreKeys : IDisposable
{
	private readonly byte[] _contentIdKey;

	private StoreKeys(SnapshotFormat format, byte[] contentIdKey, byte[] objectKey, byte[] snapshotKey)
	{
		Format = format;
		_contentIdKey = contentIdKey;
		ObjectKey = objectKey;
		SnapshotKey = snapshotKey;
	}

	public SnapshotFormat Format { get; }

	public byte[] ObjectKey { get; }

	public byte[] SnapshotKey { get; }

	public byte[] ObjectAssociatedData => Format.ObjectLabel;

	public static StoreKeys Derive(ReadOnlySpan<byte> storeKey, SnapshotFormat format)
	{
		return new StoreKeys(format,
			KeyDerivation.Derive(storeKey, default, format.ContentIdLabel),
			KeyDerivation.Derive(storeKey, default, format.ObjectLabel),
			KeyDerivation.Derive(storeKey, default, format.SnapshotLabel));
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
