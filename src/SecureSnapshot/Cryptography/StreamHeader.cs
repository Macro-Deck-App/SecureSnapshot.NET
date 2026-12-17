using System.Buffers.Binary;
using System.Security.Cryptography;

namespace SecureSnapshot.Cryptography;

// The whole header is the associated data of every segment, so none of it can be edited without
// breaking authentication. Layout in docs/format.md, Encrypted stream.
internal sealed class StreamHeader
{
	public const int Version = 1;
	public const int MagicBytes = 4;
	public const int NoncePrefixBytes = 7;
	public const int NonceBytes = 12;
	public const int TagBytes = 16;
	public const int DefaultChunkSizeLog2 = 20;
	public const int MinChunkSizeLog2 = 16;
	public const int MaxChunkSizeLog2 = 24;

	public const int TotalBytes = MagicBytes
		+ 1
		+ KeyDerivation.SaltBytes
		+ NonceBytes
		+ KeyDerivation.KeyBytes
		+ TagBytes
		+ NoncePrefixBytes
		+ 1;

	public required byte[] Salt { get; init; }

	public required byte[] WrapNonce { get; init; }

	public required byte[] WrappedKey { get; init; }

	public required byte[] WrapTag { get; init; }

	public required byte[] NoncePrefix { get; init; }

	public required int ChunkSizeLog2 { get; init; }

	public int ChunkSize => 1 << ChunkSizeLog2;

	public required byte[] Magic { get; init; }

	public static StreamHeader Create(SnapshotFormat format)
	{
		return new StreamHeader
		{
			Magic = format.Magic,
			Salt = RandomNumberGenerator.GetBytes(KeyDerivation.SaltBytes),
			WrapNonce = RandomNumberGenerator.GetBytes(NonceBytes),
			WrappedKey = new byte[KeyDerivation.KeyBytes],
			WrapTag = new byte[TagBytes],
			NoncePrefix = RandomNumberGenerator.GetBytes(NoncePrefixBytes),
			ChunkSizeLog2 = DefaultChunkSizeLog2
		};
	}

	public static StreamHeader Parse(ReadOnlySpan<byte> bytes, SnapshotFormat format)
	{
		if (bytes.Length != TotalBytes || !bytes[..MagicBytes].SequenceEqual(format.Magic))
		{
			throw new SecureSnapshotException(SecureSnapshotError.Corrupt, "The encrypted stream header is not valid.");
		}

		var cursor = bytes[MagicBytes..];
		var version = cursor[0];
		if (version != Version)
		{
			throw new SecureSnapshotException(SecureSnapshotError.Unsupported,
				$"Encrypted stream version {version} is not supported.");
		}

		cursor = cursor[1..];
		var salt = cursor[..KeyDerivation.SaltBytes].ToArray();
		cursor = cursor[KeyDerivation.SaltBytes..];
		var wrapNonce = cursor[..NonceBytes].ToArray();
		cursor = cursor[NonceBytes..];
		var wrappedKey = cursor[..KeyDerivation.KeyBytes].ToArray();
		cursor = cursor[KeyDerivation.KeyBytes..];
		var wrapTag = cursor[..TagBytes].ToArray();
		cursor = cursor[TagBytes..];
		var noncePrefix = cursor[..NoncePrefixBytes].ToArray();
		cursor = cursor[NoncePrefixBytes..];
		var chunkSizeLog2 = cursor[0];

		if (chunkSizeLog2 is < MinChunkSizeLog2 or > MaxChunkSizeLog2)
		{
			throw new SecureSnapshotException(SecureSnapshotError.Unsupported,
				$"Encrypted stream chunk size 2^{chunkSizeLog2} is out of range.");
		}

		return new StreamHeader
		{
			Magic = format.Magic,
			Salt = salt,
			WrapNonce = wrapNonce,
			WrappedKey = wrappedKey,
			WrapTag = wrapTag,
			NoncePrefix = noncePrefix,
			ChunkSizeLog2 = chunkSizeLog2
		};
	}

	public byte[] ToArray()
	{
		var bytes = new byte[TotalBytes];
		var cursor = bytes.AsSpan();

		Magic.CopyTo(cursor);
		cursor = cursor[MagicBytes..];
		cursor[0] = Version;
		cursor = cursor[1..];
		Salt.CopyTo(cursor);
		cursor = cursor[KeyDerivation.SaltBytes..];
		WrapNonce.CopyTo(cursor);
		cursor = cursor[NonceBytes..];
		WrappedKey.CopyTo(cursor);
		cursor = cursor[KeyDerivation.KeyBytes..];
		WrapTag.CopyTo(cursor);
		cursor = cursor[TagBytes..];
		NoncePrefix.CopyTo(cursor);
		cursor = cursor[NoncePrefixBytes..];
		cursor[0] = (byte)ChunkSizeLog2;

		return bytes;
	}

	// The nonce layout of Tink's AES-GCM-HKDF-STREAMING. The counter binds segment order, and the final
	// flag is what makes a truncated stream fail instead of decrypting to a shorter one.
	public void SegmentNonce(uint segment, bool isFinal, Span<byte> nonce)
	{
		NoncePrefix.CopyTo(nonce);
		BinaryPrimitives.WriteUInt32BigEndian(nonce[NoncePrefixBytes..], segment);
		nonce[NonceBytes - 1] = isFinal ? (byte)1 : (byte)0;
	}
}
