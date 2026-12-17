using System.Security.Cryptography;

namespace SecureSnapshot.Cryptography;

/// <summary>
/// Streaming authenticated encryption: AES-256-GCM in the STREAM construction, under a fresh random data
/// key per stream that is wrapped under a key derived from the caller's key. The construction is
/// specified in docs/format.md, Encrypted stream.
/// </summary>
public static class StreamEncryption
{
	public const int KeyLength = KeyDerivation.KeyBytes;

	/// <summary>
	/// Writes the stream header to <paramref name="destination"/> and returns the stream to write plaintext to.
	/// </summary>
	/// <param name="format">Supplies the stream magic and the key wrapping label.</param>
	/// <param name="key">32 uniformly random bytes. The stream's data key is wrapped under a key derived from it.</param>
	/// <param name="associatedData">
	/// Authenticated with the data key wrap, so the stream decrypts only together with exactly these bytes.
	/// </param>
	public static EncryptingStream CreateEncryptor(
		Stream destination,
		SnapshotFormat format,
		ReadOnlySpan<byte> key,
		ReadOnlySpan<byte> associatedData,
		bool leaveOpen = false)
	{
		EnsureKeyLength(key);

		ArgumentNullException.ThrowIfNull(format);

		var header = StreamHeader.Create(format);
		var kek = KeyDerivation.Derive(key, header.Salt, format.StreamKekLabel);
		var dek = RandomNumberGenerator.GetBytes(KeyDerivation.KeyBytes);

		try
		{
			using (var wrap = new AesGcm(kek, StreamHeader.TagBytes))
			{
				wrap.Encrypt(header.WrapNonce, dek, header.WrappedKey, header.WrapTag, associatedData);
			}

			var headerBytes = header.ToArray();
			destination.Write(headerBytes);

			return new EncryptingStream(destination, header, headerBytes, dek, leaveOpen);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(kek);
			CryptographicOperations.ZeroMemory(dek);
		}
	}

	/// <summary>
	/// Reads and unwraps the stream header and returns the stream to read plaintext from.
	/// </summary>
	/// <exception cref="SecureSnapshotException">
	/// <see cref="SecureSnapshotError.WrongKey"/> when the data key wrap does not authenticate under
	/// <paramref name="key"/> and <paramref name="associatedData"/>; <see cref="SecureSnapshotError.Corrupt"/>
	/// or <see cref="SecureSnapshotError.Unsupported"/> for a header that cannot be read.
	/// </exception>
	public static DecryptingStream CreateDecryptor(
		Stream source,
		SnapshotFormat format,
		ReadOnlySpan<byte> key,
		ReadOnlySpan<byte> associatedData,
		bool leaveOpen = false)
	{
		ArgumentNullException.ThrowIfNull(format);
		EnsureKeyLength(key);

		var headerBytes = new byte[StreamHeader.TotalBytes];
		if (source.ReadAtLeast(headerBytes, headerBytes.Length, false) != headerBytes.Length)
		{
			throw new SecureSnapshotException(SecureSnapshotError.Corrupt, "The encrypted stream is too short.");
		}

		var header = StreamHeader.Parse(headerBytes, format);
		var kek = KeyDerivation.Derive(key, header.Salt, format.StreamKekLabel);
		var dek = new byte[KeyDerivation.KeyBytes];

		try
		{
			try
			{
				using var wrap = new AesGcm(kek, StreamHeader.TagBytes);
				wrap.Decrypt(header.WrapNonce, header.WrappedKey, header.WrapTag, dek, associatedData);
			}
			catch (CryptographicException e)
			{
				throw new SecureSnapshotException(SecureSnapshotError.WrongKey,
					"The encrypted stream could not be opened with this key.",
					e);
			}

			return new DecryptingStream(source, header, headerBytes, dek, leaveOpen);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(kek);
			CryptographicOperations.ZeroMemory(dek);
		}
	}

	private static void EnsureKeyLength(ReadOnlySpan<byte> key)
	{
		if (key.Length != KeyLength)
		{
			throw new ArgumentException($"The key must be {KeyLength} bytes.", nameof(key));
		}
	}
}
