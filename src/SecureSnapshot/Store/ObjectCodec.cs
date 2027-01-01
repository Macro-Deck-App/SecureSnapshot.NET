using System.IO.Compression;
using SecureSnapshot.Cryptography;
using SecureSnapshot.Internal;

namespace SecureSnapshot.Store;

// An object is the STREAM encryption of one marker byte (0 raw, 1 deflate) followed by the content.
internal static class ObjectCodec
{
	public const int ContentIdLength = 64;

	private const byte Raw = 0;
	private const byte Deflated = 1;

	public static async Task<(string ContentId, long Size)> Encode(
		Stream source,
		Stream destination,
		StoreKeys keys,
		bool compress,
		long maxSize,
		IProgress<long>? progress,
		CancellationToken cancellationToken)
	{
		using var hash = keys.CreateContentIdHash();
		await using var encryptor = StreamEncryption.CreateEncryptor(destination,
			keys.Format,
			keys.ObjectKey,
			keys.ObjectAssociatedData,
			true);
		encryptor.WriteByte(compress ? Deflated : Raw);

		var size = 0L;
		var buffer = new byte[81_920];
		await using (var target = compress ? new DeflateStream(encryptor, CompressionLevel.Fastest, true) : null)
		{
			while (true)
			{
				var read = await source.ReadAsync(buffer, cancellationToken);
				if (read == 0)
				{
					break;
				}

				size += read;
				if (size > maxSize)
				{
					throw new SecureSnapshotException(SecureSnapshotError.TooLarge, "The content is too large.");
				}

				hash.AppendData(buffer, 0, read);
				await (target ?? (Stream)encryptor).WriteAsync(buffer.AsMemory(0, read), cancellationToken);
				progress?.Report(read);
			}
		}

		encryptor.Finish();

		return (Convert.ToHexStringLower(hash.GetHashAndReset()), size);
	}

	// The store key is already open when an object is read, so a wrap that does not verify is damage
	// to the object, never a wrong key.
	public static Stream Decode(Stream stored, StoreKeys keys, string contentId, long size)
	{
		DecryptingStream decryptor;
		try
		{
			decryptor = StreamEncryption.CreateDecryptor(stored,
				keys.Format,
				keys.ObjectKey,
				keys.ObjectAssociatedData);
		}
		catch (SecureSnapshotException e) when (e.Error == SecureSnapshotError.WrongKey)
		{
			stored.Dispose();
			throw new SecureSnapshotException(SecureSnapshotError.Corrupt, "Stored content is damaged.", e);
		}
		catch
		{
			stored.Dispose();
			throw;
		}

		Stream content;
		try
		{
			content = decryptor.ReadByte() switch
			{
				Raw => decryptor,
				Deflated => new DeflateStream(decryptor, CompressionMode.Decompress),
				_ => throw new SecureSnapshotException(SecureSnapshotError.Corrupt, "Stored content is damaged.")
			};
		}
		catch
		{
			decryptor.Dispose();
			throw;
		}

		return new VerifyingReadStream(new CorruptOnInvalidData(content, "Stored content is damaged."),
			keys.CreateContentIdHash(),
			contentId,
			size);
	}

	public static bool IsContentId(string? value)
	{
		return value is { Length: ContentIdLength } && value.All(char.IsAsciiHexDigitLower);
	}
}
