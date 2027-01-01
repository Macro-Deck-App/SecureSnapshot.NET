using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace SecureSnapshot.Tests.TestSupport;

// An independent reading of docs/format.md, Encrypted stream, written from the specification with the
// framework primitives only. Tests use it to check the library against the format, not against itself.
internal static class SpecStream
{
	public const int HeaderBytes = 4 + 1 + 16 + 12 + 32 + 16 + 7 + 1;
	public const int TagBytes = 16;

	public static byte[] Encrypt(
		byte[] key,
		byte[] associatedData,
		byte[] plaintext,
		byte[] salt,
		byte[] wrapNonce,
		byte[] dataKey,
		byte[] noncePrefix,
		int chunkSizeLog2)
	{
		var header = new byte[HeaderBytes];
		"TEST"u8.CopyTo(header);
		header[4] = 1;
		salt.CopyTo(header, 5);
		wrapNonce.CopyTo(header, 21);
		noncePrefix.CopyTo(header, 81);
		header[88] = (byte)chunkSizeLog2;

		var kek = HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 32, salt, KekLabel("TestApp"));
		using (var wrap = new AesGcm(kek, TagBytes))
		{
			wrap.Encrypt(wrapNonce, dataKey, header.AsSpan(33, 32), header.AsSpan(65, 16), associatedData);
		}

		using var output = new MemoryStream();
		output.Write(header);

		var chunk = 1 << chunkSizeLog2;
		var segments = Math.Max(1, (plaintext.Length + chunk - 1) / chunk);
		using var aes = new AesGcm(dataKey, TagBytes);

		for (var i = 0; i < segments; i++)
		{
			var start = i * chunk;
			var part = plaintext.AsSpan(start, Math.Min(chunk, plaintext.Length - start));
			var ciphertext = new byte[part.Length];
			var tag = new byte[TagBytes];
			aes.Encrypt(Nonce(noncePrefix, (uint)i, i == segments - 1), part, ciphertext, tag, header);
			output.Write(ciphertext);
			output.Write(tag);
		}

		return output.ToArray();
	}

	public static byte[] Decrypt(
		byte[] key,
		byte[] associatedData,
		byte[] stream,
		string formatName = "TestApp",
		string magic = "TEST")
	{
		var header = stream.AsSpan(0, HeaderBytes);
		Assert.That(header[..4].SequenceEqual(Encoding.ASCII.GetBytes(magic)) && header[4] == 1, Is.True, "header");

		var kek = HKDF.DeriveKey(HashAlgorithmName.SHA256,
			key,
			32,
			header.Slice(5, 16).ToArray(),
			KekLabel(formatName));
		var dataKey = new byte[32];
		using (var wrap = new AesGcm(kek, TagBytes))
		{
			wrap.Decrypt(header.Slice(21, 12), header.Slice(33, 32), header.Slice(65, 16), dataKey, associatedData);
		}

		var noncePrefix = header.Slice(81, 7).ToArray();
		var block = (1 << header[88]) + TagBytes;
		var body = stream.AsSpan(HeaderBytes);
		using var output = new MemoryStream();
		using var aes = new AesGcm(dataKey, TagBytes);

		for (uint i = 0;; i++)
		{
			var isFinal = body.Length <= block;
			var segment = body[..Math.Min(block, body.Length)];
			var plaintext = new byte[segment.Length - TagBytes];
			aes.Decrypt(Nonce(noncePrefix, i, isFinal),
				segment[..^TagBytes],
				segment[^TagBytes..],
				plaintext,
				header);
			output.Write(plaintext);

			if (isFinal)
			{
				return output.ToArray();
			}

			body = body[block..];
		}
	}

	private static byte[] KekLabel(string formatName)
	{
		return Encoding.ASCII.GetBytes($"{formatName}.Backup.v1.kek");
	}

	private static byte[] Nonce(byte[] prefix, uint segment, bool isFinal)
	{
		var nonce = new byte[12];
		prefix.CopyTo(nonce, 0);
		BinaryPrimitives.WriteUInt32BigEndian(nonce.AsSpan(7), segment);
		nonce[11] = isFinal ? (byte)1 : (byte)0;

		return nonce;
	}
}
