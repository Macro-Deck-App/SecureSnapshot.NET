using System.Security.Cryptography;
using System.Text;
using SecureSnapshot.Cryptography;

namespace SecureSnapshot.Tests.TestSupport;

// Builds an archive the way someone holding its key could, with an index and entries of their choosing,
// using only the public encryption primitive. This is what importing a backup from elsewhere faces.
internal static class ForeignArchive
{
	public static byte[] Build(RecoveryKey key, string indexJson, params (string Name, byte[] Content)[] files)
	{
		var manifest = Encoding.UTF8.GetBytes($$$"""
												 {"formatVersion":1,"backupId":"{{{Guid.NewGuid()}}}","createdAt":"2026-01-01T00:00:00+00:00",
												 "recoveryKeyId":"{{{key.Id}}}","encryption":{"version":1,"cipher":"AES-256-GCM-STREAM","kdf":"HKDF-SHA256"}}
												 """);
		var inner = Zip.Create([.. files, ("content.json", Encoding.UTF8.GetBytes(indexJson))]);

		var keyBytes = new byte[RecoveryKey.Length];
		key.CopyTo(keyBytes);
		using var payload = new MemoryStream();
		using (var encryptor = StreamEncryption.CreateEncryptor(payload, key.Format, keyBytes, manifest, true))
		{
			encryptor.Write(inner);
		}

		CryptographicOperations.ZeroMemory(keyBytes);

		return Zip.Create([("manifest.json", manifest), ("payload.enc", payload.ToArray())]);
	}

	public static string Sha256(byte[] content)
	{
		return Convert.ToHexStringLower(SHA256.HashData(content));
	}
}
