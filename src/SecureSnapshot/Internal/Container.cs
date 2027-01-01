using System.IO.Compression;
using System.Text.Json;
using SecureSnapshot.Cryptography;

namespace SecureSnapshot.Internal;

// The outer ZIP shared by archives and snapshot files: a plaintext manifest.json and an encrypted
// payload.enc whose key wrap takes the manifest bytes as associated data. See docs/format.md, Container.
internal static class Container
{
	public const string ManifestEntry = "manifest.json";
	public const string PayloadEntry = "payload.enc";
	public const string ContentIndexEntry = "content.json";
	public const string FilesPrefix = "files/";

	private const int MaxOuterEntries = 8;
	private const int MaxManifestBytes = 256 * 1024;

	public static async Task<EncryptingStream> BeginWrite(
		ZipArchive outer,
		byte[] manifestBytes,
		SnapshotFormat format,
		ReadOnlyMemory<byte> key,
		CancellationToken cancellationToken)
	{
		// The manifest is written first and its exact bytes are the associated data of the key wrap, so a
		// later edit to it breaks decryption instead of changing what the backup claims to be.
		var manifestEntry = outer.CreateEntry(ManifestEntry, CompressionLevel.Optimal);
		await using (var manifestStream = manifestEntry.Open())
		{
			await manifestStream.WriteAsync(manifestBytes, cancellationToken);
		}

		var payloadStream = outer.CreateEntry(PayloadEntry, CompressionLevel.NoCompression).Open();

		return StreamEncryption.CreateEncryptor(payloadStream, format, key.Span, manifestBytes);
	}

	public static async Task<BackupManifest?> ReadManifest(Stream container, CancellationToken cancellationToken)
	{
		try
		{
			using var outer = new ZipArchive(container, ZipArchiveMode.Read, true);
			var bytes = await ReadManifestBytes(outer, cancellationToken);

			return bytes is null ? null : SnapshotJson.TryDeserialize<BackupManifest>(bytes);
		}
		catch (InvalidDataException)
		{
			return null;
		}
	}

	// Decrypts the whole payload into destination. A key whose id is the one the manifest names but
	// which does not unwrap means the container was changed, and is reported as damage.
	public static async Task<BackupManifest> DecryptPayload(
		Stream container,
		SnapshotFormat format,
		ReadOnlyMemory<byte> key,
		string keyId,
		Stream destination,
		long maxPayloadBytes,
		IProgress<long>? progress,
		CancellationToken cancellationToken)
	{
		try
		{
			using var outer = new ZipArchive(container, ZipArchiveMode.Read, true);
			var manifestBytes = await ReadManifestBytes(outer, cancellationToken)
				?? throw new SecureSnapshotException(SecureSnapshotError.Corrupt,
					"The backup has no readable manifest.");
			var manifest = SnapshotJson.TryDeserialize<BackupManifest>(manifestBytes)
				?? throw new SecureSnapshotException(SecureSnapshotError.Corrupt, "The backup manifest is not valid.");
			EnsureSupported(manifest);

			if (manifest.RecoveryKeyId.Length > 0
				&& !string.Equals(manifest.RecoveryKeyId, keyId, StringComparison.Ordinal))
			{
				throw new SecureSnapshotException(SecureSnapshotError.WrongKey,
					"The backup was made with a different key.");
			}

			var payloadEntry = outer.GetEntry(PayloadEntry)
				?? throw new SecureSnapshotException(SecureSnapshotError.Corrupt, "The backup has no payload.");
			if (payloadEntry.Length > maxPayloadBytes)
			{
				throw new SecureSnapshotException(SecureSnapshotError.TooLarge, "The backup payload is too large.");
			}

			await using var payloadStream = payloadEntry.Open();
			DecryptingStream decryptor;
			try
			{
				decryptor = StreamEncryption.CreateDecryptor(payloadStream, format, key.Span, manifestBytes, true);
			}
			catch (SecureSnapshotException e) when (e.Error == SecureSnapshotError.WrongKey
				&& manifest.RecoveryKeyId.Length > 0)
			{
				throw new SecureSnapshotException(SecureSnapshotError.Corrupt,
					"The backup failed authentication: its manifest or key wrap was changed.",
					e);
			}

			await using (decryptor)
			{
				var buffer = new byte[81_920];
				var total = 0L;

				while (true)
				{
					var read = await decryptor.ReadAsync(buffer, cancellationToken);
					if (read == 0)
					{
						break;
					}

					total += read;
					if (total > maxPayloadBytes)
					{
						throw new SecureSnapshotException(SecureSnapshotError.TooLarge,
							"The backup expands beyond the supported size.");
					}

					await destination.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
					progress?.Report(read);
				}
			}

			await destination.FlushAsync(cancellationToken);

			return manifest;
		}
		catch (InvalidDataException e)
		{
			throw new SecureSnapshotException(SecureSnapshotError.Corrupt, $"The backup is corrupt: {e.Message}", e);
		}
	}

	public static void EnsureSupported(BackupManifest manifest)
	{
		if (manifest.FormatVersion is < 1 or > BackupManifest.CurrentFormatVersion)
		{
			throw new SecureSnapshotException(SecureSnapshotError.Unsupported,
				$"Backup format {manifest.FormatVersion} is not supported.");
		}

		if (manifest.Encryption is not { IsSupported: true })
		{
			throw new SecureSnapshotException(SecureSnapshotError.Unsupported,
				"The backup is encrypted in a way this version does not read.");
		}
	}

	public static async Task<ContentIndex> ReadIndex(
		ZipArchive payload,
		SnapshotFormat format,
		long maxIndexBytes,
		CancellationToken cancellationToken)
	{
		var entry = payload.GetEntry(ContentIndexEntry)
			?? throw new SecureSnapshotException(SecureSnapshotError.Corrupt, "The backup has no content index.");
		if (entry.Length > maxIndexBytes)
		{
			throw new SecureSnapshotException(SecureSnapshotError.TooLarge, "The backup content index is too large.");
		}

		byte[]? bytes;
		await using (var stream = entry.Open())
		{
			bytes = await BoundedRead.ReadAll(stream, maxIndexBytes, cancellationToken);
		}

		if (bytes is null)
		{
			throw new SecureSnapshotException(SecureSnapshotError.TooLarge, "The backup content index is too large.");
		}

		var index = SnapshotJson.TryDeserialize<ContentIndex>(bytes);
		if (index?.Entries is null || index.Entries.Any(item => item is null))
		{
			throw new SecureSnapshotException(SecureSnapshotError.Corrupt, "The backup content index is not valid.");
		}

		index.Skipped ??= [];
		TakeInSeparateEntry(index, format);

		return index;
	}

	// The name of an entry inside an archive payload.
	public static string EntryName(string path, SnapshotFormat format)
	{
		return path == format.SeparateEntry?.Path ? path : FilesPrefix + path;
	}

	public static byte[] SerializeIndex(ContentIndex index, SnapshotFormat format)
	{
		if (format.SeparateEntry is not { } separate)
		{
			return SnapshotJson.Serialize(index);
		}

		if (index.Properties?.ContainsKey(separate.IndexProperty) == true)
		{
			throw new InvalidOperationException(
				$"The index property '{separate.IndexProperty}' belongs to the format's separate entry.");
		}

		var entry = index.Entries.Find(item => item.Path == separate.Path);
		if (entry is null)
		{
			return SnapshotJson.Serialize(index);
		}

		return SnapshotJson.Serialize(new ContentIndex
		{
			Entries = [.. index.Entries.Where(item => !ReferenceEquals(item, entry))],
			Skipped = index.Skipped,
			Properties = new Dictionary<string, JsonElement>(index.Properties ?? [])
			{
				[separate.IndexProperty] = SnapshotJson.ToElement(entry)
			}
		});
	}

	private static void TakeInSeparateEntry(ContentIndex index, SnapshotFormat format)
	{
		if (format.SeparateEntry is not { } separate
			|| index.Properties?.Remove(separate.IndexProperty, out var element) != true
			|| element.ValueKind == JsonValueKind.Null)
		{
			return;
		}

		var entry = SnapshotJson.TryDeserialize<ContentEntry>(element);
		if (entry?.Path != separate.Path)
		{
			throw new SecureSnapshotException(SecureSnapshotError.Corrupt, "The backup content index is not valid.");
		}

		index.Entries.Insert(0, entry);
	}

	private static async Task<byte[]?> ReadManifestBytes(ZipArchive outer, CancellationToken cancellationToken)
	{
		if (outer.Entries.Count > MaxOuterEntries)
		{
			return null;
		}

		var entry = outer.GetEntry(ManifestEntry);
		if (entry is null || entry.Length > MaxManifestBytes)
		{
			return null;
		}

		await using var stream = entry.Open();

		return await BoundedRead.ReadAll(stream, MaxManifestBytes, cancellationToken);
	}
}
