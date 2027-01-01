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

	// What a container holds besides its payload: the manifest and the ZIP records.
	private const int ContainerOverhead = 1 << 20;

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

	public static async Task<ManifestReading> ReadManifest(
		Stream container,
		long maxPayloadBytes,
		CancellationToken cancellationToken)
	{
		try
		{
			using var outer = await OpenOuter(container, maxPayloadBytes, cancellationToken);
			var bytes = await ReadManifestBytes(outer, cancellationToken);

			return bytes is null ? default : ParseManifest(bytes);
		}
		catch (SecureSnapshotException e)
		{
			return new ManifestReading(null, Refusal: e);
		}
		catch (Exception e) when (IsMalformedZip(e))
		{
			return default;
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
			using var outer = await OpenOuter(container, maxPayloadBytes, cancellationToken);
			var manifestBytes = await ReadManifestBytes(outer, cancellationToken)
				?? throw new SecureSnapshotException(SecureSnapshotError.Corrupt,
					"The backup has no readable manifest.");
			var reading = ParseManifest(manifestBytes);
			var manifest = reading.Manifest
				?? throw reading.Refusal
					?? new SecureSnapshotException(SecureSnapshotError.Corrupt, "The backup manifest is not valid.");
			EnsureSupported(manifest);

			var namesKey = !string.IsNullOrEmpty(manifest.RecoveryKeyId);
			if (namesKey && !string.Equals(manifest.RecoveryKeyId, keyId, StringComparison.Ordinal))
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
				&& namesKey)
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
		catch (Exception e) when (IsMalformedZip(e))
		{
			throw new SecureSnapshotException(SecureSnapshotError.Corrupt, $"The backup is corrupt: {e.Message}", e);
		}
	}

	// ZipArchive reports a damaged header as an unsupported feature when the changed bits happen to name one.
	public static bool IsMalformedZip(Exception exception)
	{
		return exception is InvalidDataException or NotSupportedException;
	}

	// A snapshot whose manifest does not read would be reported as written and then removed by garbage
	// collection, so the bytes are read back before anything is stored.
	public static byte[] SerializeManifest(BackupManifest manifest)
	{
		var bytes = Serialize(manifest);
		if (bytes.Length > MaxManifestBytes)
		{
			throw new SecureSnapshotException(SecureSnapshotError.TooLarge, "The backup manifest is too large.");
		}

		var read = SnapshotJson.TryDeserialize<BackupManifest>(bytes);
		if (read is null
			|| read.FormatVersion != BackupManifest.CurrentFormatVersion
			|| read.Encryption is not { IsSupported: true }
			|| read.BackupId != manifest.BackupId
			|| read.CreatedAt != manifest.CreatedAt
			|| read.RecoveryKeyId != manifest.RecoveryKeyId)
		{
			throw NotReadable("manifest");
		}

		return bytes;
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
		SnapshotLimits limits,
		CancellationToken cancellationToken)
	{
		var maxIndexBytes = limits.MaxContentIndexBytes;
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

		return ParseIndex(bytes, format, limits);
	}

	// The name of an entry inside an archive payload.
	public static string EntryName(string path, SnapshotFormat format)
	{
		return path == format.SeparateEntry?.Path ? path : FilesPrefix + path;
	}

	// The application completes the index after the content was written, so what it changed beyond its own
	// fields would no longer describe that content.
	public static byte[] SerializeIndex(
		ContentIndex index,
		WrittenIndex written,
		SnapshotFormat format,
		SnapshotLimits limits,
		long? maxTotalBytes)
	{
		var bytes = SerializeIndex(index, format);
		if (bytes.LongLength > limits.MaxContentIndexBytes)
		{
			throw new SecureSnapshotException(SecureSnapshotError.TooLarge, "The backup content index is too large.");
		}

		ContentIndex read;
		try
		{
			read = ParseIndex(bytes, format, limits);
		}
		catch (SecureSnapshotException e) when (e.Error == SecureSnapshotError.Corrupt)
		{
			throw NotReadable("content index", e);
		}

		BackupContent.Validate(read, limits, maxTotalBytes);

		if (!written.Matches(read))
		{
			throw NotReadable("content index");
		}

		return bytes;
	}

	private static ContentIndex ParseIndex(byte[] bytes, SnapshotFormat format, SnapshotLimits limits)
	{
		if (JsonValues.AreMoreThan(bytes, limits.MaxContentIndexValues))
		{
			throw new SecureSnapshotException(SecureSnapshotError.TooLarge,
				"The backup content index holds too many values.");
		}

		var index = SnapshotJson.TryDeserialize<ContentIndex>(bytes);
		if (index?.Entries is null
			|| index.Entries.Any(item => item is null)
			|| index.Skipped?.Any(item => item is null) == true)
		{
			throw new SecureSnapshotException(SecureSnapshotError.Corrupt, "The backup content index is not valid.");
		}

		index.Skipped ??= [];
		TakeInSeparateEntry(index, format);

		return index;
	}

	private static byte[] Serialize<T>(T document)
	{
		try
		{
			return SnapshotJson.Serialize(document);
		}
		catch (JsonException e)
		{
			throw new InvalidOperationException("The application's fields are nested too deeply.", e);
		}
	}

	private static InvalidOperationException NotReadable(string document, Exception? inner = null)
	{
		return new InvalidOperationException(
			$"The {document} would not read back as it was written. Check the application's own fields in it.",
			inner);
	}

	private static byte[] SerializeIndex(ContentIndex index, SnapshotFormat format)
	{
		if (format.SeparateEntry is not { } separate)
		{
			return Serialize(index);
		}

		if (index.Properties?.ContainsKey(separate.IndexProperty) == true)
		{
			throw new InvalidOperationException(
				$"The index property '{separate.IndexProperty}' belongs to the format's separate entry.");
		}

		var entry = index.Entries.Find(item => item.Path == separate.Path);
		if (entry is null)
		{
			return Serialize(index);
		}

		return Serialize(new ContentIndex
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

	private static async Task<ZipArchive> OpenOuter(
		Stream container,
		long maxPayloadBytes,
		CancellationToken cancellationToken)
	{
		// ZipArchive would copy a stream it cannot seek in into memory, whatever its size.
		var zip = container.CanSeek
			? container
			: await CopyToTemporaryFile(container, maxPayloadBytes, cancellationToken);
		try
		{
			if (!await ZipDirectory.IsWithin(zip, MaxOuterEntries, long.MaxValue, cancellationToken))
			{
				throw new InvalidDataException("The ZIP holds more entries than a backup.");
			}

			return new ZipArchive(zip, ZipArchiveMode.Read, container.CanSeek);
		}
		catch when (!container.CanSeek)
		{
			await zip.DisposeAsync();
			throw;
		}
	}

	private static async Task<Stream> CopyToTemporaryFile(
		Stream container,
		long maxPayloadBytes,
		CancellationToken cancellationToken)
	{
		var limit = maxPayloadBytes > long.MaxValue - ContainerOverhead
			? long.MaxValue
			: maxPayloadBytes + ContainerOverhead;
		var copy = TemporaryFile.Create(Path.GetTempPath());
		try
		{
			var buffer = new byte[81_920];
			while (true)
			{
				var read = await container.ReadAsync(buffer, cancellationToken);
				if (read == 0)
				{
					return copy;
				}

				if (copy.Length + read > limit)
				{
					throw new SecureSnapshotException(SecureSnapshotError.TooLarge, "The backup is too large.");
				}

				await copy.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
			}
		}
		catch
		{
			await copy.DisposeAsync();
			throw;
		}
	}

	private static ManifestReading ParseManifest(byte[] bytes)
	{
		if (SnapshotJson.TryDeserialize<BackupManifest>(bytes) is { } manifest)
		{
			return new ManifestReading(manifest, bytes.Length);
		}

		try
		{
			var options = new JsonDocumentOptions { AllowTrailingCommas = true, MaxDepth = MaxManifestBytes };
			using var document = JsonDocument.Parse(bytes, options);
			if (document.RootElement.ValueKind != JsonValueKind.Object)
			{
				return new ManifestReading(null, bytes.Length);
			}

			return new ManifestReading(null,
				bytes.Length,
				NamesAnotherVersion(document.RootElement)
					? new SecureSnapshotException(SecureSnapshotError.Unsupported,
						"The backup has a format this version does not read.")
					: new SecureSnapshotException(SecureSnapshotError.Corrupt, "The backup manifest is not valid."));
		}
		catch (JsonException)
		{
			return new ManifestReading(null, bytes.Length);
		}
	}

	private static bool NamesAnotherVersion(JsonElement manifest)
	{
		return JsonValues.Named(manifest, nameof(BackupManifest.FormatVersion))
				.Any(version => IsAnotherNumber(version, BackupManifest.CurrentFormatVersion))
			|| JsonValues.Named(manifest, nameof(BackupManifest.Encryption))
				.SelectMany(encryption => JsonValues.Named(encryption, nameof(ManifestEncryption.Version)))
				.Any(version => IsAnotherNumber(version, ManifestEncryption.CurrentVersion));
	}

	private static bool IsAnotherNumber(JsonElement value, int expected)
	{
		return value.ValueKind == JsonValueKind.Number
			&& !(value.TryGetInt32(out var number) && number == expected);
	}

	private static async Task<byte[]?> ReadManifestBytes(ZipArchive outer, CancellationToken cancellationToken)
	{
		var entry = outer.GetEntry(ManifestEntry);
		if (entry is null)
		{
			return null;
		}

		byte[]? bytes = null;
		if (entry.Length <= MaxManifestBytes)
		{
			await using var stream = entry.Open();
			bytes = await BoundedRead.ReadAll(stream, MaxManifestBytes, cancellationToken);
		}

		return bytes
			?? throw new SecureSnapshotException(SecureSnapshotError.TooLarge, "The backup manifest is too large.");
	}
}
