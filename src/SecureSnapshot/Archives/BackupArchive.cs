using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using SecureSnapshot.Internal;

namespace SecureSnapshot.Archives;

/// <summary>
/// A self-contained encrypted backup in one file: the exchange format, written for an export and read on
/// import. The layout is specified in docs/format.md, Archive.
/// </summary>
public static class BackupArchive
{
	private const string FilesPrefix = "files/";

	/// <summary>
	/// Writes an archive of the request's sources to <paramref name="destination"/>, encrypted under
	/// <paramref name="key"/>, and returns its index.
	/// </summary>
	/// <remarks>
	/// <paramref name="destination"/> holds a valid archive only once this returns. Write to a temporary
	/// file and move it into place, so an interrupted export never leaves a file that looks complete.
	/// </remarks>
	public static async Task<ContentIndex> WriteAsync(
		Stream destination,
		ArchiveWriteRequest request,
		RecoveryKey key,
		CancellationToken cancellationToken = default)
	{
		var limits = request.Limits;
		if (request.Files.Count > limits.MaxEntries)
		{
			throw new SecureSnapshotException(SecureSnapshotError.TooLarge, "The backup holds too many entries.");
		}

		request.Manifest.RecoveryKeyId = key.Id;
		request.Manifest.Encryption = new ManifestEncryption();
		var manifestBytes = SnapshotJson.Serialize(request.Manifest);
		var index = new ContentIndex { Skipped = [.. request.Skipped] };
		var total = new Total(limits.MaxArchiveBytes);

		using var outer = new ZipArchive(destination, ZipArchiveMode.Create, true);
		await using (var encryptor
			= await Container.BeginWrite(outer, manifestBytes, key.Format, key.Memory, cancellationToken))
		{
			using (var inner = new ZipArchive(encryptor, ZipArchiveMode.Create, true))
			{
				await WriteEntry(inner, Container.ManifestEntry, manifestBytes, cancellationToken);

				if (request.Database is { } database)
				{
					index.Database = await WriteSource(inner,
							ContentIndex.DatabasePath,
							database,
							CompressionLevel.Fastest,
							request,
							total,
							cancellationToken)
						?? throw new IOException("The database source could not be opened.");
					index.Database.Path = ContentIndex.DatabasePath;
					request.EntriesProcessed?.Report(1);
				}

				foreach (var file in request.Files)
				{
					cancellationToken.ThrowIfCancellationRequested();

					var entry = await WriteSource(inner,
						FilesPrefix + file.Path,
						file,
						EntryCompression.ShouldCompress(file.Path)
							? CompressionLevel.Fastest
							: CompressionLevel.NoCompression,
						request,
						total,
						cancellationToken);
					request.EntriesProcessed?.Report(1);

					if (entry is null)
					{
						index.Skipped.Add(new SkippedEntry { Path = file.Path, Reason = "unreadable" });
						continue;
					}

					index.Entries.Add(entry);
				}

				request.CompleteIndex?.Invoke(index);

				// Written last so it can describe every entry before it. Readers look it up by name.
				var indexBytes = SnapshotJson.Serialize(index);
				if (indexBytes.LongLength > limits.MaxContentIndexBytes)
				{
					throw new SecureSnapshotException(SecureSnapshotError.TooLarge,
						"The backup holds too many entries.");
				}

				await WriteEntry(inner, Container.ContentIndexEntry, indexBytes, cancellationToken);
			}

			encryptor.Finish();
		}

		return index;
	}

	/// <summary>
	/// Reads the manifest without any key, so a foreign archive can be described before its key is asked
	/// for. Returns null for a file that is not an archive. The result is unauthenticated.
	/// </summary>
	public static Task<BackupManifest?> ReadManifestAsync(Stream archive, CancellationToken cancellationToken = default)
	{
		return Container.ReadManifest(archive, cancellationToken);
	}

	/// <summary>
	/// Decrypts and authenticates the whole payload without unpacking or storing it, to check an archive end to end.
	/// </summary>
	/// <exception cref="SecureSnapshotException">
	/// <see cref="SecureSnapshotError.WrongKey"/> when the manifest names a different key, and
	/// <see cref="SecureSnapshotError.Corrupt"/> when it names this key but the archive does not authenticate.
	/// </exception>
	public static async Task VerifyAsync(
		Stream archive,
		RecoveryKey key,
		SnapshotLimits? limits = null,
		IProgress<long>? bytesProcessed = null,
		CancellationToken cancellationToken = default)
	{
		await Container.DecryptPayload(archive,
			key.Format,
			key.Memory,
			key.Id,
			Stream.Null,
			(limits ?? SnapshotLimits.Default).MaxArchiveBytes,
			bytesProcessed,
			cancellationToken);
	}

	/// <summary>
	/// Decrypts and authenticates the whole archive before returning its content.
	/// </summary>
	/// <param name="workDirectory">
	/// Receives the decrypted payload as a temporary file, which holds plaintext until the returned content
	/// is disposed. It must be a directory only this process writes to.
	/// </param>
	public static async Task<BackupContent> OpenAsync(
		Stream archive,
		RecoveryKey key,
		string workDirectory,
		SnapshotLimits? limits = null,
		IProgress<long>? bytesDecrypted = null,
		CancellationToken cancellationToken = default)
	{
		limits ??= SnapshotLimits.Default;
		Directory.CreateDirectory(workDirectory);

		var payloadPath = Path.Combine(workDirectory, $"{Guid.NewGuid():N}.payload");
		var payloadFile = new FileStream(payloadPath,
			FileMode.CreateNew,
			FileAccess.ReadWrite,
			FileShare.None,
			81_920,
			FileOptions.DeleteOnClose);

		try
		{
			var manifest = await Container.DecryptPayload(archive,
				key.Format,
				key.Memory,
				key.Id,
				payloadFile,
				limits.MaxArchiveBytes,
				bytesDecrypted,
				cancellationToken);
			payloadFile.Position = 0;

			var payload = new ZipArchive(payloadFile, ZipArchiveMode.Read, false);
			try
			{
				if (payload.Entries.Count > limits.MaxEntries + 3)
				{
					throw new SecureSnapshotException(SecureSnapshotError.TooLarge,
						"The backup holds too many entries.");
				}

				var index = await Container.ReadIndex(payload, limits.MaxContentIndexBytes, cancellationToken);

				return new ArchiveContent(manifest, index, limits, payload);
			}
			catch
			{
				payload.Dispose();
				throw;
			}
		}
		catch (InvalidDataException e)
		{
			await payloadFile.DisposeAsync();
			throw new SecureSnapshotException(SecureSnapshotError.Corrupt, $"The backup is corrupt: {e.Message}", e);
		}
		catch
		{
			await payloadFile.DisposeAsync();
			throw;
		}
	}

	private static async Task<ContentEntry?> WriteSource(
		ZipArchive inner,
		string entryName,
		SnapshotSource source,
		CompressionLevel compression,
		ArchiveWriteRequest request,
		Total total,
		CancellationToken cancellationToken)
	{
		Stream stream;
		try
		{
			stream = await source.Open(cancellationToken);
		}
		catch (Exception e) when (e is IOException or UnauthorizedAccessException)
		{
			return null;
		}

		await using (stream)
		{
			var zipEntry = inner.CreateEntry(entryName, compression);
			await using var target = zipEntry.Open();
			using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
			var buffer = new byte[81_920];
			var size = 0L;

			while (true)
			{
				var read = await stream.ReadAsync(buffer, cancellationToken);
				if (read == 0)
				{
					break;
				}

				size += read;
				if (size > request.Limits.MaxEntryBytes)
				{
					throw new SecureSnapshotException(SecureSnapshotError.TooLarge, $"'{source.Path}' is too large.");
				}

				total.Add(read);
				hash.AppendData(buffer, 0, read);
				await target.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
				request.BytesProcessed?.Report(read);
			}

			return new ContentEntry
			{
				Path = source.Path,
				Size = size,
				Sha256 = Convert.ToHexStringLower(hash.GetHashAndReset()),
				Properties = source.Properties is null ? null : new Dictionary<string, JsonElement>(source.Properties)
			};
		}
	}

	private static async Task WriteEntry(
		ZipArchive archive,
		string name,
		byte[] content,
		CancellationToken cancellationToken)
	{
		var entry = archive.CreateEntry(name, CompressionLevel.Optimal);
		await using var stream = entry.Open();
		await stream.WriteAsync(content, cancellationToken);
	}

	private sealed class Total(long limit)
	{
		private long _bytes;

		public void Add(long bytes)
		{
			_bytes += bytes;
			if (_bytes > limit)
			{
				throw new SecureSnapshotException(SecureSnapshotError.TooLarge,
					"The backup is too large for one archive.");
			}
		}
	}

	private sealed class ArchiveContent : BackupContent
	{
		private readonly ZipArchive _payload;

		public ArchiveContent(BackupManifest manifest, ContentIndex index, SnapshotLimits limits, ZipArchive payload)
			: base(manifest, index)
		{
			_payload = payload;
			Validate(index, limits, limits.MaxArchiveBytes);
		}

		public override Task<Stream> OpenEntryAsync(ContentEntry entry, CancellationToken cancellationToken = default)
		{
			if (!Contains(entry))
			{
				throw new ArgumentException("The entry is not part of this backup.", nameof(entry));
			}

			var name = ReferenceEquals(entry, Index.Database) ? ContentIndex.DatabasePath : FilesPrefix + entry.Path;

			var zipEntry = _payload.GetEntry(name)
				?? throw new SecureSnapshotException(SecureSnapshotError.Corrupt,
					$"'{entry.Path}' is missing from the backup.");
			if (entry.Sha256.Length == 0)
			{
				throw new SecureSnapshotException(SecureSnapshotError.Corrupt,
					$"The backup records no checksum for '{entry.Path}'.");
			}

			return Task.FromResult<Stream>(new VerifyingReadStream(zipEntry.Open(),
				IncrementalHash.CreateHash(HashAlgorithmName.SHA256),
				entry.Sha256,
				entry.Size));
		}

		public override ValueTask DisposeAsync()
		{
			_payload.Dispose();

			return ValueTask.CompletedTask;
		}
	}
}
