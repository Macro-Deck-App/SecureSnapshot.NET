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
	/// <summary>
	/// Writes an archive of the request's sources to <paramref name="destination"/>, encrypted under
	/// <paramref name="key"/>, and returns its index.
	/// </summary>
	/// <remarks>
	/// <paramref name="destination"/> holds a valid archive only once this returns. Write to a temporary
	/// file and move it into place, so an interrupted export never leaves a file that looks complete.
	/// </remarks>
	/// <exception cref="ArgumentException">
	/// Two sources have the same path, or the path of one is a folder of another.
	/// </exception>
	/// <exception cref="InvalidOperationException">
	/// The application's fields in the manifest or the index keep it from reading back as it was written, or
	/// <see cref="ArchiveWriteRequest.CompleteIndex"/> changed more than those fields.
	/// </exception>
	/// <exception cref="SecureSnapshotException">
	/// <see cref="SecureSnapshotError.TooLarge"/> when the backup exceeds the limits.
	/// </exception>
	public static async Task<ContentIndex> WriteAsync(
		Stream destination,
		ArchiveWriteRequest request,
		RecoveryKey key,
		CancellationToken cancellationToken = default)
	{
		// A key disposed while the write is running is zeroed, and the archive must not be encrypted under that.
		var keyBytes = key.Memory.ToArray();
		try
		{
			return await Write(destination, request, key, keyBytes, cancellationToken);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(keyBytes);
		}
	}

	/// <summary>
	/// Reads the manifest without any key, so a foreign archive can be described before its key is asked
	/// for. Returns null for a file that is not an archive, and for one whose manifest this version cannot read:
	/// opening that says why. The result is unauthenticated.
	/// </summary>
	/// <remarks>
	/// A stream that cannot seek is copied to a temporary file first, here and in the methods below.
	/// </remarks>
	public static async Task<BackupManifest?> ReadManifestAsync(
		Stream archive,
		CancellationToken cancellationToken = default)
	{
		var reading = await Container.ReadManifest(archive, SnapshotLimits.Default.MaxArchiveBytes, cancellationToken);

		return reading.Manifest;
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

		var payloadFile = TemporaryFile.Create(workDirectory);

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

			// The index names every path as well, in more bytes than the directory needs for it.
			if (!await ZipDirectory.IsWithin(payloadFile,
				limits.MaxEntries + 2L,
				limits.MaxContentIndexBytes + 1024,
				cancellationToken))
			{
				throw new SecureSnapshotException(SecureSnapshotError.TooLarge, "The backup holds too many entries.");
			}

			var payload = new ZipArchive(payloadFile, ZipArchiveMode.Read, false);
			try
			{
				var index = await Container.ReadIndex(payload, key.Format, limits, cancellationToken);

				return new ArchiveContent(manifest, index, key.Format, limits, payload);
			}
			catch
			{
				payload.Dispose();
				throw;
			}
		}
		catch (Exception e) when (Container.IsMalformedZip(e))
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

	private static async Task<ContentIndex> Write(
		Stream destination,
		ArchiveWriteRequest request,
		RecoveryKey key,
		byte[] keyBytes,
		CancellationToken cancellationToken)
	{
		var limits = request.Limits;
		if (request.Files.Count > limits.MaxEntries)
		{
			throw new SecureSnapshotException(SecureSnapshotError.TooLarge, "The backup holds too many entries.");
		}

		SnapshotSource.EnsureDistinctPaths(request.Files, nameof(request));

		request.Manifest.RecoveryKeyId = key.Id;
		request.Manifest.Encryption = new ManifestEncryption();
		var manifestBytes = Container.SerializeManifest(request.Manifest);
		var index = new ContentIndex { Skipped = [.. request.Skipped] };
		var total = new Total(limits.MaxArchiveBytes);

		using var outer = new ZipArchive(destination, ZipArchiveMode.Create, true);
		await using (var encryptor
			= await Container.BeginWrite(outer, manifestBytes, key.Format, keyBytes, cancellationToken))
		{
			try
			{
				using (var inner = new ZipArchive(encryptor, ZipArchiveMode.Create, true))
				{
					await WriteEntry(inner, Container.ManifestEntry, manifestBytes, cancellationToken);

					foreach (var file in request.Files)
					{
						cancellationToken.ThrowIfCancellationRequested();

						var entry = await WriteSource(inner,
							Container.EntryName(file.Path, key.Format),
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

					var writtenIndex = new WrittenIndex(index);
					request.CompleteIndex?.Invoke(index);

					// Written last so it can describe every entry before it. Readers look it up by name.
					var indexBytes = Container.SerializeIndex(index,
						writtenIndex,
						key.Format,
						limits,
						limits.MaxArchiveBytes);
					await WriteEntry(inner, Container.ContentIndexEntry, indexBytes, cancellationToken);
				}

				// Checked before the final segment, which would turn the refused file into a valid archive.
				if (encryptor.FinishedLength > limits.MaxArchiveBytes)
				{
					throw new SecureSnapshotException(SecureSnapshotError.TooLarge,
						"The backup is too large for one archive.");
				}

				encryptor.Finish();
			}
			catch
			{
				encryptor.Abort();
				throw;
			}
		}

		return index;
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
		catch (Exception e) when (!source.IsRequired && e is IOException or UnauthorizedAccessException)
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
		private readonly SnapshotFormat _format;
		private readonly ZipArchive _payload;

		public ArchiveContent(
			BackupManifest manifest,
			ContentIndex index,
			SnapshotFormat format,
			SnapshotLimits limits,
			ZipArchive payload)
			: base(manifest, index)
		{
			_format = format;
			_payload = payload;
			Validate(index, limits, limits.MaxArchiveBytes);
		}

		public override Task<Stream> OpenEntryAsync(ContentEntry entry, CancellationToken cancellationToken = default)
		{
			if (!Contains(entry))
			{
				throw new ArgumentException("The entry is not part of this backup.", nameof(entry));
			}

			var zipEntry = _payload.GetEntry(Container.EntryName(entry.Path, _format))
				?? throw new SecureSnapshotException(SecureSnapshotError.Corrupt,
					$"'{entry.Path}' is missing from the backup.");
			if (string.IsNullOrEmpty(entry.Sha256))
			{
				throw new SecureSnapshotException(SecureSnapshotError.Corrupt,
					$"The backup records no checksum for '{entry.Path}'.");
			}

			var message = $"'{entry.Path}' is damaged in the backup.";
			Stream content;
			try
			{
				content = new CorruptOnInvalidData(zipEntry.Open(), message);
			}
			catch (Exception e) when (Container.IsMalformedZip(e))
			{
				throw new SecureSnapshotException(SecureSnapshotError.Corrupt, message, e);
			}

			return Task.FromResult<Stream>(new VerifyingReadStream(content,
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
