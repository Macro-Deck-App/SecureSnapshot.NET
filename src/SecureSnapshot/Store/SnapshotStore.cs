using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using SecureSnapshot.Internal;
using SecureSnapshot.Storage;

namespace SecureSnapshot.Store;

/// <summary>
/// Incremental, deduplicated snapshots in a content-addressed store on any <see cref="IStorageProvider"/>.
/// </summary>
/// <remarks>
/// <para>
/// Each recovery key has its own store: a random store key, wrapped under the recovery key, encrypts every
/// object and snapshot in it. A file is stored once per store under a keyed content id, and a snapshot is a
/// small encrypted index of which content each path had.
/// </para>
/// <para>
/// Operations of one instance run one at a time. Two instances, or two processes, must not work on the same
/// storage at once: garbage collection could delete an object a snapshot being written is about to refer to.
/// </para>
/// </remarks>
public sealed class SnapshotStore : IDisposable
{
	private const string DocumentName = "store.json";
	private const string DocumentCopyName = "store.json.bak";
	private const int MaxDocumentBytes = 64 * 1024;
	private const int SnapshotPayloadOverhead = 1 << 20;

	private readonly IStorageProvider _storage;
	private readonly string _workDirectory;
	private readonly SemaphoreSlim _gate = new(1, 1);

	/// <param name="format">
	/// The format the store's data is written in. Every key passed to the store must be of the same format.
	/// </param>
	/// <param name="workDirectory">
	/// Receives encrypted objects and snapshot files before they are handed to the storage. It holds no
	/// plaintext. On the same volume as a <see cref="LocalStorageProvider"/>, files are moved instead of copied.
	/// </param>
	public SnapshotStore(
		IStorageProvider storage,
		SnapshotFormat format,
		string workDirectory,
		SnapshotStoreOptions? options = null)
	{
		ArgumentNullException.ThrowIfNull(storage);
		ArgumentNullException.ThrowIfNull(format);
		ArgumentException.ThrowIfNullOrEmpty(workDirectory);
		options ??= SnapshotStoreOptions.Default;
		if (!StorageIds.IsValidPrefix(options.Prefix) || options.Prefix.Length == 0)
		{
			throw new ArgumentException("The store prefix must be a storage prefix ending in '/'.", nameof(options));
		}

		_storage = storage;
		Format = format;
		_workDirectory = Path.GetFullPath(workDirectory);
		Options = options;
	}

	public SnapshotFormat Format { get; }

	public SnapshotStoreOptions Options { get; }

	/// <summary>
	/// Lists the snapshots of every store, whichever key they belong to, with their unauthenticated manifests.
	/// </summary>
	public async Task<IReadOnlyList<StoredSnapshot>> ListSnapshotsAsync(CancellationToken cancellationToken = default)
	{
		await _gate.WaitAsync(cancellationToken);
		try
		{
			var snapshots = new List<StoredSnapshot>();
			foreach (var store in await ListStores(cancellationToken))
			{
				foreach (var file in await ListSnapshotFiles(store.Prefix, cancellationToken))
				{
					snapshots.Add(new StoredSnapshot(file.StorageId,
						store.StoreId,
						file.Length,
						await ReadManifest(file.StorageId, cancellationToken)));
				}
			}

			return snapshots;
		}
		finally
		{
			_gate.Release();
		}
	}

	/// <summary>
	/// Reads every source once to find what the store does not hold yet, without writing anything. The
	/// returned draft holds this store's lock until it is committed or disposed.
	/// </summary>
	/// <exception cref="SecureSnapshotException">
	/// <see cref="SecureSnapshotError.TooLarge"/> when an entry or the index exceeds the limits.
	/// </exception>
	/// <exception cref="IOException">The database source could not be opened, or the storage failed.</exception>
	public async Task<SnapshotDraft> PrepareSnapshotAsync(
		SnapshotRequest request,
		RecoveryKey key,
		IProgress<long>? bytesScanned = null,
		CancellationToken cancellationToken = default)
	{
		ArgumentNullException.ThrowIfNull(request);
		EnsureFormat(key);
		EnsureDistinctPaths(request);

		await _gate.WaitAsync(cancellationToken);
		OpenStore? store = null;
		try
		{
			store = await OpenActive(key, cancellationToken);
			var contents = await ReadContents(store, cancellationToken);
			var objects = await ListObjects(store, cancellationToken);
			var items = new List<SnapshotDraft.Item>(request.Files.Count + 1);
			if (request.Database is { } database)
			{
				items.Add(new SnapshotDraft.Item(database, true, true));
			}

			items.AddRange(request.Files.Select(file
				=> new SnapshotDraft.Item(file, false, EntryCompression.ShouldCompress(file.Path))));

			var newContent = new HashSet<string>(StringComparer.Ordinal);
			var newBytes = 0L;
			var buffer = new byte[81_920];

			foreach (var item in items)
			{
				cancellationToken.ThrowIfCancellationRequested();

				await using var source = await OpenSource(item, cancellationToken);
				if (source is null)
				{
					continue;
				}

				using var hash = store.Keys.CreateContentIdHash();
				while (true)
				{
					var read = await source.ReadAsync(buffer, cancellationToken);
					if (read == 0)
					{
						break;
					}

					item.Size += read;
					EnsureWithinLimit(item);
					hash.AppendData(buffer, 0, read);
					bytesScanned?.Report(read);
				}

				item.ContentId = Convert.ToHexStringLower(hash.GetHashAndReset());
				if (IsStored(contents, objects, item.ContentId, out var storedLength))
				{
					item.StoredLength = storedLength;
				}
				else if (newContent.Add(item.ContentId))
				{
					newBytes += item.Size;
				}
			}

			if (SnapshotDraft.IndexIsTooLarge(items, Options.Limits))
			{
				throw new SecureSnapshotException(SecureSnapshotError.TooLarge, "The snapshot holds too many entries.");
			}

			var draft = new SnapshotDraft(this, store, request, items, contents, objects, newBytes);
			store = null;

			return draft;
		}
		catch
		{
			store?.Dispose();
			_gate.Release();
			throw;
		}
	}

	/// <summary>
	/// Authenticates the snapshot's manifest, store and index with the key. Entry content is verified as it is
	/// read, as <see cref="BackupContent"/> describes.
	/// </summary>
	/// <exception cref="SecureSnapshotException">
	/// <see cref="SecureSnapshotError.WrongKey"/> when the manifest names another key;
	/// <see cref="SecureSnapshotError.Corrupt"/> when the snapshot, its store or its index fails authentication.
	/// </exception>
	public async Task<BackupContent> OpenSnapshotAsync(
		string storageId,
		RecoveryKey key,
		CancellationToken cancellationToken = default)
	{
		EnsureFormat(key);

		await _gate.WaitAsync(cancellationToken);
		try
		{
			var (manifest, index, store) = await OpenIndexed(storageId, key, cancellationToken);
			try
			{
				return new SnapshotContent(this, store, manifest, index, Options.Limits);
			}
			catch
			{
				store.Dispose();
				throw;
			}
		}
		finally
		{
			_gate.Release();
		}
	}

	/// <summary>
	/// Reads back and authenticates all content the snapshot refers to. Content that is missing or fails is
	/// reported; an object that fails twice is deleted, so the next snapshot stores that content again instead
	/// of trusting what is there. Every other snapshot referring to it loses it too, as reported in
	/// <see cref="SnapshotVerification.AffectedSnapshots"/>.
	/// </summary>
	/// <exception cref="SecureSnapshotException">
	/// <see cref="SecureSnapshotError.WrongKey"/> when the manifest names another key;
	/// <see cref="SecureSnapshotError.Unsupported"/> for a format this version does not read.
	/// </exception>
	public async Task<SnapshotVerification> VerifySnapshotAsync(
		string storageId,
		RecoveryKey key,
		IProgress<long>? bytesVerified = null,
		CancellationToken cancellationToken = default)
	{
		EnsureFormat(key);

		await _gate.WaitAsync(cancellationToken);
		try
		{
			ContentIndex index;
			OpenStore store;
			try
			{
				(_, index, store) = await OpenIndexed(storageId, key, cancellationToken);
			}
			catch (SecureSnapshotException e) when (e.Error is SecureSnapshotError.Corrupt
				or SecureSnapshotError.Truncated)
			{
				return new SnapshotVerification(false, [], [storageId]);
			}

			using (store)
			{
				var objects = await ListObjects(store, cancellationToken);
				var damaged = new HashSet<string>(StringComparer.Ordinal);
				var buffer = new byte[81_920];

				foreach (var (contentId, size) in ContentOf(index))
				{
					cancellationToken.ThrowIfCancellationRequested();

					if (!objects.ContainsKey(contentId))
					{
						damaged.Add(contentId);
					}
					else if (!await ReadsBack(store, contentId, size, buffer, bytesVerified, cancellationToken)
						&& !await ReadsBack(store, contentId, size, buffer, null, cancellationToken))
					{
						damaged.Add(contentId);
						await _storage.DeleteAsync(store.ObjectId(contentId), cancellationToken);
					}
				}

				if (damaged.Count == 0)
				{
					return new SnapshotVerification(true, [], []);
				}

				var affected = new List<string> { storageId };
				foreach (var snapshot in (await ReadContents(store, cancellationToken)).Snapshots)
				{
					if (snapshot.StorageId != storageId
						&& ContentOf(snapshot.Index).Keys.Any(damaged.Contains))
					{
						affected.Add(snapshot.StorageId);
					}
				}

				var entries = AllEntries(index)
					.Where(entry => damaged.Contains(entry.ContentId!))
					.ToList();

				return new SnapshotVerification(true, entries, affected);
			}
		}
		finally
		{
			_gate.Release();
		}
	}

	/// <summary>
	/// Deletes one snapshot file. The content only it referred to stays until <see cref="CollectGarbageAsync"/>.
	/// </summary>
	public async Task DeleteSnapshotAsync(string storageId, CancellationToken cancellationToken = default)
	{
		EnsureSnapshotId(storageId);

		await _gate.WaitAsync(cancellationToken);
		try
		{
			await _storage.DeleteAsync(storageId, cancellationToken);
		}
		finally
		{
			_gate.Release();
		}
	}

	/// <summary>
	/// Keeps the <paramref name="keepLatest"/> newest snapshots by their manifest's creation time, not counting
	/// exempt ones, and deletes the other snapshots that are not exempt. Snapshots whose manifest cannot be
	/// read are left to <see cref="CollectGarbageAsync"/>.
	/// </summary>
	/// <remarks>
	/// Manifests are read without a key, so whoever can write to the storage can change which snapshots count
	/// as newest. They could delete the snapshots directly as well.
	/// </remarks>
	/// <returns>The deleted snapshots.</returns>
	public async Task<IReadOnlyList<StoredSnapshot>> ApplyRetentionAsync(
		int keepLatest,
		Func<StoredSnapshot, bool>? isExempt = null,
		CancellationToken cancellationToken = default)
	{
		ArgumentOutOfRangeException.ThrowIfNegative(keepLatest);

		var snapshots = await ListSnapshotsAsync(cancellationToken);
		var selected = snapshots
			.Where(snapshot => snapshot.Manifest is not null && isExempt?.Invoke(snapshot) != true)
			.OrderByDescending(snapshot => snapshot.Manifest!.CreatedAt)
			.Skip(keepLatest)
			.ToList();

		await _gate.WaitAsync(cancellationToken);
		try
		{
			foreach (var snapshot in selected)
			{
				await _storage.DeleteAsync(snapshot.StorageId, cancellationToken);
			}
		}
		finally
		{
			_gate.Release();
		}

		return selected;
	}

	/// <summary>
	/// Deletes only what is proven unusable or unreferenced: snapshot files whose manifest cannot be read,
	/// stores without any snapshot, and objects that no snapshot of a store the key opens refers to.
	/// </summary>
	/// <param name="key">
	/// Opens the stores whose objects are collected. Without it, or for stores of other keys, only unreadable
	/// snapshots and empty stores are removed.
	/// </param>
	public async Task<GarbageCollectionResult> CollectGarbageAsync(
		RecoveryKey? key,
		CancellationToken cancellationToken = default)
	{
		if (key is not null)
		{
			EnsureFormat(key);
		}

		await _gate.WaitAsync(cancellationToken);
		try
		{
			var removedSnapshots = new List<string>();
			var removedStores = new List<Guid>();
			var skippedStores = new List<Guid>();
			var removedObjects = 0;

			foreach (var location in await ListStores(cancellationToken))
			{
				var remaining = 0;
				foreach (var file in await ListSnapshotFiles(location.Prefix, cancellationToken))
				{
					if (await ReadManifest(file.StorageId, cancellationToken) is not null)
					{
						remaining++;
						continue;
					}

					// The manifest authenticates the snapshot, so a file without a readable one can never be opened.
					await _storage.DeleteAsync(file.StorageId, cancellationToken);
					removedSnapshots.Add(file.StorageId);
				}

				if (remaining == 0)
				{
					await RemoveStore(location, cancellationToken);
					removedStores.Add(location.StoreId);
					continue;
				}

				using var store = key is null ? null : location.Open(key);
				if (store is null)
				{
					skippedStores.Add(location.StoreId);
					continue;
				}

				var contents = await ReadContents(store, cancellationToken);

				// What an undecryptable snapshot refers to is unknown, so nothing may be treated as unreferenced.
				if (contents.Undecryptable.Count > 0)
				{
					skippedStores.Add(location.StoreId);
					continue;
				}

				foreach (var contentId in (await ListObjects(store, cancellationToken)).Keys)
				{
					if (!contents.Live.Contains(contentId))
					{
						await _storage.DeleteAsync(store.ObjectId(contentId), cancellationToken);
						removedObjects++;
					}
				}
			}

			return new GarbageCollectionResult(removedSnapshots, removedObjects, removedStores, skippedStores);
		}
		finally
		{
			_gate.Release();
		}
	}

	public void Dispose()
	{
		_gate.Dispose();
	}

	internal IStorageProvider Storage => _storage;

	internal void Release()
	{
		_gate.Release();
	}

	internal string CreateWorkDirectory()
	{
		var directory = Path.Combine(_workDirectory, Guid.NewGuid().ToString("N"));
		Directory.CreateDirectory(directory);

		return directory;
	}

	internal string SnapshotId(OpenStore store, BackupManifest manifest)
	{
		return store.Prefix
			+ OpenStore.SnapshotsFolder
			+ manifest.CreatedAt.UtcDateTime.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture)
			+ "-"
			+ manifest.BackupId.ToString("N")
			+ Format.SnapshotExtension;
	}

	// A missing object is damage to the snapshot. A storage that cannot answer is not: its exception
	// propagates and nothing is concluded about the object.
	internal async Task<Stream> OpenObject(
		OpenStore store,
		string contentId,
		long size,
		CancellationToken cancellationToken)
	{
		var stored = await _storage.OpenReadAsync(store.ObjectId(contentId), cancellationToken)
			?? throw new SecureSnapshotException(SecureSnapshotError.Corrupt, "Stored content is missing.");

		return ObjectCodec.Decode(stored, store.Keys, contentId, size);
	}

	internal static bool IsStored(
		StoreContents contents,
		Dictionary<string, long> objects,
		string contentId,
		out long storedLength)
	{
		// Content is taken as stored only when the object has a length a readable snapshot recorded for it.
		// Anything else in the store may be the leftover of an interrupted run.
		return objects.TryGetValue(contentId, out storedLength)
			&& contents.Recorded.Contains((contentId, storedLength));
	}

	private void EnsureFormat(RecoveryKey key)
	{
		ArgumentNullException.ThrowIfNull(key);
		if (!key.Format.Equals(Format))
		{
			throw new ArgumentException($"The key is of format {key.Format}, the store of format {Format}.",
				nameof(key));
		}
	}

	private async Task<OpenStore> OpenActive(RecoveryKey key, CancellationToken cancellationToken)
	{
		foreach (var location in await ListStores(cancellationToken))
		{
			if (location.Open(key) is { } opened)
			{
				return opened;
			}
		}

		return await CreateStore(key, cancellationToken);
	}

	private async Task<OpenStore> CreateStore(RecoveryKey key, CancellationToken cancellationToken)
	{
		var storeId = Guid.NewGuid();
		var prefix = $"{Options.Prefix}{storeId:N}/";
		var storeKey = RandomNumberGenerator.GetBytes(Cryptography.KeyDerivation.KeyBytes);

		try
		{
			var document = StoreDocument.Create(storeId, storeKey, key);
			var bytes = SnapshotJson.Serialize(document);

			// The copy is written first: a store that lost its only key wrap could never be read again.
			foreach (var name in (string[])[DocumentCopyName, DocumentName])
			{
				await _storage.WriteAsync(new StorageWriteRequest(prefix + name,
						bytes.LongLength,
						(destination, token) => destination.WriteAsync(bytes, token).AsTask()),
					cancellationToken);
			}

			return new OpenStore(storeId, prefix, key.Id, StoreKeys.Derive(storeKey, key.Format));
		}
		finally
		{
			CryptographicOperations.ZeroMemory(storeKey);
		}
	}

	private async Task<List<StoreLocation>> ListStores(CancellationToken cancellationToken)
	{
		var stores = new List<StoreLocation>();

		await foreach (var prefix in _storage.ListPrefixesAsync(Options.Prefix, cancellationToken))
		{
			var segment = prefix[Options.Prefix.Length..^1];
			if (!Guid.TryParseExact(segment, "N", out var storeId) || segment != storeId.ToString("N"))
			{
				continue;
			}

			var documents = new List<StoreDocument>();
			foreach (var name in (string[])[DocumentName, DocumentCopyName])
			{
				if (await ReadDocument(prefix + name, cancellationToken) is { } document && document.StoreId == storeId)
				{
					documents.Add(document);
				}
			}

			stores.Add(new StoreLocation(storeId, prefix, documents));
		}

		return stores;
	}

	private async Task<StoreDocument?> ReadDocument(string storageId, CancellationToken cancellationToken)
	{
		await using var stream = await _storage.OpenReadAsync(storageId, cancellationToken);
		if (stream is null)
		{
			return null;
		}

		var bytes = await BoundedRead.ReadAll(stream, MaxDocumentBytes, cancellationToken);

		return bytes is null ? null : SnapshotJson.TryDeserialize<StoreDocument>(bytes);
	}

	private async Task<List<StorageObject>> ListSnapshotFiles(string storePrefix, CancellationToken cancellationToken)
	{
		var files = new List<StorageObject>();

		await foreach (var file in _storage.ListAsync(storePrefix + OpenStore.SnapshotsFolder, cancellationToken))
		{
			if (file.Name.EndsWith(Format.SnapshotExtension, StringComparison.OrdinalIgnoreCase))
			{
				files.Add(file);
			}
		}

		return files;
	}

	private async Task<Dictionary<string, long>> ListObjects(OpenStore store, CancellationToken cancellationToken)
	{
		var objects = new Dictionary<string, long>(StringComparer.Ordinal);

		await foreach (var stored in _storage.ListAsync(store.Prefix + OpenStore.ObjectsFolder, cancellationToken))
		{
			if (ObjectCodec.IsContentId(stored.Name))
			{
				objects[stored.Name] = stored.Length;
			}
		}

		return objects;
	}

	private async Task<BackupManifest?> ReadManifest(string storageId, CancellationToken cancellationToken)
	{
		await using var stream = await _storage.OpenReadAsync(storageId, cancellationToken);

		return stream is null ? null : await Container.ReadManifest(stream, cancellationToken);
	}

	private async Task<StoreContents> ReadContents(OpenStore store, CancellationToken cancellationToken)
	{
		var contents = new StoreContents();

		foreach (var file in await ListSnapshotFiles(store.Prefix, cancellationToken))
		{
			BackupManifest manifest;
			ContentIndex index;
			try
			{
				(manifest, index) = await ReadIndex(store, file.StorageId, cancellationToken);
			}
			catch (SecureSnapshotException)
			{
				if (await ReadManifest(file.StorageId, cancellationToken) is not null)
				{
					contents.Undecryptable.Add(file.StorageId);
				}

				continue;
			}

			contents.Snapshots.Add(new IndexedSnapshot(file.StorageId, manifest, index));

			foreach (var entry in AllEntries(index))
			{
				contents.Live.Add(entry.ContentId!);
				if (entry.StoredLength is { } storedLength)
				{
					contents.Recorded.Add((entry.ContentId!, storedLength));
				}
			}
		}

		return contents;
	}

	private async Task<(BackupManifest Manifest, ContentIndex Index)> ReadIndex(
		OpenStore store,
		string storageId,
		CancellationToken cancellationToken)
	{
		await using var stream = await _storage.OpenReadAsync(storageId, cancellationToken)
			?? throw new SecureSnapshotException(SecureSnapshotError.Corrupt, "The snapshot is missing.");

		var limit = Options.Limits.MaxContentIndexBytes + SnapshotPayloadOverhead;
		using var payload = new MemoryStream();
		BackupManifest manifest;
		try
		{
			manifest = await Container.DecryptPayload(stream,
				store.Keys.Format,
				store.Keys.SnapshotKey,
				store.RecoveryKeyId,
				payload,
				limit,
				null,
				cancellationToken);
		}
		catch (SecureSnapshotException e) when (e.Error == SecureSnapshotError.WrongKey)
		{
			// The store is open, so a snapshot in it that does not decrypt was changed or put there.
			throw new SecureSnapshotException(SecureSnapshotError.Corrupt, "The snapshot is damaged.", e);
		}

		payload.Position = 0;
		ContentIndex index;
		try
		{
			using var inner = new ZipArchive(payload, ZipArchiveMode.Read, true);
			index = await Container.ReadIndex(inner, Options.Limits.MaxContentIndexBytes, cancellationToken);
		}
		catch (InvalidDataException e)
		{
			throw new SecureSnapshotException(SecureSnapshotError.Corrupt, "The snapshot is damaged.", e);
		}

		// Content ids name storage objects, so one that is not a content id could address anything else.
		if (AllEntries(index).Any(entry => !ObjectCodec.IsContentId(entry.ContentId) || entry.StoredLength < 0))
		{
			throw new SecureSnapshotException(SecureSnapshotError.Corrupt,
				"The snapshot refers to content in a way it cannot have written.");
		}

		return (manifest, index);
	}

	private async Task<(BackupManifest Manifest, ContentIndex Index, OpenStore Store)> OpenIndexed(
		string storageId,
		RecoveryKey key,
		CancellationToken cancellationToken)
	{
		var storeId = EnsureSnapshotId(storageId);
		var listed = await ReadManifest(storageId, cancellationToken)
			?? throw new SecureSnapshotException(SecureSnapshotError.Corrupt, "The snapshot cannot be read.");
		Container.EnsureSupported(listed);
		if (!string.Equals(listed.RecoveryKeyId, key.Id, StringComparison.Ordinal))
		{
			throw new SecureSnapshotException(SecureSnapshotError.WrongKey,
				"The snapshot was made with a different key.");
		}

		var location = (await ListStores(cancellationToken)).FirstOrDefault(store => store.StoreId == storeId);
		var store = location?.Open(key)
			?? throw new SecureSnapshotException(SecureSnapshotError.Corrupt,
				"The store this snapshot belongs to cannot be opened.");

		try
		{
			var (manifest, index) = await ReadIndex(store, storageId, cancellationToken);

			return (manifest, index, store);
		}
		catch
		{
			store.Dispose();
			throw;
		}
	}

	private Guid EnsureSnapshotId(string storageId)
	{
		ArgumentNullException.ThrowIfNull(storageId);

		var segments = storageId.Split('/');
		var prefixSegments = Options.Prefix.Split('/', StringSplitOptions.RemoveEmptyEntries);
		if (!StorageIds.IsValid(storageId)
			|| !storageId.StartsWith(Options.Prefix, StringComparison.Ordinal)
			|| segments.Length != prefixSegments.Length + 3
			|| segments[^2] + "/" != OpenStore.SnapshotsFolder
			|| !segments[^1].EndsWith(Format.SnapshotExtension, StringComparison.OrdinalIgnoreCase)
			|| !Guid.TryParseExact(segments[^3], "N", out var storeId))
		{
			throw new ArgumentException("The storage id does not name a snapshot of this store.", nameof(storageId));
		}

		return storeId;
	}

	private async Task RemoveStore(StoreLocation location, CancellationToken cancellationToken)
	{
		foreach (var folder in (string[])[location.Prefix + OpenStore.ObjectsFolder, location.Prefix])
		{
			var objects = await _storage.ListAsync(folder, cancellationToken).ToListAsync(cancellationToken);
			foreach (var stored in objects)
			{
				await _storage.DeleteAsync(stored.StorageId, cancellationToken);
			}
		}
	}

	private async Task<bool> ReadsBack(
		OpenStore store,
		string contentId,
		long size,
		byte[] buffer,
		IProgress<long>? progress,
		CancellationToken cancellationToken)
	{
		try
		{
			await using var stream = await OpenObject(store, contentId, size, cancellationToken);
			while (true)
			{
				var read = await stream.ReadAsync(buffer, cancellationToken);
				if (read == 0)
				{
					return true;
				}

				progress?.Report(read);
			}
		}
		catch (SecureSnapshotException)
		{
			return false;
		}
	}

	private static async Task<Stream?> OpenSource(SnapshotDraft.Item item, CancellationToken cancellationToken)
	{
		try
		{
			return await item.Source.Open(cancellationToken);
		}
		catch (Exception e) when (!item.IsDatabase && e is IOException or UnauthorizedAccessException)
		{
			item.Skipped = true;

			return null;
		}
	}

	internal static Task<Stream?> Reopen(SnapshotDraft.Item item, CancellationToken cancellationToken)
	{
		return OpenSource(item, cancellationToken);
	}

	internal void EnsureWithinLimit(SnapshotDraft.Item item)
	{
		if (item.Size > Options.Limits.MaxEntryBytes)
		{
			throw new SecureSnapshotException(SecureSnapshotError.TooLarge, $"'{item.Source.Path}' is too large.");
		}
	}

	private static void EnsureDistinctPaths(SnapshotRequest request)
	{
		var seen = new HashSet<string>(StringComparer.Ordinal) { ContentIndex.DatabasePath };
		foreach (var file in request.Files)
		{
			if (!seen.Add(file.Path))
			{
				throw new ArgumentException($"'{file.Path}' is listed more than once.", nameof(request));
			}
		}
	}

	internal static IEnumerable<ContentEntry> AllEntries(ContentIndex index)
	{
		return index.Database is null ? index.Entries : index.Entries.Append(index.Database);
	}

	private static Dictionary<string, long> ContentOf(ContentIndex index)
	{
		var contents = new Dictionary<string, long>(StringComparer.Ordinal);
		foreach (var entry in AllEntries(index))
		{
			contents[entry.ContentId!] = entry.Size;
		}

		return contents;
	}
}
