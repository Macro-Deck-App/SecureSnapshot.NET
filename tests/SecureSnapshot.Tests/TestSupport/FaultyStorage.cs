using SecureSnapshot.Storage;

namespace SecureSnapshot.Tests.TestSupport;

// A storage that fails on demand, standing in for a disk or a network that goes away mid-operation.
internal sealed class FaultyStorage(IStorageProvider inner) : IStorageProvider
{
	public Func<string, bool>? FailWrite { get; set; }

	public Func<string, bool>? FailRead { get; set; }

	public Func<string, bool>? FailDelete { get; set; }

	// Cuts every read of a matching object short, as a lost connection does without an error.
	public Func<string, bool>? CutRead { get; set; }

	public IAsyncEnumerable<StorageObject> ListAsync(string prefix, CancellationToken cancellationToken = default)
	{
		return inner.ListAsync(prefix, cancellationToken);
	}

	public IAsyncEnumerable<string> ListPrefixesAsync(string prefix, CancellationToken cancellationToken = default)
	{
		return inner.ListPrefixesAsync(prefix, cancellationToken);
	}

	public async Task<Stream?> OpenReadAsync(string storageId, CancellationToken cancellationToken = default)
	{
		if (FailRead?.Invoke(storageId) == true)
		{
			throw new IOException("The storage is not reachable.");
		}

		var stream = await inner.OpenReadAsync(storageId, cancellationToken);
		if (stream is null || CutRead?.Invoke(storageId) != true)
		{
			return stream;
		}

		await using (stream)
		{
			var bytes = await Sources.ReadAll(stream);

			return new MemoryStream(bytes[..(bytes.Length / 2)], false);
		}
	}

	public Task<StorageObject> WriteAsync(StorageWriteRequest request, CancellationToken cancellationToken = default)
	{
		return FailWrite?.Invoke(request.StorageId) == true
			? throw new IOException("The storage is full.")
			: inner.WriteAsync(request, cancellationToken);
	}

	public Task DeleteAsync(string storageId, CancellationToken cancellationToken = default)
	{
		return FailDelete?.Invoke(storageId) == true
			? throw new IOException("The storage is not reachable.")
			: inner.DeleteAsync(storageId, cancellationToken);
	}
}
