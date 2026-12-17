using SecureSnapshot.Storage;

namespace SecureSnapshot.Tests.TestSupport;

// A storage that fails on demand, standing in for a disk or a network that goes away mid-operation.
internal sealed class FaultyStorage(IStorageProvider inner) : IStorageProvider
{
	public Func<string, bool>? FailWrite { get; set; }

	public Func<string, bool>? FailRead { get; set; }

	public Func<string, bool>? FailDelete { get; set; }

	public IAsyncEnumerable<StorageObject> ListAsync(string prefix, CancellationToken cancellationToken = default)
	{
		return inner.ListAsync(prefix, cancellationToken);
	}

	public IAsyncEnumerable<string> ListPrefixesAsync(string prefix, CancellationToken cancellationToken = default)
	{
		return inner.ListPrefixesAsync(prefix, cancellationToken);
	}

	public Task<Stream?> OpenReadAsync(string storageId, CancellationToken cancellationToken = default)
	{
		return FailRead?.Invoke(storageId) == true
			? throw new IOException("The storage is not reachable.")
			: inner.OpenReadAsync(storageId, cancellationToken);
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
