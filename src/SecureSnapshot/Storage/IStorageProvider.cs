namespace SecureSnapshot.Storage;

/// <summary>
/// Where a snapshot store keeps its objects. Every object handed to a provider is already encrypted, so a
/// provider is trusted with availability only, never with confidentiality or integrity: the library
/// detects anything it changes, though it cannot stop it from deleting, withholding or rolling back data.
/// </summary>
/// <remarks>
/// A storage id is a relative path of segments separated by <c>/</c>, with no empty, <c>.</c> or
/// <c>..</c> segment, no backslash and no control character. A prefix is empty or a storage id followed by
/// <c>/</c>. Failures other than a missing object are reported by throwing, typically
/// <see cref="IOException"/>.
/// </remarks>
public interface IStorageProvider
{
	/// <summary>
	/// Lists the complete objects directly under <paramref name="prefix"/>, not those in deeper prefixes.
	/// An object being written is never listed.
	/// </summary>
	IAsyncEnumerable<StorageObject> ListAsync(string prefix, CancellationToken cancellationToken = default);

	/// <summary>
	/// Lists the prefixes directly under <paramref name="prefix"/>, each ending in <c>/</c>.
	/// </summary>
	IAsyncEnumerable<string> ListPrefixesAsync(string prefix, CancellationToken cancellationToken = default);

	/// <summary>
	/// Opens an object for reading, or returns <see langword="null"/> when it does not exist.
	/// </summary>
	Task<Stream?> OpenReadAsync(string storageId, CancellationToken cancellationToken = default);

	/// <summary>
	/// Writes an object, replacing one that exists. The object must become visible to
	/// <see cref="ListAsync"/> and <see cref="OpenReadAsync"/> only once it is complete and durable, and an
	/// interrupted write must leave any previous object of that id in place.
	/// </summary>
	Task<StorageObject> WriteAsync(StorageWriteRequest request, CancellationToken cancellationToken = default);

	/// <summary>
	/// Deletes an object. Deleting one that does not exist is not an error.
	/// </summary>
	Task DeleteAsync(string storageId, CancellationToken cancellationToken = default);
}
