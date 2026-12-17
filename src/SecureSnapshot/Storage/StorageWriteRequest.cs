namespace SecureSnapshot.Storage;

/// <summary>
/// An object to write. The content comes as a callback rather than a stream so a provider can invoke it
/// again to retry or resume, and its length is known up front because an object store needs it before the
/// upload starts. Both mean the caller hands over a finished, already encrypted object.
/// </summary>
public sealed record StorageWriteRequest(
	string StorageId,
	long ExpectedLength,
	Func<Stream, CancellationToken, Task> WriteContent)
{
	/// <summary>
	/// A complete local file holding exactly the content <see cref="WriteContent"/> writes. A provider may
	/// take it over instead of copying it, for example by moving it on the same volume; the caller must not
	/// rely on it existing afterwards.
	/// </summary>
	public string? StagedFilePath { get; init; }

	public IProgress<long>? BytesWritten { get; init; }
}
