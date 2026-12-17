namespace SecureSnapshot.Store;

internal sealed class SnapshotContent : BackupContent
{
	private readonly SnapshotStore _owner;
	private readonly OpenStore _store;

	public SnapshotContent(
		SnapshotStore owner,
		OpenStore store,
		BackupManifest manifest,
		ContentIndex index,
		SnapshotLimits limits)
		: base(manifest, index)
	{
		_owner = owner;
		_store = store;
		Validate(index, limits, null);
	}

	public override Task<Stream> OpenEntryAsync(ContentEntry entry, CancellationToken cancellationToken = default)
	{
		if (!Contains(entry))
		{
			throw new ArgumentException("The entry is not part of this backup.", nameof(entry));
		}

		return _owner.OpenObject(_store, entry.ContentId!, entry.Size, cancellationToken);
	}

	public override ValueTask DisposeAsync()
	{
		_store.Dispose();

		return ValueTask.CompletedTask;
	}
}
