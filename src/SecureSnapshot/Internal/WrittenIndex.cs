namespace SecureSnapshot.Internal;

// What the library put into an index, taken before the application adds its own fields.
internal sealed class WrittenIndex
{
	private readonly Dictionary<string, Written> _entries;
	private readonly List<(string? Path, string? Reason)> _skipped;

	public WrittenIndex(ContentIndex index)
	{
		_entries = index.Entries.ToDictionary(entry => entry.Path, Written.Of, StringComparer.Ordinal);
		_skipped = [.. index.Skipped.Select(skipped => (skipped?.Path, skipped?.Reason))];
	}

	public bool Matches(ContentIndex read)
	{
		return read.Entries.Count == _entries.Count
			&& read.Entries.All(entry => _entries.TryGetValue(entry.Path, out var written)
				&& written == Written.Of(entry))
			&& read.Skipped.Select(skipped => ((string?)skipped.Path, (string?)skipped.Reason)).SequenceEqual(_skipped);
	}

	private readonly record struct Written(long Size, string Sha256, string? ContentId, long? StoredLength)
	{
		public static Written Of(ContentEntry entry)
		{
			return new Written(entry.Size, entry.Sha256, entry.ContentId, entry.StoredLength);
		}
	}
}
