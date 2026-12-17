namespace SecureSnapshot.Internal;

internal static class EntryCompression
{
	private static readonly HashSet<string> _alreadyCompressed = new(StringComparer.OrdinalIgnoreCase)
	{
		".png",
		".jpg",
		".jpeg",
		".gif",
		".webp",
		".avif",
		".heic",
		".ico",
		".mp3",
		".m4a",
		".ogg",
		".opus",
		".flac",
		".mp4",
		".m4v",
		".webm",
		".mov",
		".woff",
		".woff2",
		".zip",
		".gz",
		".bz2",
		".xz",
		".zst",
		".7z",
		".rar",
		".nupkg",
		".jar"
	};

	public static bool ShouldCompress(string path)
	{
		return !_alreadyCompressed.Contains(Path.GetExtension(path));
	}
}
