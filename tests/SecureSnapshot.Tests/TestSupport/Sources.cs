using System.Text;

namespace SecureSnapshot.Tests.TestSupport;

internal static class Sources
{
	public static SnapshotSource Of(string path, byte[] content)
	{
		return new SnapshotSource(path, _ => ValueTask.FromResult<Stream>(new MemoryStream(content, false)));
	}

	public static SnapshotSource Of(string path, string content)
	{
		return Of(path, Encoding.UTF8.GetBytes(content));
	}

	public static SnapshotSource Unreadable(string path, bool isRequired = false)
	{
		return new SnapshotSource(path, _ => throw new IOException("locked")) { IsRequired = isRequired };
	}

	public static async Task<byte[]> ReadAll(Stream stream)
	{
		using var buffer = new MemoryStream();
		await stream.CopyToAsync(buffer);

		return buffer.ToArray();
	}
}
