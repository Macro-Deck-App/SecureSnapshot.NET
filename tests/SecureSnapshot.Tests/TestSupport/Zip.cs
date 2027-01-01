using System.IO.Compression;

namespace SecureSnapshot.Tests.TestSupport;

internal static class Zip
{
	public static List<string> Names(byte[] zip)
	{
		using var archive = new ZipArchive(new MemoryStream(zip), ZipArchiveMode.Read);

		return [.. archive.Entries.Select(entry => entry.FullName)];
	}

	public static byte[] Read(byte[] zip, string entryName)
	{
		using var archive = new ZipArchive(new MemoryStream(zip), ZipArchiveMode.Read);
		using var stream = archive.GetEntry(entryName)!.Open();
		using var buffer = new MemoryStream();
		stream.CopyTo(buffer);

		return buffer.ToArray();
	}

	public static byte[] Rewrite(byte[] zip, string entryName, Func<byte[], byte[]> change)
	{
		var entries = new List<(string Name, byte[] Content)>();
		using (var archive = new ZipArchive(new MemoryStream(zip), ZipArchiveMode.Read))
		{
			foreach (var entry in archive.Entries)
			{
				var content = Read(zip, entry.FullName);
				entries.Add((entry.FullName, entry.FullName == entryName ? change(content) : content));
			}
		}

		return Create(entries);
	}

	public static byte[] Create(IEnumerable<(string Name, byte[] Content)> entries)
	{
		using var output = new MemoryStream();
		using (var archive = new ZipArchive(output, ZipArchiveMode.Create, true))
		{
			foreach (var (name, content) in entries)
			{
				using var stream = archive.CreateEntry(name).Open();
				stream.Write(content);
			}
		}

		return output.ToArray();
	}
}
