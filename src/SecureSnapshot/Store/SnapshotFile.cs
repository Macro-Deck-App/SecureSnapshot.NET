using System.IO.Compression;
using SecureSnapshot.Internal;

namespace SecureSnapshot.Store;

// A snapshot file is a container whose payload is a ZIP holding only content.json.
internal static class SnapshotFile
{
	public static async Task Write(
		Stream destination,
		BackupManifest manifest,
		byte[] indexBytes,
		StoreKeys keys,
		CancellationToken cancellationToken)
	{
		var manifestBytes = Container.SerializeManifest(manifest);

		using var outer = new ZipArchive(destination, ZipArchiveMode.Create, true);
		await using var encryptor = await Container.BeginWrite(outer,
			manifestBytes,
			keys.Format,
			keys.SnapshotKey,
			cancellationToken);
		using (var inner = new ZipArchive(encryptor, ZipArchiveMode.Create, true))
		{
			var entry = inner.CreateEntry(Container.ContentIndexEntry, CompressionLevel.Optimal);
			await using var stream = entry.Open();
			await stream.WriteAsync(indexBytes, cancellationToken);
		}

		encryptor.Finish();
	}
}
