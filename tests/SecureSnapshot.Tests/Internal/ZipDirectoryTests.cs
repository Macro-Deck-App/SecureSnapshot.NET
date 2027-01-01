using System.Buffers.Binary;
using SecureSnapshot.Internal;
using SecureSnapshot.Tests.TestSupport;

namespace SecureSnapshot.Tests.Internal;

// What ZipArchive would load is counted before it loads it, whatever the file declares about itself.
[TestFixture]
public class ZipDirectoryTests
{
	private const int EndBytes = 22;

	[Test]
	public async Task The_entries_are_counted_across_read_buffers()
	{
		var zip = ZipOf(5_000);

		await Assert.MultipleAsync(async () =>
		{
			Assert.That(await IsWithin(zip, 5_000), Is.True);
			Assert.That(await IsWithin(zip, 4_999), Is.False);
			Assert.That(await IsWithin(zip, 5_000, 1_000), Is.False);
		});
	}

	[Test]
	public async Task A_declared_count_is_not_believed()
	{
		var zip = ZipOf(50);
		BinaryPrimitives.WriteUInt16LittleEndian(zip.AsSpan(zip.Length - EndBytes + 8), 1);
		BinaryPrimitives.WriteUInt16LittleEndian(zip.AsSpan(zip.Length - EndBytes + 10), 1);

		Assert.That(await IsWithin(zip, 8), Is.False);
	}

	[Test]
	public async Task A_comment_does_not_hide_the_directory()
	{
		var zip = ZipOf(50);
		BinaryPrimitives.WriteUInt16LittleEndian(zip.AsSpan(zip.Length - 2), ushort.MaxValue);

		Assert.That(await IsWithin([.. zip, .. new byte[ushort.MaxValue]], 8), Is.False);
	}

	[Test]
	public async Task The_directory_a_zip64_record_points_to_is_counted()
	{
		var zip = ZipOf(50);
		var directory = BinaryPrimitives.ReadUInt32LittleEndian(zip.AsSpan(zip.Length - EndBytes + 16));
		var record = new byte[56];
		BinaryPrimitives.WriteUInt32LittleEndian(record, 0x06064b50);
		BinaryPrimitives.WriteInt64LittleEndian(record.AsSpan(48), directory);
		var locator = new byte[20];
		BinaryPrimitives.WriteUInt32LittleEndian(locator, 0x07064b50);
		BinaryPrimitives.WriteInt64LittleEndian(locator.AsSpan(8), zip.Length - EndBytes);
		var end = zip[^EndBytes..];
		BinaryPrimitives.WriteUInt32LittleEndian(end.AsSpan(16), uint.MaxValue);

		Assert.That(await IsWithin([.. zip[..^EndBytes], .. record, .. locator, .. end], 8), Is.False);
	}

	private static byte[] ZipOf(int entries)
	{
		return Zip.Create(Enumerable.Range(0, entries).Select(i => ($"{i}", Array.Empty<byte>())));
	}

	private static Task<bool> IsWithin(byte[] zip, long maxEntries, long maxBytes = long.MaxValue)
	{
		return ZipDirectory.IsWithin(new MemoryStream(zip), maxEntries, maxBytes, CancellationToken.None);
	}
}
