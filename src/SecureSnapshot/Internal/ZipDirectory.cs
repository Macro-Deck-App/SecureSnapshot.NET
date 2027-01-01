using System.Buffers.Binary;

namespace SecureSnapshot.Internal;

// ZipArchive turns the whole central directory into objects before it tells how many entries there are, so
// the directory of an untrusted file is walked here first. The count it declares proves nothing.
internal static class ZipDirectory
{
	private const uint EntrySignature = 0x02014b50;
	private const uint EndSignature = 0x06054b50;
	private const uint Zip64EndSignature = 0x06064b50;
	private const uint Zip64LocatorSignature = 0x07064b50;
	private const int EntryBytes = 46;
	private const int EndBytes = 22;
	private const int Zip64EndBytes = 56;
	private const int Zip64LocatorBytes = 20;
	private const int MaxCommentBytes = ushort.MaxValue;
	private const int BufferBytes = 81_920;

	// True when the directory is within both bounds, and when there is none: ZipArchive refuses that itself.
	public static async Task<bool> IsWithin(
		Stream zip,
		long maxEntries,
		long maxBytes,
		CancellationToken cancellationToken)
	{
		var tail = new byte[Math.Min(zip.Length, MaxCommentBytes + EndBytes + Zip64LocatorBytes)];
		var tailStart = zip.Length - tail.Length;
		if (!await TryRead(zip, tailStart, tail, cancellationToken) || FindEnd(tail) is not { } end)
		{
			return true;
		}

		var start = (long)BinaryPrimitives.ReadUInt32LittleEndian(tail.AsSpan(end + 16));
		if (!await IsWithin(zip, start, maxEntries, maxBytes, cancellationToken))
		{
			return false;
		}

		return await FindZip64Start(zip, tail, end, cancellationToken) is not { } zip64Start
			|| zip64Start == start
			|| await IsWithin(zip, zip64Start, maxEntries, maxBytes, cancellationToken);
	}

	private static int? FindEnd(byte[] tail)
	{
		for (var i = tail.Length - EndBytes; i >= 0; i--)
		{
			if (SignatureAt(tail, i) == EndSignature)
			{
				return i;
			}
		}

		return null;
	}

	private static async Task<long?> FindZip64Start(
		Stream zip,
		byte[] tail,
		int end,
		CancellationToken cancellationToken)
	{
		var locator = end - Zip64LocatorBytes;
		if (locator < 0 || SignatureAt(tail, locator) != Zip64LocatorSignature)
		{
			return null;
		}

		var record = new byte[Zip64EndBytes];
		var position = BinaryPrimitives.ReadInt64LittleEndian(tail.AsSpan(locator + 8));

		return await TryRead(zip, position, record, cancellationToken) && SignatureAt(record, 0) == Zip64EndSignature
			? BinaryPrimitives.ReadInt64LittleEndian(record.AsSpan(48))
			: null;
	}

	private static async Task<bool> IsWithin(
		Stream zip,
		long start,
		long maxEntries,
		long maxBytes,
		CancellationToken cancellationToken)
	{
		var buffer = new byte[BufferBytes];
		var bufferStart = start;
		var buffered = 0;
		var position = start;
		var entries = 0L;

		while (position >= 0 && position <= zip.Length - EntryBytes)
		{
			if (position + EntryBytes > bufferStart + buffered)
			{
				bufferStart = position;
				buffered = (int)Math.Min(buffer.Length, zip.Length - position);
				if (!await TryRead(zip, position, buffer.AsMemory(0, buffered), cancellationToken))
				{
					return true;
				}
			}

			var offset = (int)(position - bufferStart);
			if (SignatureAt(buffer, offset) != EntrySignature)
			{
				return true;
			}

			position += EntryBytes
				+ BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(offset + 28))
				+ BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(offset + 30))
				+ BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(offset + 32));
			if (++entries > maxEntries || position - start > maxBytes)
			{
				return false;
			}
		}

		return true;
	}

	private static async Task<bool> TryRead(
		Stream zip,
		long position,
		Memory<byte> destination,
		CancellationToken cancellationToken)
	{
		if (position < 0 || position > zip.Length - destination.Length)
		{
			return false;
		}

		zip.Position = position;

		return await zip.ReadAtLeastAsync(destination, destination.Length, false, cancellationToken)
			== destination.Length;
	}

	private static uint SignatureAt(byte[] bytes, int offset)
	{
		return BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(offset));
	}
}
