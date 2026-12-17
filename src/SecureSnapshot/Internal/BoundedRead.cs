namespace SecureSnapshot.Internal;

internal static class BoundedRead
{
	// Declared lengths in a ZIP entry or a storage listing are input, so the bytes are counted as they arrive.
	public static async Task<byte[]?> ReadAll(Stream source, long limit, CancellationToken cancellationToken)
	{
		using var buffer = new MemoryStream();
		return await CopyTo(source, buffer, limit, cancellationToken) ? buffer.ToArray() : null;
	}

	public static async Task<bool> CopyTo(
		Stream source,
		Stream destination,
		long limit,
		CancellationToken cancellationToken)
	{
		var buffer = new byte[81_920];
		var total = 0L;

		while (true)
		{
			var read = await source.ReadAsync(buffer, cancellationToken);
			if (read == 0)
			{
				return true;
			}

			total += read;
			if (total > limit)
			{
				return false;
			}

			await destination.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
		}
	}
}
