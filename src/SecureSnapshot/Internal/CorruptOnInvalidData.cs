namespace SecureSnapshot.Internal;

// Deflate and ZIP entries report damage as InvalidDataException. Past authentication only whoever holds the
// key can cause that, but it is still a damaged backup and not an unexpected exception type.
internal sealed class CorruptOnInvalidData(Stream inner, string message) : Stream
{
	public override bool CanRead => true;

	public override bool CanSeek => false;

	public override bool CanWrite => false;

	public override long Length => throw new NotSupportedException();

	public override long Position
	{
		get => throw new NotSupportedException();
		set => throw new NotSupportedException();
	}

	public override int Read(byte[] buffer, int offset, int count)
	{
		return Read(buffer.AsSpan(offset, count));
	}

	public override int Read(Span<byte> buffer)
	{
		try
		{
			return inner.Read(buffer);
		}
		catch (InvalidDataException e)
		{
			throw new SecureSnapshotException(SecureSnapshotError.Corrupt, message, e);
		}
	}

	public override async ValueTask<int> ReadAsync(
		Memory<byte> buffer,
		CancellationToken cancellationToken = default)
	{
		try
		{
			return await inner.ReadAsync(buffer, cancellationToken);
		}
		catch (InvalidDataException e)
		{
			throw new SecureSnapshotException(SecureSnapshotError.Corrupt, message, e);
		}
	}

	public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
	{
		return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
	}

	public override void Flush()
	{
	}

	public override long Seek(long offset, SeekOrigin origin)
	{
		throw new NotSupportedException();
	}

	public override void SetLength(long value)
	{
		throw new NotSupportedException();
	}

	public override void Write(byte[] buffer, int offset, int count)
	{
		throw new NotSupportedException();
	}

	protected override void Dispose(bool disposing)
	{
		if (disposing)
		{
			inner.Dispose();
		}

		base.Dispose(disposing);
	}
}
