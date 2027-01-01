namespace SecureSnapshot.Internal;

// Tells a read that ended early apart from damage: what the storage did not deliver proves nothing about
// the object, and must not get it deleted.
internal sealed class CompleteReadStream(Stream inner, long length) : Stream
{
	private long _read;

	public override bool CanRead => true;

	public override bool CanSeek => false;

	public override bool CanWrite => false;

	public override long Length => length;

	public override long Position
	{
		get => _read;
		set => throw new NotSupportedException();
	}

	public override int Read(byte[] buffer, int offset, int count)
	{
		return Read(buffer.AsSpan(offset, count));
	}

	public override int Read(Span<byte> buffer)
	{
		return buffer.IsEmpty ? 0 : Account(inner.Read(buffer));
	}

	public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		return buffer.IsEmpty ? 0 : Account(await inner.ReadAsync(buffer, cancellationToken));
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

	private int Account(int read)
	{
		_read += read;

		return read == 0 && _read < length
			? throw new EndOfStreamException("The storage returned less than it lists.")
			: read;
	}
}
