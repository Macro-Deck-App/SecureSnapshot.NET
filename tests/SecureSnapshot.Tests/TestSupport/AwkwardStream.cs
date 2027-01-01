namespace SecureSnapshot.Tests.TestSupport;

// A stream as a pipe or a network mount gives it: not seekable, a few bytes per read, and able to fail midway.
internal sealed class AwkwardStream(Stream inner, int bytesPerRead = 7, long failAfter = long.MaxValue) : Stream
{
	private long _position;

	public override bool CanRead => inner.CanRead;

	public override bool CanSeek => false;

	public override bool CanWrite => inner.CanWrite;

	public override long Length => throw new NotSupportedException();

	public override long Position
	{
		get => throw new NotSupportedException();
		set => throw new NotSupportedException();
	}

	public override int Read(byte[] buffer, int offset, int count)
	{
		if (_position >= failAfter)
		{
			throw new IOException("The device is gone.");
		}

		var read = inner.Read(buffer, offset, Math.Min(count, bytesPerRead));
		_position += read;

		return read;
	}

	public override void Write(byte[] buffer, int offset, int count)
	{
		_position += count;
		if (_position > failAfter)
		{
			throw new IOException("The disk is full.");
		}

		inner.Write(buffer, offset, count);
	}

	public override void Flush()
	{
		inner.Flush();
	}

	public override long Seek(long offset, SeekOrigin origin)
	{
		throw new NotSupportedException();
	}

	public override void SetLength(long value)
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
