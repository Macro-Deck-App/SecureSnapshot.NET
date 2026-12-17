using System.Security.Cryptography;

namespace SecureSnapshot.Internal;

// Verification happens as soon as the recorded length has been read, not only at the end of the stream,
// so a caller that stops after exactly that many bytes still gets checked content.
internal sealed class VerifyingReadStream : Stream
{
	private readonly Stream _inner;
	private readonly IncrementalHash _hash;
	private readonly string _expectedDigest;
	private readonly long _expectedLength;

	private long _read;
	private bool _verified;

	public VerifyingReadStream(Stream inner, IncrementalHash hash, string expectedDigest, long expectedLength)
	{
		_inner = inner;
		_hash = hash;
		_expectedDigest = expectedDigest;
		_expectedLength = expectedLength;
	}

	public override bool CanRead => true;

	public override bool CanSeek => false;

	public override bool CanWrite => false;

	public override long Length => _expectedLength;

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
		if (buffer.IsEmpty)
		{
			return 0;
		}

		var read = _inner.Read(buffer);
		Account(buffer[..read]);

		return read;
	}

	public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		if (buffer.IsEmpty)
		{
			return 0;
		}

		var read = await _inner.ReadAsync(buffer, cancellationToken);
		Account(buffer.Span[..read]);

		return read;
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
			_hash.Dispose();
			_inner.Dispose();
		}

		base.Dispose(disposing);
	}

	private void Account(ReadOnlySpan<byte> chunk)
	{
		if (chunk.IsEmpty)
		{
			Verify();
			return;
		}

		_read += chunk.Length;
		if (_read > _expectedLength)
		{
			throw new SecureSnapshotException(SecureSnapshotError.TooLarge,
				"The content is longer than its recorded size.");
		}

		_hash.AppendData(chunk);
		if (_read == _expectedLength)
		{
			Verify();
		}
	}

	private void Verify()
	{
		if (_verified)
		{
			return;
		}

		_verified = true;
		var digest = Convert.ToHexStringLower(_hash.GetHashAndReset());
		if (_read != _expectedLength || !string.Equals(digest, _expectedDigest, StringComparison.OrdinalIgnoreCase))
		{
			throw new SecureSnapshotException(SecureSnapshotError.Corrupt,
				"The content does not match its recorded checksum.");
		}
	}
}
