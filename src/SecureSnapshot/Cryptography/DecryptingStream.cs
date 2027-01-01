using System.Security.Cryptography;

namespace SecureSnapshot.Cryptography;

/// <summary>
/// Read-only counterpart of <see cref="EncryptingStream"/>, created by
/// <see cref="StreamEncryption.CreateDecryptor"/>.
/// </summary>
/// <remarks>
/// Every segment is authenticated before any of its plaintext is returned. A stream that ends without a
/// final-flagged segment, has a segment removed, reordered or appended, or ends inside a segment throws
/// <see cref="SecureSnapshotException"/> instead of reaching its end. Only a read that returns 0 proves
/// the whole stream authentic; plaintext returned before that may be followed by an exception. After an
/// exception every further read throws as well.
/// </remarks>
public sealed class DecryptingStream : Stream
{
	private readonly Stream _source;
	private readonly bool _leaveOpen;
	private readonly AesGcm _cipher;
	private readonly StreamHeader _header;
	private readonly byte[] _headerBytes;
	private readonly byte[] _block;
	private readonly byte[] _plaintext;
	private readonly byte[] _nonce = new byte[StreamHeader.NonceBytes];

	private int _plaintextOffset;
	private int _plaintextCount;
	private int _carry = -1;
	private uint _segment;
	private bool _finished;
	private bool _disposed;
	private Exception? _failure;

	internal DecryptingStream(
		Stream source,
		StreamHeader header,
		byte[] headerBytes,
		ReadOnlySpan<byte> dataKey,
		bool leaveOpen)
	{
		_source = source;
		_leaveOpen = leaveOpen;
		_header = header;
		_headerBytes = headerBytes;
		_cipher = new AesGcm(dataKey, StreamHeader.TagBytes);
		_block = new byte[header.ChunkSize + StreamHeader.TagBytes];
		_plaintext = new byte[header.ChunkSize];
	}

	public override bool CanRead => !_disposed;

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
		ObjectDisposedException.ThrowIf(_disposed, this);
		ThrowIfFailed();

		if (buffer.IsEmpty)
		{
			return 0;
		}

		if (_plaintextOffset == _plaintextCount && !FillNextSegment())
		{
			return 0;
		}

		var take = Math.Min(buffer.Length, _plaintextCount - _plaintextOffset);
		_plaintext.AsSpan(_plaintextOffset, take).CopyTo(buffer);
		_plaintextOffset += take;

		return take;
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
			_disposed = true;
			_cipher.Dispose();
			CryptographicOperations.ZeroMemory(_plaintext);

			if (!_leaveOpen)
			{
				_source.Dispose();
			}
		}

		base.Dispose(disposing);
	}

	private void ThrowIfFailed()
	{
		// What follows a failed read cannot be placed in the stream any more, so going on must never reach an end.
		if (_failure is SecureSnapshotException failure)
		{
			throw new SecureSnapshotException(failure.Error, failure.Message, failure);
		}

		if (_failure is not null)
		{
			throw new IOException("The encrypted stream could not be read before.", _failure);
		}
	}

	private bool FillNextSegment()
	{
		if (_finished)
		{
			return false;
		}

		try
		{
			return DecryptNextSegment();
		}
		catch (Exception e)
		{
			_failure = e;
			throw;
		}
	}

	private bool DecryptNextSegment()
	{
		var read = 0;
		if (_carry >= 0)
		{
			_block[0] = (byte)_carry;
			_carry = -1;
			read = 1;
		}

		// One byte of look-ahead tells a full segment apart from the final one.
		read += _source.ReadAtLeast(_block.AsSpan(read), _block.Length - read, false);
		var lookAhead = _source.ReadByte();
		var isFinal = lookAhead < 0;

		if (!isFinal)
		{
			_carry = lookAhead;

			if (read != _block.Length)
			{
				throw new SecureSnapshotException(SecureSnapshotError.Corrupt,
					"The encrypted stream contains an incomplete segment.");
			}
		}
		else if (read < StreamHeader.TagBytes)
		{
			throw new SecureSnapshotException(SecureSnapshotError.Truncated, "The encrypted stream ends mid-segment.");
		}

		var length = read - StreamHeader.TagBytes;
		_header.SegmentNonce(_segment, isFinal, _nonce);
		try
		{
			_cipher.Decrypt(_nonce,
				_block.AsSpan(0, length),
				_block.AsSpan(length, StreamHeader.TagBytes),
				_plaintext.AsSpan(0, length),
				_headerBytes);
		}
		catch (CryptographicException e)
		{
			// A tampered segment and a stream whose final segment was cut off are indistinguishable here:
			// the last remaining segment was written without the final flag and fails the same check.
			throw new SecureSnapshotException(SecureSnapshotError.Corrupt,
				"The encrypted stream failed authentication.",
				e);
		}

		_segment++;
		_plaintextOffset = 0;
		_plaintextCount = length;
		_finished = isFinal;

		return length > 0 || !isFinal;
	}
}
