using System.Security.Cryptography;

namespace SecureSnapshot.Cryptography;

/// <summary>
/// Write-only AES-256-GCM STREAM encryptor created by <see cref="StreamEncryption.CreateEncryptor"/>.
/// </summary>
/// <remarks>
/// The ciphertext is complete only after <see cref="Finish"/> or disposal, which writes the segment that
/// carries the final flag. Data written to the destination before that is not a valid stream: a reader
/// rejects it as corrupt rather than returning a shorter plaintext.
/// </remarks>
public sealed class EncryptingStream : Stream
{
	private readonly Stream _destination;
	private readonly bool _leaveOpen;
	private readonly AesGcm _cipher;
	private readonly StreamHeader _header;
	private readonly byte[] _headerBytes;
	private readonly byte[] _buffer;
	private readonly byte[] _ciphertext;
	private readonly byte[] _nonce = new byte[StreamHeader.NonceBytes];
	private readonly byte[] _tag = new byte[StreamHeader.TagBytes];

	private long _bytesWritten = StreamHeader.TotalBytes;
	private int _pending;
	private uint _segment;
	private bool _finished;

	internal EncryptingStream(
		Stream destination,
		StreamHeader header,
		byte[] headerBytes,
		ReadOnlySpan<byte> dataKey,
		bool leaveOpen)
	{
		_destination = destination;
		_leaveOpen = leaveOpen;
		_header = header;
		_headerBytes = headerBytes;
		_cipher = new AesGcm(dataKey, StreamHeader.TagBytes);
		_buffer = new byte[header.ChunkSize];
		_ciphertext = new byte[header.ChunkSize];
	}

	// The length of the stream once Finish has written the pending segment.
	internal long FinishedLength => _bytesWritten + _pending + StreamHeader.TagBytes;

	public override bool CanRead => false;

	public override bool CanSeek => false;

	public override bool CanWrite => !_finished;

	public override long Length => throw new NotSupportedException();

	public override long Position
	{
		get => throw new NotSupportedException();
		set => throw new NotSupportedException();
	}

	public override void Write(byte[] buffer, int offset, int count)
	{
		Write(buffer.AsSpan(offset, count));
	}

	public override void Write(ReadOnlySpan<byte> buffer)
	{
		ObjectDisposedException.ThrowIf(_finished, this);

		while (!buffer.IsEmpty)
		{
			// A full buffer is emitted only once more data arrives, so the segment Finish writes is
			// always the one that carries the final flag.
			if (_pending == _buffer.Length)
			{
				EmitSegment(false);
			}

			var take = Math.Min(_buffer.Length - _pending, buffer.Length);
			buffer[..take].CopyTo(_buffer.AsSpan(_pending));
			_pending += take;
			buffer = buffer[take..];
		}
	}

	public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
	{
		cancellationToken.ThrowIfCancellationRequested();
		Write(buffer.AsSpan(offset, count));

		return Task.CompletedTask;
	}

	public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
	{
		cancellationToken.ThrowIfCancellationRequested();
		Write(buffer.Span);

		return ValueTask.CompletedTask;
	}

	/// <summary>
	/// Writes the final segment and flushes the destination. Further writes throw; calling it again does nothing.
	/// </summary>
	public void Finish()
	{
		if (_finished)
		{
			return;
		}

		// Set first: after a failed write, another final segment would use this nonce again.
		_finished = true;
		EmitSegment(true);
		_destination.Flush();
	}

	// Ends the stream without its final segment, so disposal after a failure leaves data no reader accepts
	// instead of a valid stream that is shorter than it should be.
	internal void Abort()
	{
		_finished = true;
	}

	public override void Flush()
	{
		_destination.Flush();
	}

	public override int Read(byte[] buffer, int offset, int count)
	{
		throw new NotSupportedException();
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
			try
			{
				Finish();
			}
			finally
			{
				_cipher.Dispose();
				CryptographicOperations.ZeroMemory(_buffer);

				if (!_leaveOpen)
				{
					_destination.Dispose();
				}
			}
		}

		base.Dispose(disposing);
	}

	private void EmitSegment(bool isFinal)
	{
		// A 32-bit counter with a final flag allows 2^32 segments: one more would reuse a nonce.
		if (!isFinal && _segment == uint.MaxValue)
		{
			throw new InvalidOperationException("The stream exceeds the maximum segment count.");
		}

		var ciphertext = _ciphertext.AsSpan(0, _pending);
		_header.SegmentNonce(_segment, isFinal, _nonce);
		_cipher.Encrypt(_nonce, _buffer.AsSpan(0, _pending), ciphertext, _tag, _headerBytes);

		_segment++;

		_destination.Write(ciphertext);
		_destination.Write(_tag);

		_bytesWritten += _pending + _tag.Length;
		_pending = 0;
	}
}
