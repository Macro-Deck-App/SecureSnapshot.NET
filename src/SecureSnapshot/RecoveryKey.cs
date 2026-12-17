using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;
using SecureSnapshot.Cryptography;

namespace SecureSnapshot;

public enum RecoveryKeyParseError
{
	None,
	Empty,
	Malformed,
	WrongLength,

	/// <summary>
	/// The text decodes, but its checksum does not match: almost always a transcription error.
	/// </summary>
	ChecksumMismatch
}

/// <summary>
/// The 256-bit secret every archive and store is encrypted under. It is generated once, kept by the
/// application, and exported to the user as checksummed text they keep outside the installation.
/// </summary>
/// <remarks>
/// Losing the key makes everything encrypted under it permanently unreadable: nothing is escrowed and
/// nothing can be recovered without it. Dispose the instance to clear the key bytes from memory.
/// </remarks>
public sealed class RecoveryKey : IDisposable
{
	public const int Length = KeyDerivation.KeyBytes;

	private const int ChecksumBytes = 2;
	private const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
	private const int GroupSize = 5;
	private const int PayloadBytes = Length + ChecksumBytes;
	private const int EncodedCharCount = (PayloadBytes * 8 + 4) / 5;

	private readonly byte[] _key;
	private bool _disposed;

	private RecoveryKey(SnapshotFormat format, byte[] key)
	{
		_key = key;
		Format = format;
		Id = DeriveId(format, key);
	}

	/// <summary>
	/// The format the key derives its labels from. It opens only data written under the same format.
	/// </summary>
	public SnapshotFormat Format { get; }

	/// <summary>
	/// A one-way fingerprint of the key, safe to store in plaintext. Archives and stores record it so a
	/// reader can tell which key opens them before trying any. It also links every archive and store
	/// made with the same key to each other.
	/// </summary>
	public string Id { get; }

	internal ReadOnlySpan<byte> Span => Memory.Span;

	internal ReadOnlyMemory<byte> Memory
	{
		get
		{
			ObjectDisposedException.ThrowIf(_disposed, this);

			return _key;
		}
	}

	public static RecoveryKey Generate(SnapshotFormat format)
	{
		ArgumentNullException.ThrowIfNull(format);

		return new RecoveryKey(format, RandomNumberGenerator.GetBytes(Length));
	}

	/// <summary>
	/// Restores a key the application kept as raw bytes, for example in an operating system credential store.
	/// </summary>
	public static RecoveryKey FromBytes(SnapshotFormat format, ReadOnlySpan<byte> key)
	{
		ArgumentNullException.ThrowIfNull(format);

		if (key.Length != Length)
		{
			throw new ArgumentException($"A recovery key is {Length} bytes.", nameof(key));
		}

		return new RecoveryKey(format, key.ToArray());
	}

	/// <summary>
	/// Computes the <see cref="Id"/> of the key <paramref name="text"/> encodes without keeping the key,
	/// or null when the text is not a valid exported key.
	/// </summary>
	public static string? IdOf(SnapshotFormat format, string? text)
	{
		if (!TryParse(format, text, out var key, out _))
		{
			return null;
		}

		using (key)
		{
			return key.Id;
		}
	}

	/// <summary>
	/// Parses text produced by <see cref="Export"/>. Case, separators, surrounding whitespace and the prefix
	/// are ignored, O is read as 0 and I and L as 1, so a key typed back by hand parses.
	/// </summary>
	public static bool TryParse(
		SnapshotFormat format,
		string? text,
		[NotNullWhen(true)] out RecoveryKey? key,
		out RecoveryKeyParseError error)
	{
		ArgumentNullException.ThrowIfNull(format);

		key = null;

		if (string.IsNullOrWhiteSpace(text))
		{
			error = RecoveryKeyParseError.Empty;

			return false;
		}

		var normalized = text.Length <= 512 ? stackalloc char[text.Length] : new char[text.Length];
		var normalizedLength = Normalize(text, normalized);
		if (normalizedLength == 0)
		{
			error = RecoveryKeyParseError.Malformed;

			return false;
		}

		var payload = normalized[..normalizedLength];

		// The prefix goes through the same normalization as the text, which turns the O of a name into 0.
		// Length-gated so a key whose own encoding starts with the prefix characters is not cut short.
		Span<char> prefix = stackalloc char[format.KeyTextPrefix.Length];
		prefix = prefix[..Normalize(format.KeyTextPrefix, prefix)];
		if (payload.Length == prefix.Length + EncodedCharCount && payload.StartsWith(prefix))
		{
			payload = payload[prefix.Length..];
		}

		if (payload.Length != EncodedCharCount)
		{
			error = RecoveryKeyParseError.WrongLength;

			return false;
		}

		var decoded = new byte[PayloadBytes];
		try
		{
			if (!TryDecode(payload, decoded))
			{
				error = RecoveryKeyParseError.Malformed;

				return false;
			}

			// The checksum only catches transcription errors. It is not a MAC: tampering is caught by the
			// authentication of whatever the key opens, never by this check.
			Span<byte> expected = stackalloc byte[ChecksumBytes];
			DeriveChecksum(format, decoded.AsSpan(0, Length), expected);
			if (!CryptographicOperations.FixedTimeEquals(expected, decoded.AsSpan(Length)))
			{
				error = RecoveryKeyParseError.ChecksumMismatch;

				return false;
			}

			key = new RecoveryKey(format, decoded[..Length]);
			error = RecoveryKeyParseError.None;

			return true;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(decoded);
		}
	}

	/// <summary>
	/// The text form shown to the user: a prefix and 55 characters in groups of five, from an alphabet
	/// without I, L, O and U, ending in a 16-bit checksum. Treat the result as the secret itself.
	/// </summary>
	public string Export()
	{
		Span<byte> payload = stackalloc byte[PayloadBytes];
		Span.CopyTo(payload);
		DeriveChecksum(Format, _key, payload[Length..]);

		Span<char> encoded = stackalloc char[EncodedCharCount];
		Encode(payload, encoded);
		CryptographicOperations.ZeroMemory(payload);

		var prefix = Format.KeyTextPrefix;
		var builder = new StringBuilder(prefix.Length + EncodedCharCount + EncodedCharCount / GroupSize + 1);
		builder.Append(prefix);

		for (var i = 0; i < encoded.Length; i += GroupSize)
		{
			builder.Append('-');
			builder.Append(encoded[i..Math.Min(i + GroupSize, encoded.Length)]);
		}

		encoded.Clear();

		return builder.ToString();
	}

	/// <summary>
	/// Copies the raw key, for an application that keeps it in a credential store.
	/// </summary>
	public void CopyTo(Span<byte> destination)
	{
		Span.CopyTo(destination);
	}

	public void Dispose()
	{
		CryptographicOperations.ZeroMemory(_key);
		_disposed = true;
	}

	private static string DeriveId(SnapshotFormat format, ReadOnlySpan<byte> key)
	{
		Span<byte> id = stackalloc byte[KeyDerivation.KeyIdBytes];
		HKDF.DeriveKey(HashAlgorithmName.SHA256, key, id, default, format.KeyIdLabel);

		return Convert.ToHexStringLower(id);
	}

	private static void DeriveChecksum(SnapshotFormat format, ReadOnlySpan<byte> key, Span<byte> destination)
	{
		HKDF.DeriveKey(HashAlgorithmName.SHA256, key, destination, default, format.ChecksumLabel);
	}

	private static int Normalize(ReadOnlySpan<char> text, Span<char> destination)
	{
		var length = 0;

		foreach (var ch in text)
		{
			var mapped = char.ToUpperInvariant(ch) switch
			{
				'O' => '0',
				'I' or 'L' => '1',
				var upper => upper
			};

			if (Alphabet.Contains(mapped))
			{
				destination[length++] = mapped;
			}
		}

		return length;
	}

	private static void Encode(ReadOnlySpan<byte> data, Span<char> destination)
	{
		var bitBuffer = 0;
		var bitCount = 0;
		var charIndex = 0;

		foreach (var b in data)
		{
			bitBuffer = bitBuffer << 8 | b;
			bitCount += 8;

			while (bitCount >= 5)
			{
				bitCount -= 5;
				destination[charIndex++] = Alphabet[bitBuffer >> bitCount & 0b11111];
			}
		}

		if (bitCount > 0)
		{
			destination[charIndex] = Alphabet[bitBuffer << 5 - bitCount & 0b11111];
		}
	}

	private static bool TryDecode(ReadOnlySpan<char> chars, Span<byte> destination)
	{
		var bitBuffer = 0;
		var bitCount = 0;
		var byteIndex = 0;

		foreach (var ch in chars)
		{
			bitBuffer = bitBuffer << 5 | Alphabet.IndexOf(ch);
			bitCount += 5;

			if (bitCount >= 8)
			{
				bitCount -= 8;
				destination[byteIndex++] = (byte)(bitBuffer >> bitCount);
			}
		}

		var leftoverMask = (1 << bitCount) - 1;

		return byteIndex == destination.Length && (bitBuffer & leftoverMask) == 0;
	}
}
