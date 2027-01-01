using System.Text;
using SecureSnapshot.Internal;

namespace SecureSnapshot;

/// <summary>
/// The application-specific constants of the format: the key derivation labels, the encrypted stream magic,
/// the prefix of exported recovery keys and the snapshot file extension. Data written under one format is
/// readable only under the same format, so an application picks one once and never changes it.
/// </summary>
/// <remarks>
/// Every label is derived from the name, which keeps them distinct from each other by construction. The
/// derivation is specified in docs/format.md, Formats.
/// </remarks>
public sealed class SnapshotFormat : IEquatable<SnapshotFormat>
{
	private const int MinNameLength = 4;
	private const int MaxNameLength = 16;
	private const int MagicLength = 4;
	private const int MaxKeyTextPrefixLength = 20;

	private readonly SnapshotFormatOptions _options;

	private SnapshotFormat(SnapshotFormatOptions options)
	{
		_options = options;
		Magic = Encoding.ASCII.GetBytes(options.StreamMagic!);
		StreamKekLabel = Label(options.Name, "Backup.v1.kek");
		KeyIdLabel = Label(options.Name, "Backup.v1.keyid");
		ChecksumLabel = Label(options.Name, "Backup.v1.checksum");
		StoreWrapLabel = Label(options.Name, "BackupStore.v1.wrap");
		ContentIdLabel = Label(options.Name, "BackupStore.v1.content-id");
		ObjectLabel = Label(options.Name, "BackupStore.v1.object");
		SnapshotLabel = Label(options.Name, "BackupStore.v1.snapshot");
	}

	public string Name => _options.Name;

	/// <summary>
	/// The prefix of the text <see cref="RecoveryKey.Export"/> produces.
	/// </summary>
	public string KeyTextPrefix => _options.KeyTextPrefix!;

	/// <summary>
	/// The file extension of snapshot files in a store, which is how a store recognizes them when listing.
	/// </summary>
	public string SnapshotExtension => _options.SnapshotExtension;

	/// <summary>
	/// The entry the format keeps apart from the others, or null.
	/// </summary>
	public SeparateEntry? SeparateEntry => _options.SeparateEntry;

	internal byte[] Magic { get; }

	internal byte[] StreamKekLabel { get; }

	internal byte[] KeyIdLabel { get; }

	internal byte[] ChecksumLabel { get; }

	internal byte[] StoreWrapLabel { get; }

	internal byte[] ContentIdLabel { get; }

	internal byte[] ObjectLabel { get; }

	internal byte[] SnapshotLabel { get; }

	/// <summary>
	/// Creates the format of an application from its name, with every other value derived from it.
	/// </summary>
	/// <param name="name">See <see cref="SnapshotFormatOptions.Name"/>.</param>
	/// <param name="snapshotExtension">See <see cref="SnapshotFormatOptions.SnapshotExtension"/>.</param>
	/// <exception cref="ArgumentException">The name or the extension is not valid.</exception>
	public static SnapshotFormat Create(string name, string snapshotExtension)
	{
		return Create(new SnapshotFormatOptions { Name = name, SnapshotExtension = snapshotExtension });
	}

	/// <summary>
	/// Creates a format with chosen constants, to keep reading and writing data that already uses them.
	/// </summary>
	/// <exception cref="ArgumentException">One of the values is not valid.</exception>
	public static SnapshotFormat Create(SnapshotFormatOptions options)
	{
		ArgumentNullException.ThrowIfNull(options);
		ArgumentNullException.ThrowIfNull(options.Name);
		ArgumentNullException.ThrowIfNull(options.SnapshotExtension);

		var name = options.Name;
		if (name.Length is < MinNameLength or > MaxNameLength
			|| !char.IsAsciiLetter(name[0])
			|| !name.All(char.IsAsciiLetterOrDigit))
		{
			throw new ArgumentException(
				$"A format name is {MinNameLength} to {MaxNameLength} ASCII letters and digits, starting with a letter.",
				nameof(options));
		}

		if (options.SnapshotExtension is not ['.', _, ..]
			|| !IsExtensionText(options.SnapshotExtension.AsSpan(1)))
		{
			throw new ArgumentException("A snapshot extension is a dot followed by letters, digits, '-' or '_'.",
				nameof(options));
		}

		var upper = name.ToUpperInvariant();
		var complete = options with
		{
			StreamMagic = options.StreamMagic ?? upper[..MagicLength],
			KeyTextPrefix = options.KeyTextPrefix ?? upper + "1"
		};

		if (complete.StreamMagic.Length != MagicLength || !complete.StreamMagic.All(char.IsAsciiLetterOrDigit))
		{
			throw new ArgumentException($"A stream magic is {MagicLength} ASCII letters or digits.", nameof(options));
		}

		if (complete.KeyTextPrefix.Length is 0 or > MaxKeyTextPrefixLength
			|| !complete.KeyTextPrefix.All(ch => char.IsAsciiLetterUpper(ch) || char.IsAsciiDigit(ch)))
		{
			throw new ArgumentException(
				$"A key text prefix is 1 to {MaxKeyTextPrefixLength} upper case ASCII letters and digits.",
				nameof(options));
		}

		if (complete.SeparateEntry is { } separate)
		{
			EnsureValid(separate);
		}

		return new SnapshotFormat(complete);
	}

	public bool Equals(SnapshotFormat? other)
	{
		return other is not null
			&& Name == other.Name
			&& Magic.AsSpan().SequenceEqual(other.Magic)
			&& KeyTextPrefix == other.KeyTextPrefix
			&& SeparateEntry == other.SeparateEntry
			&& string.Equals(SnapshotExtension, other.SnapshotExtension, StringComparison.OrdinalIgnoreCase);
	}

	public override bool Equals(object? obj)
	{
		return Equals(obj as SnapshotFormat);
	}

	public override int GetHashCode()
	{
		return HashCode.Combine(Name, StringComparer.OrdinalIgnoreCase.GetHashCode(SnapshotExtension));
	}

	public override string ToString()
	{
		return Name;
	}

	private static byte[] Label(string prefix, string suffix)
	{
		return Encoding.ASCII.GetBytes($"{prefix}.{suffix}");
	}

	// The names an archive and an index already use, so the entry cannot take the place of one of them.
	private static void EnsureValid(SeparateEntry entry)
	{
		if (!SafePaths.IsRelativeEntryPath(entry.Path)
			|| entry.Path is Container.ManifestEntry or Container.ContentIndexEntry
			|| entry.Path.StartsWith(Container.FilesPrefix, StringComparison.OrdinalIgnoreCase))
		{
			throw new ArgumentException($"'{entry.Path}' cannot be the path of a separate entry.", nameof(entry));
		}

		if (string.IsNullOrEmpty(entry.IndexProperty)
			|| !entry.IndexProperty.All(char.IsAsciiLetterOrDigit)
			|| entry.IndexProperty.Equals(nameof(ContentIndex.Entries), StringComparison.OrdinalIgnoreCase)
			|| entry.IndexProperty.Equals(nameof(ContentIndex.Skipped), StringComparison.OrdinalIgnoreCase))
		{
			throw new ArgumentException($"'{entry.IndexProperty}' cannot be the index property of a separate entry.",
				nameof(entry));
		}
	}

	private static bool IsExtensionText(ReadOnlySpan<char> value)
	{
		foreach (var ch in value)
		{
			if (!char.IsAsciiLetterOrDigit(ch) && ch is not ('-' or '_'))
			{
				return false;
			}
		}

		return true;
	}
}
