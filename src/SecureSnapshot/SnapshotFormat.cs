using System.Text;

namespace SecureSnapshot;

/// <summary>
/// The application-specific constants of the format: the key derivation labels, the encrypted stream magic,
/// the prefix of exported recovery keys and the snapshot file extension. Data written under one format is
/// readable only under the same format, so an application picks one once and never changes it.
/// </summary>
/// <remarks>
/// <see cref="Create"/> derives every label from a single name, which keeps them distinct from each other by
/// construction. <see cref="MacroDeck"/> is the format Macro Deck writes. The derivation is specified in
/// docs/format.md, Formats.
/// </remarks>
public sealed class SnapshotFormat : IEquatable<SnapshotFormat>
{
	private const int MinNameLength = 4;
	private const int MaxNameLength = 16;

	private SnapshotFormat(
		string name,
		string labelPrefix,
		string magic,
		string keyTextPrefix,
		string snapshotExtension)
	{
		Name = name;
		KeyTextPrefix = keyTextPrefix;
		SnapshotExtension = snapshotExtension;
		Magic = Encoding.ASCII.GetBytes(magic);
		StreamKekLabel = Label(labelPrefix, "Backup.v1.kek");
		KeyIdLabel = Label(labelPrefix, "Backup.v1.keyid");
		ChecksumLabel = Label(labelPrefix, "Backup.v1.checksum");
		StoreWrapLabel = Label(labelPrefix, "BackupStore.v1.wrap");
		ContentIdLabel = Label(labelPrefix, "BackupStore.v1.content-id");
		ObjectLabel = Label(labelPrefix, "BackupStore.v1.object");
		SnapshotLabel = Label(labelPrefix, "BackupStore.v1.snapshot");
	}

	/// <summary>
	/// The format of Macro Deck's backups, byte for byte. Use it to read or write data Macro Deck shares.
	/// </summary>
	public static SnapshotFormat MacroDeck { get; } =
		new("MacroDeck", "MacroDeck", "MDBK", "MDBK1", ".macroDeckSnapshot");

	public string Name { get; }

	/// <summary>
	/// The prefix of the text <see cref="RecoveryKey.Export"/> produces.
	/// </summary>
	public string KeyTextPrefix { get; }

	/// <summary>
	/// The file extension of snapshot files in a store, which is how a store recognizes them when listing.
	/// </summary>
	public string SnapshotExtension { get; }

	internal byte[] Magic { get; }

	internal byte[] StreamKekLabel { get; }

	internal byte[] KeyIdLabel { get; }

	internal byte[] ChecksumLabel { get; }

	internal byte[] StoreWrapLabel { get; }

	internal byte[] ContentIdLabel { get; }

	internal byte[] ObjectLabel { get; }

	internal byte[] SnapshotLabel { get; }

	/// <summary>
	/// Creates the format of an application. Every label is <c>{name}.Backup.v1.*</c> or
	/// <c>{name}.BackupStore.v1.*</c>, the stream magic is the first four letters of the name in upper case and
	/// exported keys start with the name in upper case followed by 1.
	/// </summary>
	/// <param name="name">
	/// 4 to 16 ASCII letters and digits, starting with a letter. It is case-sensitive and part of every key
	/// derivation: a different name, or the same name in a different case, cannot read the data.
	/// </param>
	/// <param name="snapshotExtension">A dot followed by ASCII letters, digits, '-' or '_', for example ".snapshot".</param>
	/// <exception cref="ArgumentException">
	/// The name or extension is not valid, or the name is Macro Deck's, whose format is <see cref="MacroDeck"/>.
	/// </exception>
	public static SnapshotFormat Create(string name, string snapshotExtension)
	{
		ArgumentNullException.ThrowIfNull(name);
		ArgumentNullException.ThrowIfNull(snapshotExtension);

		if (name.Length is < MinNameLength or > MaxNameLength
			|| !char.IsAsciiLetter(name[0])
			|| !name.All(char.IsAsciiLetterOrDigit))
		{
			throw new ArgumentException(
				$"A format name is {MinNameLength} to {MaxNameLength} ASCII letters and digits, starting with a letter.",
				nameof(name));
		}

		// Same labels as Macro Deck's format but another magic and key prefix: a near-copy nobody wants.
		if (name.Equals(MacroDeck.Name, StringComparison.OrdinalIgnoreCase))
		{
			throw new ArgumentException("Use SnapshotFormat.MacroDeck for Macro Deck's format.", nameof(name));
		}

		if (snapshotExtension is not ['.', _, ..]
			|| !IsExtensionText(snapshotExtension.AsSpan(1)))
		{
			throw new ArgumentException("A snapshot extension is a dot followed by letters, digits, '-' or '_'.",
				nameof(snapshotExtension));
		}

		var upper = name.ToUpperInvariant();

		return new SnapshotFormat(name, name, upper[..4], upper + "1", snapshotExtension);
	}

	public bool Equals(SnapshotFormat? other)
	{
		return other is not null
			&& Name == other.Name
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
