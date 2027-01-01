namespace SecureSnapshot;

/// <summary>
/// The constants of a <see cref="SnapshotFormat"/>. Only the name and the snapshot extension are required;
/// the rest is for an application that already has data written with other values.
/// </summary>
public sealed record SnapshotFormatOptions
{
	/// <summary>
	/// 4 to 16 ASCII letters and digits, starting with a letter. It is case-sensitive and part of every key
	/// derivation: a different name, or the same name in a different case, cannot read the data.
	/// </summary>
	public required string Name { get; init; }

	/// <summary>
	/// A dot followed by ASCII letters, digits, '-' or '_', for example ".snapshot".
	/// </summary>
	public required string SnapshotExtension { get; init; }

	/// <summary>
	/// The 4 ASCII letters or digits every encrypted stream starts with. Defaults to the first four characters
	/// of the name in upper case.
	/// </summary>
	public string? StreamMagic { get; init; }

	/// <summary>
	/// 1 to 20 upper case ASCII letters and digits in front of an exported recovery key. Defaults to the name in
	/// upper case followed by 1.
	/// </summary>
	public string? KeyTextPrefix { get; init; }

	/// <summary>
	/// An entry the format keeps apart from the others, or null when it treats all entries alike.
	/// </summary>
	public SeparateEntry? SeparateEntry { get; init; }
}

/// <summary>
/// An entry that is recorded in its own property of the content index and stored in an archive under its own
/// path instead of below <c>files/</c>. It changes only where the entry is written: an application adds and
/// reads it like any other.
/// </summary>
/// <param name="Path">The path that marks the entry, for example "data/main.db".</param>
/// <param name="IndexProperty">The property of the content index it is recorded in, for example "main".</param>
public sealed record SeparateEntry(string Path, string IndexProperty);
