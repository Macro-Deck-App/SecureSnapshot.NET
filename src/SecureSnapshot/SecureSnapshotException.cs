namespace SecureSnapshot;

public enum SecureSnapshotError
{
	/// <summary>
	/// A key wrap did not authenticate. A wrong key, an edited manifest and an edited wrapped key are
	/// indistinguishable from the key alone, so all three report as a wrong key.
	/// </summary>
	WrongKey,

	/// <summary>
	/// Data failed authentication or its recorded checksum, is structurally invalid, or is missing from
	/// storage although a snapshot refers to it.
	/// </summary>
	Corrupt,

	/// <summary>
	/// The data ends inside an encrypted segment.
	/// </summary>
	Truncated,

	/// <summary>
	/// The data names a format, encryption version or parameter this version of the library does not read.
	/// It is never read with a weaker construction instead.
	/// </summary>
	Unsupported,

	/// <summary>
	/// The data exceeds a size or count limit, or expands beyond its recorded size.
	/// </summary>
	TooLarge,

	/// <summary>
	/// An entry path could escape the directory it is restored into.
	/// </summary>
	UnsafePath
}

public sealed class SecureSnapshotException : Exception
{
	public SecureSnapshotException(SecureSnapshotError error, string message)
		: base(message)
	{
		Error = error;
	}

	public SecureSnapshotException(SecureSnapshotError error, string message, Exception innerException)
		: base(message, innerException)
	{
		Error = error;
	}

	public SecureSnapshotError Error { get; }
}
