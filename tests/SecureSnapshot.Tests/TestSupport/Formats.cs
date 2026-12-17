namespace SecureSnapshot.Tests.TestSupport;

internal static class Formats
{
	public static SnapshotFormat App { get; } = SnapshotFormat.Create("TestApp", ".snapshot");
}
