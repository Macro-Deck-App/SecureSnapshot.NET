using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace SecureSnapshot.Internal;

internal static class VolumeSpace
{
	// Null when the volume cannot be measured. On Windows a folder can be a mounted volume of its own, which
	// DriveInfo does not see.
	public static long? Available(string directory)
	{
		try
		{
			if (OperatingSystem.IsWindows())
			{
				return AvailableOnWindows(directory);
			}

			var drive = new DriveInfo(directory);

			return drive.TotalSize > 0 ? drive.AvailableFreeSpace : null;
		}
		catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
		{
			return null;
		}
	}

	[SupportedOSPlatform("windows")]
	private static long? AvailableOnWindows(string directory)
	{
		var folder = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory)) + Path.DirectorySeparatorChar;

		return GetDiskFreeSpaceExW(folder, out var available, out _, out _)
			? (long)Math.Min(available, long.MaxValue)
			: null;
	}

	[SupportedOSPlatform("windows")]
	[DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	[return: MarshalAs(UnmanagedType.Bool)]
	private static extern bool GetDiskFreeSpaceExW(
		string directoryName,
		out ulong freeBytesAvailable,
		out ulong totalNumberOfBytes,
		out ulong totalNumberOfFreeBytes);
}
