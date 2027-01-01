namespace SecureSnapshot.Tests;

[TestFixture]
public class SafePathsTests
{
	[TestCase("profiles/main.json")]
	[TestCase("a")]
	[TestCase("icons/pack one/icon.png")]
	public void Relative_paths_of_plain_segments_are_safe(string path)
	{
		Assert.Multiple(() =>
		{
			Assert.That(SafePaths.IsSafeEntryPath(path), Is.True);
			Assert.That(SafePaths.ResolveInside(Path.GetTempPath(), path), Does.StartWith(Path.GetTempPath()));
		});
	}

	[TestCase(null)]
	[TestCase("")]
	[TestCase("../outside")]
	[TestCase("inside/../../outside")]
	[TestCase("./file")]
	[TestCase("a//b")]
	[TestCase("trailing/")]
	[TestCase("/etc/passwd")]
	[TestCase("C:/Windows/win.ini")]
	[TestCase("c:relative")]
	[TestCase("back\\slash")]
	[TestCase("nul\0byte")]
	public void Paths_that_could_leave_the_restore_directory_are_refused(string? path)
	{
		Assert.Multiple(() =>
		{
			Assert.That(SafePaths.IsSafeEntryPath(path), Is.False);
			Assert.That(SafePaths.ResolveInside(Path.GetTempPath(), path), Is.Null);
		});
	}

	[TestCase("plugin.exe.")]
	[TestCase("plugin.exe ")]
	[TestCase("folder./file")]
	public void A_name_the_file_system_would_change_does_not_resolve(string path)
	{
		var resolved = SafePaths.ResolveInside(Path.GetTempPath(), path);

		Assert.That(resolved, OperatingSystem.IsWindows() ? Is.Null : Does.EndWith(path));
	}

	[Test]
	public void A_colon_inside_a_name_is_refused_only_where_it_addresses_a_stream()
	{
		Assert.That(SafePaths.IsSafeEntryPath("folder/file:stream"), Is.EqualTo(!OperatingSystem.IsWindows()));
	}
}
