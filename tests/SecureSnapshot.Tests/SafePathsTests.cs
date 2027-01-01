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

	[TestCase("a", "a/b", "a")]
	[TestCase("a/b", "a/b/c/d", "a/b")]
	[TestCase("a", "a/b", "a", "a!", "a b", "a-b/c")]
	public void A_file_that_is_also_a_folder_is_found(string conflict, params string[] paths)
	{
		Assert.That(SafePaths.FindFolderConflict([conflict, .. paths]), Is.EqualTo(conflict));
	}

	[Test]
	public void Names_that_only_start_alike_are_no_conflict()
	{
		Assert.That(SafePaths.FindFolderConflict(["a", "a!", "a b", "a-b/c", "ab/a", "b/a"]), Is.Null);
	}

	[Test]
	[CancelAfter(20_000)]
	public void A_deeply_nested_path_is_checked_in_time_proportional_to_its_length()
	{
		var nested = string.Concat(Enumerable.Repeat("a/", 2_000_000)) + "a";

		Assert.Multiple(() =>
		{
			Assert.That(SafePaths.IsSafeEntryPath(nested), Is.True);
			Assert.That(SafePaths.FindFolderConflict([nested, nested + "b", "b"]), Is.Null);
		});
	}

	[Test]
	public void A_colon_inside_a_name_is_refused_only_where_it_addresses_a_stream()
	{
		Assert.That(SafePaths.IsSafeEntryPath("folder/file:stream"), Is.EqualTo(!OperatingSystem.IsWindows()));
	}
}
