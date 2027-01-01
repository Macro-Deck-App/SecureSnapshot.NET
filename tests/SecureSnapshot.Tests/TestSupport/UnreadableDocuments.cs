using System.Text.Json;

namespace SecureSnapshot.Tests.TestSupport;

// What an application could put into its own fields that a reader refuses or reads as something else.
internal static class UnreadableDocuments
{
	public static IEnumerable<TestCaseData> Manifests()
	{
		yield return Manifest("larger than a reader accepts", ("note", new string('x', 300_000)));
		yield return Manifest("nested deeper than a reader accepts", ("deep", Nested(100)));
		yield return Manifest("shadows the format version", ("formatVersion", 7));
		yield return Manifest("shadows the key id in another case", ("RecoveryKeyID", "other"));
		yield return Manifest("shadows the creation time", ("createdAt", "not a time"));
		yield return new TestCaseData(new BackupManifest { FormatVersion = 2 }).SetArgDisplayNames("unknown version");
	}

	public static IEnumerable<TestCaseData> IndexChanges()
	{
		yield return Change("nested deeper than a reader accepts",
			index => index.Properties = Json.Properties(("deep", Nested(100))));
		yield return Change("shadows the entries", index => index.Properties = Json.Properties(("Entries", 1)));
		yield return Change("entry property shadows the path",
			index => index.Entries[0].Properties = Json.Properties(("path", "other.txt")));
		yield return Change("entry property shadows the size",
			index => index.Entries[0].Properties = Json.Properties(("SIZE", 99)));
		yield return Change("path that leaves the directory", index => index.Entries[0].Path = "../a.txt");
		yield return Change("two entries with one path", index => index.Entries[0].Path = "b.txt");
		yield return Change("negative size", index => index.Entries[0].Size = -1);
	}

	private static TestCaseData Manifest(string name, params (string Name, object Value)[] properties)
	{
		return new TestCaseData(new BackupManifest { Properties = Json.Properties(properties) })
			.SetArgDisplayNames(name);
	}

	private static TestCaseData Change(string name, Action<ContentIndex> change)
	{
		return new TestCaseData(change).SetArgDisplayNames(name);
	}

	private static JsonElement Nested(int depth)
	{
		var json = string.Concat(Enumerable.Repeat("[", depth)) + string.Concat(Enumerable.Repeat("]", depth));

		return JsonElement.Parse(json, new JsonDocumentOptions { MaxDepth = depth + 1 });
	}
}
