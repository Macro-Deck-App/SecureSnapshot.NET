using System.Text.Json;
using System.Text.Json.Serialization;
using SecureSnapshot.Store;

namespace SecureSnapshot.Internal;

// The options Macro Deck writes its backup documents with: camelCase, indented, case-insensitive on read.
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
	PropertyNameCaseInsensitive = true,
	AllowTrailingCommas = true,
	WriteIndented = true,
	UseStringEnumConverter = true)]
[JsonSerializable(typeof(BackupManifest))]
[JsonSerializable(typeof(ContentIndex))]
[JsonSerializable(typeof(StoreDocument))]
internal sealed partial class SnapshotJson : JsonSerializerContext
{
	public static T? TryDeserialize<T>(ReadOnlySpan<byte> json)
		where T : class
	{
		try
		{
			return (T?)JsonSerializer.Deserialize(json, typeof(T), Default);
		}
		catch (JsonException)
		{
			return null;
		}
	}

	public static byte[] Serialize<T>(T value)
	{
		return JsonSerializer.SerializeToUtf8Bytes(value, typeof(T), Default);
	}
}
