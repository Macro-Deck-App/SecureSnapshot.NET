using System.Text.Json;
using System.Text.Json.Serialization;
using SecureSnapshot.Store;

namespace SecureSnapshot.Internal;

// Part of the format: see docs/format.md for how documents are written and read.
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
	PropertyNameCaseInsensitive = true,
	AllowTrailingCommas = true,
	WriteIndented = true,
	UseStringEnumConverter = true)]
[JsonSerializable(typeof(BackupManifest))]
[JsonSerializable(typeof(ContentIndex))]
[JsonSerializable(typeof(ContentEntry))]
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

	public static T? TryDeserialize<T>(JsonElement element)
		where T : class
	{
		try
		{
			return (T?)element.Deserialize(typeof(T), Default);
		}
		catch (JsonException)
		{
			return null;
		}
	}

	public static JsonElement ToElement<T>(T value)
	{
		return JsonSerializer.SerializeToElement(value, typeof(T), Default);
	}

	public static byte[] Serialize<T>(T value)
	{
		return JsonSerializer.SerializeToUtf8Bytes(value, typeof(T), Default);
	}
}
