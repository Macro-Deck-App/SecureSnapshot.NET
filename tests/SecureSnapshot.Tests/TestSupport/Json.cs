using System.Text.Json;

namespace SecureSnapshot.Tests.TestSupport;

internal static class Json
{
	public static Dictionary<string, JsonElement> Properties(params (string Name, object Value)[] values)
	{
		return values.ToDictionary(value => value.Name,
			value => value.Value as JsonElement? ?? JsonSerializer.SerializeToElement(value.Value));
	}
}
