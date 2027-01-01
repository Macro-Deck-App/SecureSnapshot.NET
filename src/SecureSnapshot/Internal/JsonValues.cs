using System.Text.Json;

namespace SecureSnapshot.Internal;

internal static class JsonValues
{
	// Counted on the raw text: a few bytes such as {} become an object of many times their size.
	public static bool AreMoreThan(ReadOnlySpan<byte> json, long limit)
	{
		var reader = new Utf8JsonReader(json, new JsonReaderOptions { AllowTrailingCommas = true });
		var values = 0L;

		try
		{
			while (reader.Read())
			{
				if (reader.TokenType is not (JsonTokenType.PropertyName
						or JsonTokenType.EndObject
						or JsonTokenType.EndArray)
					&& ++values > limit)
				{
					return true;
				}
			}
		}
		catch (JsonException)
		{
			return false;
		}

		return false;
	}
}
