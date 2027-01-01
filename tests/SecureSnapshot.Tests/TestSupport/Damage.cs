namespace SecureSnapshot.Tests.TestSupport;

internal static class Damage
{
	// Every way one byte can go wrong that matters to a parser: a single bit, all bits, zeroed, and a cut.
	public static IEnumerable<(byte[] Bytes, string Description)> Of(byte[] original)
	{
		for (var i = 0; i < original.Length; i++)
		{
			foreach (var mask in (byte[])[0x01, 0x80, 0xff, original[i]])
			{
				if (mask == 0)
				{
					continue;
				}

				var changed = (byte[])original.Clone();
				changed[i] ^= mask;
				yield return (changed, $"byte {i} changed by {mask:x2}");
			}

			yield return (original[..i], $"cut to {i} bytes");
		}

		yield return ([.. original, 0], "one byte appended");
		yield return ([0, .. original], "one byte prepended");
		yield return (new byte[original.Length], "all zero");
	}
}
