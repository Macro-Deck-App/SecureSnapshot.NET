using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;

namespace SecureSnapshot.Tests.Cryptography;

public class PrimitivesTests
{
	// docs/threat-model.md says the library is symmetric only, which is what its quantum resistance rests on.
	// A type that is missing here belongs in that section first.
	private static readonly string[] _allowed =
	[
		"AesGcm",
		"AuthenticationTagMismatchException",
		"CryptographicException",
		"CryptographicOperations",
		"HashAlgorithmName",
		"HKDF",
		"IncrementalHash",
		"RandomNumberGenerator"
	];

	[Test]
	public void The_library_uses_only_symmetric_cryptography()
	{
		using var assembly = new PEReader(File.OpenRead(typeof(SnapshotFormat).Assembly.Location));
		var metadata = assembly.GetMetadataReader();

		var used = metadata.TypeReferences
			.Select(metadata.GetTypeReference)
			.Where(type => metadata.GetString(type.Namespace)
				.StartsWith("System.Security.Cryptography", StringComparison.Ordinal))
			.Select(type => metadata.GetString(type.Name))
			.ToList();

		Assert.Multiple(() =>
		{
			Assert.That(used, Does.Contain("AesGcm"));
			Assert.That(used, Is.SubsetOf(_allowed));
		});
	}
}
