using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using SecureSnapshot.Storage;
using SecureSnapshot.Store;

namespace SecureSnapshot.Tests.TestSupport;

internal enum CrashMoment
{
	Before,
	Midway,
	After
}

// Runs one operation in a process of its own that kills itself at a chosen change to the storage, so no
// finally block, no disposal and no buffered write of the library gets to run any more.
internal static class CrashProcess
{
	public const string Snapshot = "snapshot";
	public const string Collect = "collect";

	// True when the process was killed, false when the operation ended before it got to that change.
	public static async Task<bool> Run(string root, RecoveryKey key, string operation, int change, CrashMoment moment)
	{
		var dotnet = Path.GetFullPath(Path.Combine(RuntimeEnvironment.GetRuntimeDirectory(),
			"../../..",
			OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet"));
		var start = new ProcessStartInfo(dotnet) { RedirectStandardError = true, RedirectStandardOutput = true };
		foreach (var argument in (string[])
			[typeof(CrashProcess).Assembly.Location, root, key.Export(), operation, $"{change}", $"{moment}"])
		{
			start.ArgumentList.Add(argument);
		}

		using var process = Process.Start(start)!;
		var error = process.StandardError.ReadToEndAsync();
		var output = await process.StandardOutput.ReadToEndAsync();
		await process.WaitForExitAsync();

		Assert.That(output.Trim(),
			Is.EqualTo(process.ExitCode == 0 ? "completed" : "killing"),
			$"exit code {process.ExitCode}: {await error}");

		return process.ExitCode != 0;
	}

	public static async Task Main(string[] args)
	{
		if (!RecoveryKey.TryParse(Formats.App, args[1], out var key, out _))
		{
			throw new ArgumentException("The key does not parse.", nameof(args));
		}

		var storage = new KillingStorage(new LocalStorageProvider(Path.Combine(args[0], "storage")),
			int.Parse(args[3], CultureInfo.InvariantCulture),
			Enum.Parse<CrashMoment>(args[4]));
		using var store = new SnapshotStore(storage, Formats.App, Path.Combine(args[0], "work"));

		if (args[2] == Collect)
		{
			await store.CollectGarbageAsync(key);
		}
		else
		{
			var request = new SnapshotRequest
			{
				Manifest = new BackupManifest(),
				Files = [Sources.Of("a.txt", "shared"), Sources.Of("b.txt", "new b"), Sources.Of("c.png", "new c")]
			};
			await using var draft = await store.PrepareSnapshotAsync(request, key!);
			await draft.CommitAsync();
		}

		Console.WriteLine("completed");
	}

	private static void Kill()
	{
		Console.WriteLine("killing");
		Console.Out.Flush();
		Process.GetCurrentProcess().Kill();
		Thread.Sleep(Timeout.Infinite);
	}

	private sealed class KillingStorage(IStorageProvider inner, int change, CrashMoment moment) : IStorageProvider
	{
		private int _changes;

		public IAsyncEnumerable<StorageObject> ListAsync(string prefix, CancellationToken cancellationToken = default)
		{
			return inner.ListAsync(prefix, cancellationToken);
		}

		public IAsyncEnumerable<string> ListPrefixesAsync(
			string prefix,
			CancellationToken cancellationToken = default)
		{
			return inner.ListPrefixesAsync(prefix, cancellationToken);
		}

		public Task<Stream?> OpenReadAsync(string storageId, CancellationToken cancellationToken = default)
		{
			return inner.OpenReadAsync(storageId, cancellationToken);
		}

		public async Task<StorageObject> WriteAsync(
			StorageWriteRequest request,
			CancellationToken cancellationToken = default)
		{
			var isChosen = _changes++ == change;
			KillWhen(isChosen && moment == CrashMoment.Before);
			if (isChosen && moment == CrashMoment.Midway)
			{
				var whole = request;
				request = new StorageWriteRequest(whole.StorageId,
					whole.ExpectedLength,
					(destination, token) => WriteHalf(whole, destination, token));
			}

			var stored = await inner.WriteAsync(request, cancellationToken);
			KillWhen(isChosen);

			return stored;
		}

		public async Task DeleteAsync(string storageId, CancellationToken cancellationToken = default)
		{
			var isChosen = _changes++ == change;
			KillWhen(isChosen && moment == CrashMoment.Before);
			await inner.DeleteAsync(storageId, cancellationToken);
			KillWhen(isChosen);
		}

		private static void KillWhen(bool condition)
		{
			if (condition)
			{
				Kill();
			}
		}

		private static async Task WriteHalf(
			StorageWriteRequest request,
			Stream destination,
			CancellationToken cancellationToken)
		{
			using var content = new MemoryStream();
			await request.WriteContent(content, cancellationToken);
			await destination.WriteAsync(content.ToArray().AsMemory(0, (int)content.Length / 2), cancellationToken);
			await destination.FlushAsync(cancellationToken);
			Kill();
		}
	}
}
