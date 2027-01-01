# SecureSnapshot.NET

[![NuGet](https://img.shields.io/nuget/v/SecureSnapshot.NET?logo=nuget)](https://www.nuget.org/packages/SecureSnapshot.NET)

A .NET library that lets an application back up its data encrypted. It writes single-file archives and
incremental, deduplicated snapshots, to a local folder or any other storage you plug in. It has no
dependencies besides .NET itself and runs on .NET 10 and 11.

The on-disk format is stable, the API may still change before 1.0.

## What it does

- Archives: one encrypted file with a complete backup, for an export the user moves around by hand
- Snapshot stores: incremental backups. A file is stored once per store, no matter how many snapshots contain
  it, so a new snapshot only needs space for what changed
- Recovery keys: random 256-bit keys with a text form the user can write down and type back in, and an id that
  tells which key a backup needs
- Verification, retention and garbage collection
- Storage providers: a local folder is built in, anything else implements `IStorageProvider` and only sees
  encrypted data

Your application decides when to back up and what, keeps the recovery key, and puts restored files back in
place. Only file contents and paths are backed up. Timestamps, permissions, symbolic links and empty folders
are not.

## Usage

```bash
dotnet add package SecureSnapshot.NET
```

```csharp
using SecureSnapshot;
using SecureSnapshot.Storage;
using SecureSnapshot.Store;

// The application's format, fixed for good: its name goes into every key derivation.
var format = SnapshotFormat.Create("MyApp", ".snapshot");

// Once: create a key and show its text form to the user.
// Keep the key in a credential store.
using var key = RecoveryKey.Generate(format);
Console.WriteLine(key.Export());

var storage = new LocalStorageProvider(@"D:\Backups");
using var store = new SnapshotStore(storage, format, @"D:\Backups.work");

// A snapshot: scan, look at what would be written, then commit.
var request = new SnapshotRequest
{
    Manifest = new BackupManifest(),
    Files = [.. Directory.EnumerateFiles(dataDirectory, "*", SearchOption.AllDirectories)
        .Select(file => SnapshotSource.FromFile(
            Path.GetRelativePath(dataDirectory, file).Replace('\\', '/'),
            file))]
};
await using (var draft = await store.PrepareSnapshotAsync(request, key))
{
    Console.WriteLine($"{draft.NewBytes} new bytes of {draft.ContentBytes}");
    await draft.CommitAsync();
}

// Restore the newest snapshot into an empty directory.
var snapshots = await store.ListSnapshotsAsync();
var latest = snapshots.MaxBy(snapshot => snapshot.Manifest?.CreatedAt);
await using (var content = await store.OpenSnapshotAsync(latest!.StorageId, key))
{
    await content.ExtractAsync(restoreDirectory);
}

// Housekeeping.
await store.ApplyRetentionAsync(10);
await store.CollectGarbageAsync(key);
```

`BackupArchive` writes and opens single-file archives with the same sources and the same `BackupContent` to
read from. `RecoveryKey.TryParse` reads a key the user typed in. When something is wrong with the data, you get a
`SecureSnapshotException` whose `Error` says what: a wrong key, damaged or truncated data, an unsupported
version, content over a limit, or an unsafe path.

A backup made on Linux or macOS can hold names Windows does not allow, such as `log 12:30.txt`. It opens there,
but `ExtractAsync` refuses a colon before it writes anything and fails at a `?` or `*` when it gets to that
entry. Pass a function that gives such entries another name, or null to leave them out:

```csharp
await content.ExtractAsync(
    restoreDirectory,
    null,
    entry => entry.Path.Replace(':', '_').Replace('?', '_'));
```

The manifest is stored in plaintext so a backup can be listed without its key. Only put fields there the
storage may see. Fields you add to the index or to entries are encrypted.

### Existing data

`SnapshotFormat.Create` derives every constant of the format from the name. If your application already has data
in this format with other constants, pass them with `SnapshotFormatOptions`:

```csharp
var format = SnapshotFormat.Create(new SnapshotFormatOptions
{
    Name = "MyApp",
    SnapshotExtension = ".snapshot",
    StreamMagic = "MYAP",
    KeyTextPrefix = "MYAPP1",
    SeparateEntry = new SeparateEntry("data/main.db", "main")
});
```

## How incremental snapshots work

Each recovery key has its own store with a random store key, which is wrapped under the recovery key. Every
file is hashed with a key derived from the store key. New content is encrypted into an object named by that
hash, content the store already has is not written again. The snapshot itself is a small encrypted index that
says which object holds the content of which path.

The objects are written and read back first, the snapshot file comes last. If a backup stops halfway, there is
no snapshot, and a later one does not trust the objects it left behind. Garbage collection only removes objects
when it could read every snapshot of the store.

## Cryptography

AES-256-GCM in segments for all data, HKDF-SHA256 for key derivation and HMAC-SHA256 for content ids. Every
stream gets its own random data key. All of it comes from the .NET cryptography APIs, the library implements no
primitive itself. The [format specification][format] has the full construction.

There is no public-key cryptography in it, which is the part a quantum computer would break. All keys have 256
bits, so the best known quantum attack on them still needs about 2^128 steps. The
[threat model][quantum] says what that covers and what it does not.

## Security model and limitations

The storage can't read the backups, and changes to them are detected. It can still delete them, withhold them or
hand back an older snapshot, and it sees the number and size of objects and when they are written. An entry is
verified once its stream was read to the end, so don't act on its content before that.

Read the [threat model][threats] before relying on it. The library has not been
independently audited.

## Feedback

Bugs and questions go to the [issues](https://github.com/Macro-Deck-App/SecureSnapshot.NET/issues). Please report
security issues privately as described in [SECURITY.md][security].

## License

[MIT](https://github.com/Macro-Deck-App/SecureSnapshot.NET/blob/main/LICENSE)

[format]: https://github.com/Macro-Deck-App/SecureSnapshot.NET/blob/main/docs/format.md
[quantum]: https://github.com/Macro-Deck-App/SecureSnapshot.NET/blob/main/docs/threat-model.md#quantum-computers
[threats]: https://github.com/Macro-Deck-App/SecureSnapshot.NET/blob/main/docs/threat-model.md
[security]: https://github.com/Macro-Deck-App/SecureSnapshot.NET/blob/main/SECURITY.md
