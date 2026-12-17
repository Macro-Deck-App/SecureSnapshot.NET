# SecureSnapshot.NET

An embeddable .NET library for encrypted backups of an application's data. It writes single-file encrypted
archives and incremental, deduplicated snapshots into a store on any storage, and reads them back with
integrity checks on everything.

It is the backup engine of [Macro Deck](https://github.com/Macro-Deck-App/Macro-Deck), taken out of it so
other applications can use it. It reads backups Macro Deck has written.

Currently it is an alpha. The on-disk format is stable. The API may still change before 1.0.

## What it does

- **Archives.** One file holding a complete backup, encrypted under a recovery key. Good for an export the
  user moves somewhere by hand.
- **Snapshot stores.** Incremental backups on a storage you plug in. A file is stored once per store, however
  many snapshots contain it, so a new snapshot costs about as much space as what changed.
- **Recovery keys.** 256-bit random keys, a short id that tells which key a backup needs, and a text form the
  user can write down and type back in.
- **Verification, retention and garbage collection.** Check that a snapshot can still be restored, keep the
  latest snapshots, and remove content nothing refers to anymore.
- **Storage providers.** A local folder is built in. Anything else (a network share, a cloud bucket)
  implements `IStorageProvider`, and only ever sees encrypted data.

It does not schedule backups, decide what to back up, keep the recovery key or restore an application's
state. Those stay with the application.

## How incremental snapshots work

Each recovery key has its own store, with a random store key wrapped under the recovery key. When a snapshot
is made, every file is hashed with a key derived from the store key. Content the store already holds is not
written again. New content is encrypted into an object named by that keyed hash. The snapshot itself is a
small encrypted index that records, for every path, which object holds its content.

New objects are written and read back first. The snapshot file is written last. A snapshot that stops
halfway leaves no snapshot behind, and the objects it already wrote are never trusted by a later one.
Garbage collection removes objects only when every snapshot of the store could be read, so it never removes
something a damaged snapshot might still need.

## Cryptography

AES-256-GCM in a segmented streaming construction for all data, HKDF-SHA256 for key derivation and
separation, HMAC-SHA256 for content ids. Every stream gets its own random data key. Everything uses the .NET
cryptography APIs. The library implements no primitive itself. The full construction is in
[docs/format.md](docs/format.md).

## Usage

The package is not published yet. Reference the project, or build the package with `dotnet pack`.

```csharp
using SecureSnapshot;
using SecureSnapshot.Storage;
using SecureSnapshot.Store;

// The application's format, fixed for good: its name goes into every key derivation.
var format = SnapshotFormat.Create("MyApp", ".snapshot");

// Once: create a key and show its text form to the user. Keep the key in a credential store.
using var key = RecoveryKey.Generate(format);
Console.WriteLine(key.Export());

using var store = new SnapshotStore(new LocalStorageProvider(@"D:\Backups"), format, @"D:\Backups.work");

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
var latest = (await store.ListSnapshotsAsync()).MaxBy(snapshot => snapshot.Manifest?.CreatedAt);
await using (var content = await store.OpenSnapshotAsync(latest!.StorageId, key))
{
    await content.ExtractAsync(restoreDirectory);
}

// Housekeeping.
await store.ApplyRetentionAsync(10);
await store.CollectGarbageAsync(key);
```

`BackupArchive` writes and opens single-file archives with the same sources and the same `BackupContent` to
read from. A key the user types back in is read with `RecoveryKey.TryParse`, given the same format. Failures that come from the data
are a `SecureSnapshotException` whose `Error` says what happened: a wrong key, damaged or truncated data, an
unsupported version, content over a limit, or an unsafe path.

The manifest is stored in plaintext so a backup can be listed without its key. Put the application's own
fields there only if the storage may see them. Fields added to the index or to entries are encrypted.

## Security model and limitations

The storage is trusted with availability only. It can't read the backups or change them without that being
detected, but it can delete them, withhold them or hand back an older snapshot, and it sees the number and
size of objects and when they are written. Backups made with someone else's key are checked like any other
input before anything is written to disk. Content read from an entry is verified once the stream reaches its
recorded length, so don't act on an entry before reading it to the end.

Read [docs/threat-model.md](docs/threat-model.md) before relying on it. The library has not been
independently audited.

## Compatibility with Macro Deck

The format is the one Macro Deck 3 uses. Macro Deck's own labels, key prefix and snapshot extension are
`SnapshotFormat.MacroDeck`, which reads and writes Macro Deck's backups byte for byte. Other applications
create their own format, which keeps their backups and keys apart from Macro Deck's
([docs/format.md](docs/format.md#formats)). Archives and stores written by Macro Deck are read by the tests, and the library's output
was read back by Macro Deck's own code when the fixtures were made.

## Security issues

See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
