# Threat model

This describes what SecureSnapshot.NET protects, against whom, and where that stops. It describes the code
as it is. The library has not been independently audited or formally verified.

## What is protected

- The content of backed-up files.
- The paths, sizes and hashes of the files, which are in the encrypted index.
- The integrity of a backup: any change to a payload, a snapshot index, an object or a manifest is detected
  when the backup is opened or verified.

The recovery key is the root of all of it. Whoever has it can read and write every backup made with it.

## Who is considered

**The storage.** A local folder, a network share or a cloud provider. It is trusted with availability and
nothing else. It only ever receives encrypted objects and snapshot files and never a key. It can read
everything it stores, change it, delete it, withhold it, return an older copy or invent new files.

**Someone who gives you a backup.** A backup made with a key you were handed, or a store you were given, is
input written by whoever held that key. The library treats it as hostile: every path, size, count and length
is checked before anything is written to disk.

**The application.** It is trusted. It decides what goes into a backup, holds the recovery key, and runs
the library with the user's permissions.

**Someone on the same machine.** Out of scope beyond what the operating system's permissions already give.
See [Local machine](#local-machine).

## Against the storage

### Detected

- Changed bytes anywhere in an encrypted stream: AES-GCM authenticates every segment, and the segment
  counter and final flag in the nonce make reordered, repeated, dropped or appended segments fail.
- A cut-off stream: the last segment carries a final flag, so a stream that stops early fails instead of
  decrypting to less data.
- A changed manifest: its exact bytes are the associated data of the key wrap.
- A snapshot moved into another store, or a store document moved to another store: each is bound to its
  store by its key or by associated data.
- One object served in place of another of the same store: the objects share a key and associated data, so
  this passes decryption, but the content id is recomputed over the decrypted content and compared with the
  index once the recorded length has been read. See [Limitations](#limitations) for what that means for a
  caller reading the stream.
- Version downgrades: format, encryption and store document versions are checked or authenticated, and only
  one version of each exists today. A reader refuses versions it does not know.

### Not prevented

- **Deletion and withholding.** The storage can delete backups or refuse to serve them. Keep copies in more
  than one place if that matters.
- **Rollback.** The storage can return an older snapshot or an older object set, or drop the newest
  snapshots. Each snapshot is authentic on its own. Nothing ties snapshots into a sequence, so the library
  cannot tell that a newer one existed.
- **Blocking garbage collection or a listing.** A snapshot file that cannot be decrypted, or one of another format,
  keeps garbage collection from deleting objects, and too many manifests make a listing fail instead of using up the
  memory.
- **Influence on retention.** Manifests are read without a key when snapshots are listed, so the storage can
  change `createdAt` and with it which snapshots retention keeps. It could delete them directly as well.

### What the storage learns

Encryption hides content and paths, not the shape of the data:

- the number of objects and the size of each, which is close to the size of the file after compression,
- which objects a new snapshot writes, and when, so it can see roughly how much changed and when backups run,
- that two snapshots of one store share content, because shared content is stored once,
- the number of stores, and that all backups in one store, and all archives with the same `recoveryKeyId`,
  belong to the same key,
- the plaintext manifest: backup id, creation time, key id, and every field the application adds to it.
  An application must not put anything into the manifest it would not show the storage.

Content ids are keyed with a per-store key, so equal content in two stores has different ids, and an id
reveals nothing about the content to someone without the key.

## Against hostile backups

A backup opened with a key someone else held is read like any other input:

- Paths are relative, use `/`, have no `.` or `..` segment, no drive, no backslash and no NUL. They must be
  unique. One bad entry refuses the whole backup before anything is written.
- A path that passes can still hold a name the system gives another meaning, above all a `:` on Windows, which
  addresses an alternate data stream. Extraction refuses it before the first file is written. An application that
  writes entries itself must build the file path with `SafePaths.ResolveInside`, which refuses it too.
- Counts, entry sizes, the index size and the archive size are bounded before memory is used for them (see the
  limits in [format.md](format.md#limits)). Every content stream is checked against its recorded size and hash and fails
  as soon as it is longer.
- A content id in a snapshot must be a content id, so it cannot address another storage path.
- Extraction writes only into an empty or new directory and creates every file, so it never overwrites a
  file and never follows a symbolic link someone placed there in advance. A name the file system would change, like
  one ending in a dot on Windows, is refused before the first file is written. Names the application chooses
  instead are checked the same way.
- `LocalStorageProvider` does not follow links below its root, so a store folder from someone else cannot point
  garbage collection at other files. Another process that swaps a folder for a link in between is not covered.
  A link placed in a store makes the operations on that storage fail until it is removed.

The content of a snapshot has no default limit. The size of the store says nothing about it, because many entries can
share one small object. Extraction stops before the first file when the volume has less space than the snapshot
claims, but it can still fill the volume up to that point. Set `SnapshotLimits.MaxSnapshotBytes` or check
`ContentBytes` before extracting a snapshot of a store you were given.

What is not prevented: a hostile archive can make the reader decrypt up to 32 GiB to a temporary file before
it is rejected, and a hostile backup can hold content that is harmful to the application. The library checks
that a backup is well-formed and authentic for its key, not that its content is safe to use.

## Cryptography

- AES-256-GCM for all encryption, HKDF-SHA256 for key derivation, HMAC-SHA256 for content ids, all from the
  .NET cryptography APIs, which use the operating system's implementations. No primitive is implemented in
  the library.
- Every stream has its own random 256-bit data key, so nonces never repeat across streams. Within a stream
  the nonce is a random 56-bit prefix with a 32-bit counter and a final flag, and the writer stops before the
  counter would wrap.
- Each wrap uses a key derived with its own random 128-bit salt and a random 96-bit nonce.
- Keys are separated by HKDF labels: stream key encryption, key id, checksum, store key wrap, content ids,
  objects and snapshots each have their own. The labels of a format all derive from its name, so they stay
  distinct whatever name an application picks. The name is not a secret: it separates formats, the recovery
  key protects the data.
- The recovery key is 256 bits of CSPRNG output, so it cannot be guessed. The 16-bit checksum in its text
  form only catches typing errors and is not a security mechanism.

### Quantum computers

The library uses only symmetric cryptography with 256-bit keys: AES-256-GCM, HKDF-SHA256 and HMAC-SHA256. It has no
key exchange, no signature and no other public-key operation. That matters because Shor's algorithm breaks RSA and
elliptic curves, and data recorded today could be decrypted with it later. Here nothing recorded depends on them.

What remains is Grover's search, which takes about 2^128 steps against a 256-bit key. AES-256 is the reference for
category 5, the strongest level NIST defines for post-quantum security. There is no ML-KEM or ML-DSA in the library
because there is no key exchange or signature to replace.

This covers the backups themselves. How the recovery key gets from one device to another, and the connection to a
remote storage, are up to the application and the storage provider. A key sent over a connection that a quantum
computer can break is not protected by any of this.

A test fails when the library starts to use any other type of the .NET cryptography APIs, so an addition cannot
change this section unnoticed.

## Key rotation

A new recovery key gets a new store. Older snapshots stay in their store and still need the key they were
made with. Nothing is re-encrypted, so after a rotation the content is stored again under the new store,
and deleting the old key makes the old snapshots unreadable for good.

## Interrupted operations and concurrency

- An object or snapshot file is written to a staging file, flushed to disk and renamed into place, so a
  listed file is complete. A remote provider must give the same guarantee: an object becomes visible only
  when it is complete.
- Directory entries are not flushed after a rename. Whether a rename survives a power cut depends on the
  file system.
- A snapshot exists only once its file is written, which happens last. Objects left by an interrupted run are
  never trusted by a later snapshot and are removed by garbage collection.
- Garbage collection deletes nothing while any snapshot of a store cannot be decrypted.
- One `SnapshotStore` runs its operations one at a time. Two instances or two processes on the same storage
  are not coordinated: garbage collection in one can delete objects a snapshot in the other is about to
  refer to. The application must make sure only one of them works on a storage at a time.

## Local machine

- Keys are held in managed memory and zeroed when the library is done with them. The runtime may have copied
  them, and an exported key is a .NET string that cannot be zeroed at all.
- Opening an archive decrypts its payload into a temporary file in the work directory the caller names. It
  holds plaintext until the content is disposed and is deleted on close, but not if the process dies. On Linux and
  macOS only the user who runs the process can read it.
- A container read from a stream that cannot seek is copied to the system's temporary directory first. That copy is
  still encrypted.
- Extracted files are plaintext on disk, with the permissions of the process.
- Where the recovery key is kept is the application's decision, for example the operating system's credential
  store. The library does not store it.

## Limitations

- **Unverified bytes before the end of an entry.** Archive entries and store objects are authenticated as
  coming from the key holder as they are read, but whether they are the content the index names is known only
  once the recorded length has been read. A caller must not act on an entry before its stream ended without an
  exception. `ExtractAsync` writes to new files and leaves them in place if a later check fails, so extract into
  a staging directory and use it only when extraction succeeded.
- **No rollback or freshness protection,** see above.
- **Metadata,** see above.
- **No audit.** Neither the construction nor the library has had an independent security review.
