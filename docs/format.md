# On-disk format

This is the format SecureSnapshot.NET reads and writes. The application chooses a few constants of it (see
[Formats](#formats)). The fixtures in `tests/SecureSnapshot.Tests/Fixtures` were written by an earlier version
and have to stay readable.

Notation: `||` is concatenation, `HKDF(ikm, salt, info, L)` is HKDF-SHA256 (RFC 5869) with output length `L`
bytes (an empty salt means no salt), `AES-GCM` is AES-256-GCM with a 12-byte nonce and a 16-byte tag. Labels
are ASCII. JSON documents are UTF-8, use camelCase property names and are read case-insensitively.

## Formats

The labels, the stream magic, the prefix of exported keys and the snapshot file extension belong to a format
the application picks once. Data written under one format is readable only under the same format. Every
label below is written with the format's `<name>`, the magic as `<magic>` and the key prefix as
`<key prefix>`.

| | Allowed | Default |
| --- | --- | --- |
| `<name>` | 4 to 16 ASCII letters and digits, starting with a letter | none |
| `<magic>` | 4 ASCII letters and digits | first 4 characters of `<name>`, upper case |
| `<key prefix>` | 1 to 20 upper case ASCII letters and digits | `<name>` in upper case, then `1` |
| Snapshot extension | a dot, then ASCII letters, digits, `-` or `_` | none |
| Separate entry | a path and the name of an index property | none |

The name is case-sensitive in the labels. Every label is `<name>.` followed by a fixed suffix that differs per
purpose, and the name has no dot, so two labels of one format never coincide.

A format can name one **separate entry**. The entry with that path is recorded in its own property of the
[content index](#content-index) and not in `entries`, and an [archive](#archive) stores it under its path and not
below `files/`. The path cannot be `manifest.json`, `content.json` or start with `files/`, and the property cannot
be `entries` or `skipped`.

## Recovery key

A recovery key is 32 random bytes from the operating system's CSPRNG.

- **Key id:** `hex(HKDF(key, empty, "<name>.Backup.v1.keyid", 16))`, 32 lowercase hex characters. It is
  stored in plaintext in manifests so a reader can tell which key a backup needs before trying one.
- **Checksum:** `HKDF(key, empty, "<name>.Backup.v1.checksum", 2)`. It catches typing errors only.
- **Text form:** `<key prefix>-` followed by the 34 bytes `key || checksum` in base32 with the alphabet
  `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, most significant bit first, the last 2 bits padded with zeros. That is
  55 characters, written in groups of five separated by `-`. A reader ignores case, whitespace, `-` and the
  prefix, reads `O` as `0` and `I` and `L` as `1`, and refuses padding bits that are not zero. The prefix is
  compared after the same mapping, so a name containing `O`, `I` or `L` still matches.

## Encrypted stream

Every encrypted payload and object is one encrypted stream: an 89-byte header followed by segments. The
construction follows Tink's AES-GCM-HKDF-STREAMING segment nonce layout, with a random data key per stream
that is wrapped under a key derived from the caller's key.

| Offset | Bytes | Field |
| --- | --- | --- |
| 0 | 4 | `<magic>` |
| 4 | 1 | Version, `1` |
| 5 | 16 | Salt |
| 21 | 12 | Wrap nonce |
| 33 | 32 | Wrapped data key |
| 65 | 16 | Wrap tag |
| 81 | 7 | Nonce prefix |
| 88 | 1 | Segment size as log2, 16 to 24, written as 20 |

Writing a stream under `key` with associated data `ad`:

1. Pick a random 16-byte salt, a random 12-byte wrap nonce, a random 32-byte data key and a random 7-byte
   nonce prefix.
2. `kek = HKDF(key, salt, "<name>.Backup.v1.kek", 32)`.
3. Wrapped data key and wrap tag are `AES-GCM(kek, wrap nonce, data key, ad)`. The associated data of the
   stream is bound here and only here.
4. The plaintext is split into segments of `2^log2` bytes. Every segment but the last is full. The last holds
   the rest and may be empty. Segment `i` (counting from 0) is `AES-GCM(data key, nonce, plaintext, header)`
   with `nonce = prefix (7) || BE32(i) || final (1)`, where `final` is 1 for the last segment and 0 for every
   other. The whole 89-byte header is the associated data of every segment. A segment is its ciphertext
   followed by its tag.

A reader refuses any other version or segment size, refuses a stream without a final segment, a stream with
data after the final segment, and any segment that fails authentication. Most cuts make the last segment
fail authentication and are reported as damage. A stream that ends with fewer bytes than a tag after the last
full segment is reported as truncated. A wrap that does not open means the key or the associated data is
wrong.

A 32-bit counter allows 2^32 segments, so one stream holds at most 4 PiB at the default segment size. The
writer refuses to go past that rather than reuse a nonce.

## Container

Archives and snapshot files share one container: a ZIP file with exactly these entries, in this order.

- `manifest.json`: the manifest, in plaintext.
- `payload.enc`: an encrypted stream, stored without ZIP compression, whose associated data is the exact
  bytes of `manifest.json`.

A reader opens the manifest without any key, bounded to 256 KiB and to at most 8 ZIP entries. Because the
manifest bytes are the associated data of the key wrap, any change to them makes the payload fail to open.

### Manifest

```json
{
  "formatVersion": 1,
  "backupId": "…",
  "createdAt": "2026-03-01T12:00:00+00:00",
  "recoveryKeyId": "…",
  "encryption": { "version": 1, "cipher": "AES-256-GCM-STREAM", "kdf": "HKDF-SHA256" }
}
```

Other top-level properties are the application's own and are kept as they are. They are plaintext.

A reader refuses a `formatVersion` other than 1 and an `encryption` block other than the one above, before
using any key. It compares `recoveryKeyId` with the id of the key it was given and reports a different key
without attempting to decrypt. When the ids match and the wrap still does not open, the container was
changed, and that is reported as damage.

### Content index

The content index lists what a backup holds.

```json
{
  "entries": [
    { "path": "profiles/main.json", "size": 24, "sha256": "…", "contentId": null, "storedLength": null }
  ],
  "skipped": [ { "path": "plugins/locked.dll", "reason": "unreadable" } ]
}
```

Archive entries carry `sha256`, the hex SHA-256 of the content. Store entries carry `contentId` and
`storedLength` instead. The separate entry of the format, when the backup has it, is an object like the ones in
`entries` in the property the format names. Any other property on the index and on entries is the application's
and is kept.

Every path is checked before anything is read: it must be relative, use `/`, contain no empty, `.` or `..`
segment, no backslash, no NUL and no drive. The check is the same on every system, so a name with a `:` opens
on Windows too, where it can only be restored under another name. Paths must be unique, the separate entry
included, and no path may be a folder of another one. Sizes must not be negative or exceed the entry limit. An
index that breaks any of this is refused as a whole.

## Archive

An archive is a container whose payload, encrypted under the recovery key, is a ZIP file with:

- `manifest.json`: a copy of the manifest,
- `files/<path>`: one entry per index entry, except the separate entry, which is stored under its path alone,
- `content.json`: the content index, written last.

A reader decrypts and authenticates the whole payload before it reads any of it, and checks each entry's
SHA-256 and size as it is read.

## Snapshot store

A store holds incremental snapshots for one recovery key. Its layout under the store prefix (`store/`):

```
store/<storeId>/store.json
store/<storeId>/store.json.bak
store/<storeId>/objects/<contentId>
store/<storeId>/snapshots/<yyyyMMddTHHmmssZ>-<backupId>.<extension>
```

`storeId` and `backupId` are GUIDs as 32 lowercase hex characters. The snapshot extension is the format's.
Readers recognize snapshots by the extension and do not parse the rest of the name.

### Store document

`store.json` holds the store key, 32 random bytes, wrapped under the recovery key. `store.json.bak` is an
identical copy written first, so an interrupted write never leaves a store without a readable wrap.

```json
{
  "version": 1,
  "storeId": "7f0c2a7e-52f4-4c0e-9a52-0f6d3f1f5b11",
  "recoveryKeyId": "…",
  "createdAt": "…",
  "salt": "<base64, 16 bytes>",
  "nonce": "<base64, 12 bytes>",
  "ciphertext": "<base64, 32 bytes>",
  "tag": "<base64, 16 bytes>"
}
```

`ciphertext || tag = AES-GCM(HKDF(recovery key, salt, "<name>.BackupStore.v1.wrap", 32), nonce, store key,
ad)` with `ad = "<version>:<storeId as 32 hex>:<recoveryKeyId>"`. The associated data binds the wrap to its
store and to the key id it names. A document whose `storeId` does not match its folder is ignored.

A recovery key has one store. A key that no store opens starts a new store. The store key of an older store
is never wrapped under a new recovery key.

### Store keys

From the store key:

- content id key `HKDF(store key, empty, "<name>.BackupStore.v1.content-id", 32)`,
- object key `HKDF(store key, empty, "<name>.BackupStore.v1.object", 32)`,
- snapshot key `HKDF(store key, empty, "<name>.BackupStore.v1.snapshot", 32)`.

### Objects

The content id of a piece of content is `hex(HMAC-SHA256(content id key, content))`, 64 lowercase hex
characters. An object is an encrypted stream under the object key with the constant associated data
`<name>.BackupStore.v1.object`. Its plaintext is one marker byte, `0` for raw or `1` for Deflate
(RFC 1951), followed by the content in that encoding. Every object has its own random data key.

The associated data does not name the content id, so the encryption alone does not stop one object of a
store from being served in place of another. The reader catches that by recomputing the content id over what
it decrypted and comparing it, together with the length, against the index once the recorded length has
been read.

### Snapshot file

A snapshot file is a container whose payload is encrypted under the snapshot key and is a ZIP file holding
only `content.json`. Store entries record `contentId` and `storedLength`, the length the object had when the
snapshot was made. A content id that is not 64 lowercase hex characters is refused, because it names a
storage object. An index that gives one content id two sizes is refused as damaged.

### Writing a snapshot

1. Open the store of the recovery key, or create one.
2. Read the indexes of the store's snapshots. Content counts as already stored only when an object exists
   with a length some readable snapshot recorded for it. Anything else in the store may be the leftover of an
   interrupted run and is written again.
3. For each new content: encrypt it to a local file, flush it to disk, then hand it to the storage, which
   makes it visible only when complete.
4. Read every new object back and authenticate it.
5. Write the snapshot file, the same way. Only now does the snapshot exist.

A failure before the last step leaves no snapshot and only unreferenced objects behind.

### Garbage collection

Only what is proven unusable or unreferenced is deleted:

- a snapshot file without a readable manifest, since it can never be opened. That is decided on a complete copy:
  a read that returns fewer bytes than the storage lists is an error and deletes nothing,
- a store without any snapshot, with its objects and documents. Other files in its folder stay,
- an object that no snapshot of the store refers to, but only when every snapshot of that store was
  decrypted. While one cannot be decrypted, what it refers to is unknown and nothing is deleted.

In a container with no more ZIP entries than allowed, a manifest that is a JSON object or larger than its limit counts
as one, even if this version cannot read it: a newer version may have written it, so its snapshot stays. It is
reported as unsupported when its `formatVersion` or the `version` of its `encryption` is another number than 1. A file
in `snapshots/` with another extension belongs to another format when it has a manifest or is named like a snapshot,
and its store stays as it is. So does an object whose `contentId` is in a property of an index that the format does
not name, as a separate entry would be.

### Verification

Verifying a snapshot reads every object it refers to and authenticates it. A snapshot whose index would be refused
when opening it is reported as unreadable, one over the limits is an error. An object that is missing is
reported. One that fails authentication is read a second time, and if it fails again it is reported and
deleted, so the next snapshot stores the content again instead of trusting a damaged object. Other snapshots
that refer to it are reported as affected. A storage that cannot be read, or returns less than it lists, deletes
and reports nothing.

## Limits

Readers bound everything they read, because a backup opened with someone else's key is untrusted input. The
defaults:

| Limit | Default |
| --- | --- |
| Entries in an index | 200,000 |
| One entry | 2 GiB |
| Archive payload, and the plaintext it decrypts to | 32 GiB |
| Content of one snapshot in a store | none, set by the application |
| Content index | 64 MiB |
| JSON values in an index | 3,000,000 |
| Manifest | 256 KiB |
| Manifests in one listing of a storage | 32 MiB |
| Store document | 64 KiB |

The values of an index and the entries of a ZIP file are counted on the raw bytes before anything is built from
them, and what a ZIP file declares about itself is not used for that. A payload may hold as many files as an index
may list, a snapshot file only its index.

A writer with the same limits refuses what a reader would refuse. It also refuses a manifest or index that would
read back with other values than it was written with, for example because an application's own property has the
name of one above. An archive that was not finished has no final segment in its payload and fails
authentication.

## Versions

A new version of any part of the format is added beside the existing one. A reader never falls back to a
weaker version than the data names, and refuses a version it does not know instead of guessing.
