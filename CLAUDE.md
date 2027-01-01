# Claude Code guidance

SecureSnapshot.NET is an embeddable .NET library for encrypted, incremental and deduplicated snapshot
backups. It is standalone: nothing in the code, the tests or the documentation refers to an application that
uses it, and whatever such an application needs differently is passed in through the public API.

## Workflow

Branch before working. Prefix `feature/`, `fix/`, `refactor/`, `chore/`, `docs/`, `ci/` plus a short
kebab-case description and the issue number when one exists. Commit subjects are short imperative
sentences of at most 50 characters, without a body, a trailing period or backticks.

## Releases

Merge `main` into `production` through a pull request and tag the result, for example `v0.1.0-alpha.1`.
[release.yml](.github/workflows/release.yml) takes the version from the tag and publishes it to nuget.org,
then copies it to GitHub Packages.
A published version can never be replaced, so never create a release tag without being asked.

## Compatibility commitments

Two surfaces are commitments, and a fix that needs to break either stops and asks first:

- **The on-disk format** in [docs/format.md](docs/format.md): archives, store documents, objects,
  snapshots and the recovery key encoding. Data written by any released version must stay readable, and so
  must data with the constants of any valid `SnapshotFormatOptions`. A new format version is added beside the
  old one, never in place of it, and a reader never falls back to a weaker version than the data names.
- **The public API** of the `SecureSnapshot` package, source and binary, once 1.0 is released. Until then
  a breaking change is allowed but called out in the release notes.

When the format code changes, the compatibility fixtures under `tests/SecureSnapshot.Tests/Fixtures/`
must keep passing unchanged. Never regenerate them to make a test pass.

## Security

This is cryptographic code. Use the .NET cryptography APIs (`AesGcm`, `HKDF`, `IncrementalHash`,
`RandomNumberGenerator`, `CryptographicOperations`); never implement a primitive. Every key, nonce,
associated-data string and domain-separation label is part of the format. Changing one is a format change.

Never add a production API that accepts a caller-chosen nonce, salt or data key, not even for tests.
Deterministic test vectors are built in the tests with the framework primitives directly.

Security claims in the documentation describe what the code does, never more. The library has not been
audited and makes no claim of it.

## Dependencies

The library has no package dependencies beyond the .NET base class library, and it should stay that way.
Never install or add a third-party package just because it looks useful or because a name was suggested
or generated during implementation: hallucinated and typosquatted names are an active supply-chain
attack on coding agents. A new dependency in any ecosystem needs a reason the platform cannot cover, a
check that the exact name exists on the official registry and is the legitimate package, and the
maintainer's explicit approval before any manifest or lockfile change.

## Testing

Derive expectations from the format specification or the documented contract, never from the current
implementation. When a test and the implementation disagree, go back to the specification instead of
editing either side.

Prefer a few meaningful scenarios to coverage. Do not test private methods, internal call sequences,
trivial accessors, or framework behaviour; mock real external boundaries only (a storage provider that
fails, a stream that ends early).

## C# code style

[`SecureSnapshot.slnx.DotSettings`](SecureSnapshot.slnx.DotSettings) is the C# style, applied in Rider by
"Reformat & Apply Syntax Style". Nothing reformats C# after it is written, so write it the way that
cleanup would leave it:

- Methods, constructors, operators, local functions and default interface methods get a block body,
  one-liners included (`ToString()`, `throw new NotSupportedException();`, `return Task.CompletedTask;`).
  Properties, indexers and lambdas stay expression-bodied; a long one breaks before `=>`.
- `new()` only where the declaration names the type (field, property, explicitly typed local).
  Everywhere else write the type: `return new Foo { ... };`, `Use(new Foo(...))`.
- Positional arguments. Name an argument only where the call cannot compile without it.
- No trailing comma in object, collection, dictionary or anonymous-object initializers, collection
  expressions or enums.
- No redundant parentheses: `a | b << 8`, `State is A or B && ready`.
- No unused `using` directives; keep them sorted.
- Wrap at 120 columns, a tab counting as 4:
  - Binary operators (`&&`, `||`, `??`, `+`) and the `?` and `:` of a conditional start the
    continuation line, never end the previous one.
  - A declaration whose parameters do not fit breaks right after `(` with one parameter per line.
  - A call that does not fit keeps its first argument after `(` and puts each further argument on
    its own line.
  - A method chain that does not fit puts each `.Call()` on its own line.
  - An object or collection initializer that does not fit puts each entry on its own line.
  - A declaration whose initializer does not fit breaks before `=`.
- Naming: private static fields, `static readonly` included, are `_camelCase`; constants are
  `PascalCase` at every access level, interop constants too (`WmQuit`, not `WM_QUIT`); acronyms
  are words (`Aes256Gcm`, `HkdfSha256`); no trailing underscores.
- NUnit: `await Assert.MultipleAsync(async () => ...)`, never `Assert.Multiple` with an async lambda.

## Code comments

Internal implementation code normally carries no comments and no XML documentation. Comment only for
a reason the code cannot express: a security or trust assumption, a compatibility or protocol
constraint, a platform workaround, an ordering or race requirement, deliberately surprising
behaviour, an external constraint.

Such a comment is a `//` line comment of **at most two lines**. No block comments and no JSDoc in
implementation code, in any language: no `/* */`, no `/** */`, no `<!-- -->`. If two lines cannot
carry the reason, the reason is too large for a comment and belongs in `docs/`, and the code
names the section. Two short comments stacked to dodge the limit is the same thing as one long one.

Do not use em dashes or backticks in comments. A colon, a full stop or a plain hyphen carries the
same break, and a bare identifier reads the same as a quoted one.

Public library members are the one exception, because their XML docs are a published contract:
they get concise `///` docs for non-obvious contract semantics, lifecycle, side effects, and failure
behaviour, never a restatement of the signature. Security-relevant behaviour is documented in enough
detail for an independent review.

## Documentation

There are three documents beside the code: [README.md](README.md) for consumers,
[docs/format.md](docs/format.md) for the on-disk format and the cryptographic construction, and
[docs/threat-model.md](docs/threat-model.md). [SECURITY.md](SECURITY.md) says how to report a
vulnerability. Do not add more documentation files without a concrete need, and do not repeat one
document in another: link to it.

The README is also the package page on nuget.org, which drops relative links and HTML: link with full URLs.

Update the format specification in the same change as any format behaviour, and the threat model in
the same change as anything that moves a trust boundary.

## Common commands

```bash
dotnet build SecureSnapshot.slnx -c Release -warnaserror
dotnet test SecureSnapshot.slnx -c Release
```

Formatting is checked by the CI job in [.github/workflows/ci.yml](.github/workflows/ci.yml), which runs
ReSharper's `jb cleanupcode` with the "Reformat & Apply Syntax Style" profile and
`SecureSnapshot.slnx.DotSettings` and fails on any diff.
