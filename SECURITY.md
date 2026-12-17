# Security Policy

## Supported versions

Security fixes are made for the latest release. Reproduce an issue against it before reporting when
practical.

## Reporting a vulnerability

Do not report vulnerabilities through public GitHub issues, discussions, Discord or other public channels.

Use GitHub's private vulnerability reporting for this repository instead:

https://github.com/Macro-Deck-App/SecureSnapshot.NET/security/advisories/new

Please include enough to reproduce and assess the issue:

- the affected version or commit
- reproduction steps or a proof of concept, ideally a backup file or store that shows it
- what an attacker needs: the storage, a key, a backup they hand to someone, access to the machine
- the expected impact

[docs/threat-model.md](docs/threat-model.md) lists what the library is and is not meant to protect against.
A report that something listed there as not prevented can be done is still welcome if it shows a worse
consequence than described.

Issues in Macro Deck itself go to Macro Deck's own security policy, unless the cause is in this library.

Please allow reasonable time to investigate and release a fix before disclosing the issue publicly.
