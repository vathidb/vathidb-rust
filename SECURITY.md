# Security Policy

## Supported versions

| Version              | Supported |
| -------------------- | --------- |
| `main` (pre-release) | ✅        |
| Anything older       | ❌        |

vathidb is pre-1.0 and **not yet audited**. Do not use it for real secrets.

## Reporting a vulnerability

**Do not open a public issue, PR or discussion for a security problem.**

Report it privately through GitHub:
**Security → Advisories → Report a vulnerability** on this repository, or open
[a private report](https://github.com/vathidb/vathidb-rust/security/advisories/new) directly.
Only the maintainers can see it, and you can talk with them there until it is fixed.

Or email **[security@vathidb.com](mailto:security@vathidb.com)**. We reply from that address and
move the report into a private advisory.

Please include:

- A description of the issue and its impact
- Steps or code to reproduce it
- Affected version or commit
- Any suggested fix

## What happens next

| Step                                  | Target time         |
| ------------------------------------- | ------------------- |
| Acknowledge your report               | 3 business days     |
| Initial assessment and severity       | 7 days              |
| Fix or mitigation for critical issues | 30 days             |
| Public advisory and credit            | After the fix ships |

We follow **coordinated disclosure**: please give us time to fix the issue before you share it publicly.
We will credit you in the advisory unless you ask us not to.

## Safe harbor

We will not take legal action against research done in good faith under this policy: you test only
databases you own or have permission to test, you do not read, change or delete other people's data,
and you report what you find privately and give us time to fix it.

## Scope

In scope: cryptographic misuse, key or plaintext leaks, signature or hash-chain bypasses,
memory-safety bugs, and vulnerable dependencies.

Out of scope: attacks that need an already-compromised machine, weak user passwords,
and issues listed under "6. Stated limitations" and "7. Out of scope" in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Security practices in this project

- Only standardized, reviewed algorithms (see [docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md)); no algorithms of our own. HMAC-SHA256 and HKDF-SHA256 are written from their RFCs and checked against the RFC test vectors; everything else comes from published libraries. Of those, `ml-dsa`, `slh-dsa` and `aes-gcm-siv` have had no independent audit, and vathidb itself has had none
- `unsafe` Rust is forbidden in the library (`#![forbid(unsafe_code)]`)
- Dependencies are listed with a reason each in [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md), checked by `cargo audit` and `cargo deny` in CI, and updated by Dependabot
- One maintainer reviews every change, with every automatic check required to pass; there is no second reviewer yet
- Releases are reproducible: `scripts/reproduce.sh` builds the CLI twice and fails unless both binaries match (releases use Rust 1.100.1, named in each release's `RUSTC_VERSION`; rebuild with `cargo +1.100.1`); each release carries the binary's SHA-256, a CycloneDX SBOM and signed build provenance (`gh attestation verify <file> --repo vathidb/vathidb-rust`)
- Kani proves the padding rules for every input within its bounds (`cargo kani --lib`), and weekly mutation testing (`cargo mutants`) checks that the tests catch changes to the code that decides what is trusted
