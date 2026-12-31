<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/vathidb-lockup-on-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/vathidb-lockup.svg">
    <img height="80" alt="VathiDB" src=".github/assets/vathidb-lockup.svg">
  </picture>
</p>

<p align="center"><b>Your data, your keys, your proof.</b><br>An embedded Rust database that encrypts, signs and hash-chains every record, with post-quantum signatures.</p>

<p align="center">
  <a href="https://github.com/vathidb/vathidb-rust/actions/workflows/backend.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/vathidb/vathidb-rust/backend.yml?branch=develop&style=flat-square"></a>
  <a href="#license"><img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue?style=flat-square"></a>
  <a href="Cargo.toml"><img alt="MSRV 1.89" src="https://img.shields.io/badge/MSRV-1.89-orange?style=flat-square"></a>
  <a href="https://buymeacoffee.com/vathidb"><img alt="Buy me a coffee" src="https://img.shields.io/badge/Buy%20me%20a%20coffee-support-A2E435?style=flat-square&logo=buymeacoffee&logoColor=black"></a>
</p>

<p align="center">
  <a href="https://vathidb.com">Website</a> •
  <a href="#documents">Docs</a> •
  <a href="SECURITY.md">Security</a> •
  <a href="CONTRIBUTING.md">Contributing</a> •
  <a href="https://github.com/vathidb/vathidb-rust/discussions">Discussions</a> •
  <a href="https://buymeacoffee.com/vathidb">Buy me a coffee</a>
</p>

## What is VathiDB?

Encrypted so only you can read it. Signed so changes
without your keys are caught. Post-quantum, so it stays that way.

An encrypted, append-only record store written in Rust, built only from standardized, publicly
reviewed cryptography. No home-made algorithms.

The idea: a tamper-evident hash chain of signed records, paired with strong encryption, so a stolen
file can't be read without its password, recovery key or key file, and changes made without the
keys are detected.

- Records: optionally compressed, padded, then encrypted with AES-256-GCM-SIV inside XChaCha20-Poly1305.
- Post-quantum signatures: every new record is signed with Ed25519 and ML-DSA (FIPS 204): ML-DSA-87 for the
  owner of a new database, other signers at the level of their keys (`Identity::generate` gives ML-DSA-65;
  `OpenOptions::min_level` can require 87), and optionally SLH-DSA-SHA2-256s (FIPS 205). Only the signatures are post-quantum.
- Passwords: Argon2id; a key file can be required as well.
- Keys: rotate the root secret for new records (`rotate_keys`) and retire a signer's key
  (`retire_signer`); older records stay readable and verifiable.
- Permissions: limit a trusted signer to documents in chosen collections (`grant`); the limit is
  sealed in every commit and checked on every write and every open. It limits writes, not reads.
- Proofs: every commit stores a Merkle root over all records, so one record's inclusion, or that
  a newer state only appended, is shown with O(log n) hashes.
- Queries: filter, join, group, count, sum, sort and pick fields of JSON documents (`find`,
  or a small SQL subset with `sql`), now or at any earlier point,
  with field indexes (`create_index`) to skip non-matching documents.
- Search: ranked full-text search over a text field (`search`), for languages that put spaces
  between words. Chinese, Japanese and Thai text is not split into words yet.
- Time travel: read any document or record as it stood at an earlier point (`as_of`), or at an earlier time (`as_of_time`); every record carries the time its author signed.
- Concurrent reads: `reader()` hands other threads a frozen view that never blocks the writer.
- Speed: checkpoints let open skip re-verifying old records, and batches save many records with
  one commit.

## What we claim

- Every new record is covered by an Ed25519 signature and an ML-DSA signature (NIST FIPS 204),
  its own or its batch's seal, and both must verify. A forger has to break both.
- Each signature alone targets at least 128-bit classical security, above the 112 bits NIST gives
  RSA-2048 (SP 800-131A Rev. 2). ML-DSA also resists known quantum attacks, which break RSA-2048 and Ed25519.
- With SLH-DSA turned on, forging a record means breaking elliptic-curve, lattice and hash-based
  signatures at once.
- Records are encrypted with AES-256, which keeps a large margin against known quantum attacks
  (NIST IR 8547 puts it in category 5).
  Your data is only as safe as your password.
- Built only from standardized algorithms. vathidb is not FIPS validated or certified, and no
  system is unbreakable.
- No one can recover your data for you. There is no server and no back door: lose the password,
  the recovery key and the key file, and the data is gone, by design.

What this does and does not protect against, including visible metadata and the limits of the
rollback anchor, is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Quick start

vathidb is not on crates.io yet. Add it from this repository:

```toml
[dependencies]
vathidb = { git = "https://github.com/vathidb/vathidb-rust", branch = "main" }
```

The command-line tool builds from a clone with `cargo build --release --bin vathidb`.

## Use as a library

```rust
use vathidb::Store;
use vathidb::merkle::verify_inclusion;

let mut db = Store::open("people.vathidb", b"four random words, kept secret")?;
let pooja = db.owner_identity();
db.insert(&pooja, "people", "pooja", br#"{"name":"Pooja Gosika"}"#)?;
let doc = db.get_doc("people", "pooja")?;

// Prove record 0 is in the database, against the root its last commit stores.
let proof = db.prove_record(0)?;
let size = db.len() as u64;
assert!(verify_inclusion(&db.record_hash(0)?, &proof, (0, size), &db.merkle_root()));
```

## Command line

```sh
# Documents in collections (prompts for a password; twice for a new database)
cargo run --bin vathidb -- insert db users pooja '{"name":"Pooja"}'
cargo run --bin vathidb -- update db users pooja '{"name":"Pooja","age":31}'
cargo run --bin vathidb -- doc db users pooja
cargo run --bin vathidb -- keys db users
cargo run --bin vathidb -- history db users pooja
cargo run --bin vathidb -- delete db users pooja

# Queries on JSON documents: conditions (= != > >= < <= ^= for "starts with"), sort, fields, limit
cargo run --bin vathidb -- find db users 'age>=30' 'city.name=Hyderabad' --sort -age --select name,age --limit 10
# The same in a small SQL subset
cargo run --bin vathidb -- sql db "SELECT name, age FROM users WHERE age >= 30 ORDER BY age DESC LIMIT 10"
cargo run --bin vathidb -- sql db "SELECT city, COUNT(*), AVG(age) FROM users GROUP BY city"
cargo run --bin vathidb -- sql db "SELECT u.name, o.total FROM users u JOIN orders o ON o.user = u._key"
# Full-text search on a text field, most relevant first
cargo run --bin vathidb -- search db users bio "signing keys" --limit 5

# Plain records, and verification
cargo run --bin vathidb -- put db "hello"
cargo run --bin vathidb -- get db 0
cargo run --bin vathidb -- verify db
# Ignore the checkpoint, rebuild the index from every record, and compare the two
cargo run --bin vathidb -- verify db --full
# Try to break a database: bit flips, edited records, old copies, truncation, a swapped file
cargo run --release --example break_it

# Access: change the password, create a recovery key, or reset the password with it
cargo run --bin vathidb -- passwd db
cargo run --bin vathidb -- recovery-key db
cargo run --bin vathidb -- recovery-key db --split 2/3   # three shares, any two open it
cargo run --bin vathidb -- recover db

# Key file: from now on the password alone can't open it, so a stolen copy can't be cracked by guessing the password
cargo run --bin vathidb -- use-key-file db ~/db.key
cargo run --bin vathidb -- --key-file ~/db.key get db 0
cargo run --bin vathidb -- --key-file ~/db.key drop-key-file db

# Members: another person opens it with their own post-quantum (ML-KEM-1024) key, no password
cargo run --bin vathidb -- member-key ~/gosika.key               # the member runs this and sends the public key
cargo run --bin vathidb -- add-member db vathidb-member-pub-...  # the owner adds it
cargo run --bin vathidb -- --member-key ~/gosika.key get db 0

# Key command: the second key stays in a hardware token, HSM or key server; the program gets a challenge
# in hex on stdin and prints the answer (such as an HMAC-SHA256 computed by the device) in hex.
# It needs a recovery key first, and the device must give the same answer every time (asked twice)
cargo run --bin vathidb -- use-key-command db ./ask-my-device
cargo run --bin vathidb -- --key-command ./ask-my-device get db 0

# Background verifier: re-checks the chain and signatures against the signers in the file, no password needed
cargo run --bin vathidb -- watch db            # every 60 seconds; stops at the first problem
cargo run --bin vathidb -- watch db --once     # one check, for scripts and cron

# Backup clerk: saves a verified copy only when the database changed, keeps the newest 7
cargo run --bin vathidb -- backup db backups --keep 7
# Restore tester: proves the newest backup in the folder restores with a valid chain
cargo run --bin vathidb -- restore-test backups
# Putting a backup back: the anchor remembers newer writes, so accept the older copy on purpose
cp backups/db.<time>.vathidb-backup db && cargo run --bin vathidb -- accept-restore db
# (with a witness, also remove this database's anchor there; try a backup with its own VATHIDB_STATE_DIR)
# Renewals and the subject keyring are saved beside each backup as <backup>.renewals and
# <backup>.subjects; copy them to db.renewals and db.subjects too
# After a crash leaves damage open can't pass over: cut back to the last good commit, no password
cargo run --bin vathidb -- repair db
# Health monitor: file permissions, leftover temp files, size limit, backup freshness
cargo run --bin vathidb -- health db --max-bytes 1000000000 --backups backups
# Key keeper: recovery key present, Argon2id strength, key file private and kept apart
cargo run --bin vathidb -- --key-file ~/db.key key-check db
# Signer watcher: new signers, replaced keys, records per signer since the last run (kept in the
# state folder, as key-check does for key slots); --allow pins who may sign: the file holds one
# 64-digit hex key per line, # starts a comment, and --list prints the signers in that form
cargo run --bin vathidb -- signer-check db --list > signers.txt
cargo run --bin vathidb -- signer-check db --allow signers.txt
# Tamper drill: attacks an in-memory copy and checks every change is caught
cargo run --bin vathidb -- tamper-drill db --rounds 200

echo "$PASSWORD" | cargo run --bin vathidb -- doc db users pooja   # scripts: pipe the password on stdin
```

## Benchmarks

`vathidb-bench` measures encryption (one layer and two), signatures, Argon2id, puts with fsync, gets, document inserts, key scans and opening with full verification. It prints the machine, OS, compiler and build mode, then one CSV row per measurement with p50, p95 and p99 latency.

```sh
cargo run --release --bin vathidb-bench -- --records 10000 > bench.csv
cargo run --release --bin vathidb-bench -- --quick --only crypto
```

Workloads are deterministic, so two runs on the same machine are comparable. Baseline results are in [docs/BENCHMARKS.md](docs/BENCHMARKS.md). Numbers from a debug build are marked as not meaningful.

The password is never passed as an argument, so it never lands in shell history or process lists.

A new database needs a strong password: at least 12 characters that are hard to guess, such as four or more random words.

The CLI also keeps a small rollback anchor in `~/.local/state/vathidb/anchors` (override with `VATHIDB_STATE_DIR`), so restoring an older copy of the database is detected on this machine. The anchor is only as trustworthy as where it is stored: keep it on storage that whoever can write the database can't, and note that a first open on a new machine has nothing to compare against.

To keep anchors on another machine instead, run a rollback witness there and point the CLI at it:

```sh
cargo run --bin vathidb -- witness /srv/vathidb-anchors 0.0.0.0:7071   # on the witness machine
VATHIDB_WITNESS=witness.lan:7071 cargo run --bin vathidb -- verify db  # on each client
VATHIDB_WITNESS=w1:7071,w2:7071,w3:7071 cargo run --bin vathidb -- verify db  # any 2 of 3
cargo run --bin vathidb -- witness-key /srv/vathidb-anchors  # on the witness: its line for a trust policy
cargo run --bin vathidb -- anchor-owner db  # the owner: prints "<salt> <owner key>" for the operator
cargo run --bin vathidb -- witness-enrol /srv/vathidb-anchors <salt> <owner key>  # on the witness
VATHIDB_TRUST=trust.policy cargo run --bin vathidb -- verify db  # witnesses and keys fixed ahead of time
```

The witness refuses any anchor that moves backwards, so someone who can replace the database and the local state folder still can't get an older copy accepted; a copy from before more than 8 key rotations is refused rather than checked against this machine's anchor. It also keeps the Merkle root of the records and accepts a newer one only with a proof that it extends the old one, so a rewritten history is refused even when it has more records. Each witness cosigns the states it accepts with post-quantum signatures, and the CLI pins its key the first time it connects, so a stand-in witness is caught. With several witnesses, more than half must answer, so one can be down. `vathidb checkpoint` prints the database's state as a standard signed checkpoint, the open format transparency logs use, and witness cosignatures follow the same open standard, so existing log tools can check them. `vathidb publish <db> <folder>` appends each new checkpoint, with a proof that it extends the last one, to a folder you can serve publicly, and `vathidb check-log <folder> <vkey>` lets anyone check the whole history without the password (after a key rotation, give the old key and then the new one: the new key signs a handover in the folder saying where it took over, and the old key is accepted only up to there). A witness moves an anchor only for the database that first saved it. Anyone who reads a database's salt could save there first with a key of their own, so enrol each database: the witness then takes its anchors only from the enrolled owner (and its successors after key rotations), and an enrolled owner replaces a stranger's anchor. `witness ... --enrolled-only` refuses every database not enrolled. Anyone who can reach a witness can still read anchors, so keep it on a network only your machines can reach.

## Documents

| File                                         | What it covers                                        |
| -------------------------------------------- | ----------------------------------------------------- |
| [docs/VISION.md](docs/VISION.md)             | Goals, non-goals, and why                             |
| [docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md) | Every algorithm used and the math behind it           |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | How the pieces fit together, record format, data flow |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | What we defend against, and what we don't             |
| [docs/BENCHMARKS.md](docs/BENCHMARKS.md)     | Baseline speed, with the machine it was measured on   |
| [docs/FORMAT.md](docs/FORMAT.md)             | Every byte of the file, for writing a second reader   |

## Status

**Is it ready for production?** Not yet. vathidb 0.9 is a preview: it has not had an independent
security audit, so do not store real secrets in it yet. The file format may still change before
1.0, and every change keeps older files opening.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems privately as described in
[SECURITY.md](SECURITY.md), never in public issues.

## Support

vathidb is free and open source. If it helps you, you can
[buy me a coffee](https://buymeacoffee.com/vathidb).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this work, as defined in the Apache-2.0 license, shall be dual licensed
as above, without any additional terms or conditions.
