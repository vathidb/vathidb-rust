"""Keyless rules of a format 8 file that Rust's keyless audit also checks (docs/FORMAT.md)."""

from entries import Bad

KDF_MIN, KDF_MAX, KDF_MAX_WORK = (19456, 2, 1), (2 * 1024 * 1024, 16, 16), 4 * 1024 * 1024
CIPHERS = ("aes-256-gcm+xchacha20-poly1305", "aes-256-gcm-siv+xchacha20-poly1305",
           "aes-256-gcm+aes-256-gcm")
SALT_HEX, KEM_HEX, MAX_SLOTS, MAX_NAME = 32, 2 * 1568, 8, 255
# Key lengths in bytes for each level, weakest first.
ML_DSA_LENS, SLH_LENS = (1952, 2592), (32, 64)


def kdf(params):
    m, t, p = params
    # Zero memory and lanes mark PBKDF2-HMAC-SHA256 (the FIPS profile), as in Rust's KdfParams.
    if m == 0 and p == 0:
        if not 600_000 <= t <= 10_000_000:
            raise Bad("the PBKDF2 settings are out of range")
        return
    if not all(lo <= v <= hi for v, lo, hi in zip(params, KDF_MIN, KDF_MAX)) or m * t > KDF_MAX_WORK:
        raise Bad("the Argon2id settings are out of range")


def slot(s):
    hexed = lambda v: bool(v) and all(c in "0123456789abcdef" for c in v)  # noqa: E731
    kem_ok = (len(s.get("kem") or "") == KEM_HEX and hexed(s["kem"])) if s["kind"] == 3 else True
    if (s["kind"] not in (0, 1, 2, 3) or len(s["salt"]) != SALT_HEX or not hexed(s["salt"])
            or not hexed(s["wrapped"]) or s["cipher"] not in (None,) + CIPHERS or not kem_ok):
        raise Bad("a key slot is malformed")
    if s["kdf"] is not None:
        kdf(s["kdf"])


def ed25519_key(key):
    if len(key) != 64:
        raise Bad("an Ed25519 key is not 32 bytes")


def push_key(keys, e, field, lens):
    """A signer's later key starts no earlier and is stronger, as in Rust's signers::push."""
    ed25519_key(e["public_key"])
    size = len(e[field]) // 2
    if size not in lens:
        raise Bad(f"a {field} key has the wrong length")
    old = keys.get(e["public_key"], [])
    if old and (e["since"] < old[-1][0] or lens.index(old[-1][1]) >= lens.index(size)):
        raise Bad(f"a signer's later {field} key is earlier or no stronger")
    keys.setdefault(e["public_key"], []).append((e["since"], size))


def key_at(keys, author, at):
    """The author's newest key that started at or before record `at`, as (since, size)."""
    return next((k for k in reversed(keys.get(author, [])) if k[0] <= at), None)


def grant(e):
    ed25519_key(e["public_key"])
    for name in e["collections"].split("\n"):
        if not name or len(name.encode()) > MAX_NAME or any(
                ord(c) < 32 or 127 <= ord(c) < 160 for c in name):
            raise Bad("a grant names a collection badly")


def epochs(starts, records):
    if any(a > b for a, b in zip(starts, starts[1:])) or (starts and starts[-1] > records):
        raise Bad("key epochs are out of order or start past the last record")


def signer_starts(keys, records):
    """A writer sets a signer key's start to the record count, so no key starts later."""
    if any(since > records for ks in keys.values() for since, _ in ks):
        raise Bad("a signer key starts after the records its commit holds")
