#!/usr/bin/env python3
"""Check a vathidb file without vathidb's code: frames, entries, the hash chain, every Ed25519
signature, signers and their retirement, signed times, and each commit's Merkle root.

Usage: python3 vathidb_verify.py <database file>

Standard library only. It needs no password, so it can't decrypt records or check the commit
tags (an HMAC under the database's key). Post-quantum signatures are checked for presence; their
math needs a FIPS 204 or FIPS 205 library, which Python's standard library does not have.
"""

import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import council  # noqa: E402
import ed25519  # noqa: E402
import rules  # noqa: E402
from entries import Bad, decode, frames  # noqa: E402


def sha256(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


class Frontier:
    """RFC 9162 tree head over record hashes, kept as its full subtrees so each commit costs little."""

    def __init__(self):
        self.peaks = []

    def add(self, record_hash):
        size, node = 1, sha256(b"\0", record_hash)
        while self.peaks and self.peaks[-1][0] == size:
            left = self.peaks.pop()[1]
            size, node = size * 2, sha256(b"\1", left, node)
        self.peaks.append((size, node))

    def root(self):
        if not self.peaks:
            return sha256()
        node = self.peaks[-1][1]
        for _, left in reversed(self.peaks[:-1]):
            node = sha256(b"\1", left, node)
        return node


# The cipher labels a record may carry, as in docs/FORMAT.md section 3; nothing else may hide there.
CIPHERS = rules.CIPHERS


def signed_text(r):
    """The text a record's signatures cover (docs/FORMAT.md, section 3)."""
    tail = f"{r['id']}|{r['prev_hash']}|{r['ciphertext']}|{r['author']}"
    if r["db"] is None:
        return tail.encode()
    name = r["labels"] or "toshi"
    head = f"{name} record v2|db={r['db']}"
    if r["cipher"] is not None:
        time = f"|time={r['time']}" if r["time"] is not None else ""
        head += f"|cipher={r['cipher']}{time}"
    return f"{head}|{tail}".encode()


def record_hash(r):
    parts = [signed_text(r), r["signature"].encode()]
    if r["pq_signature"] is not None:
        parts += [b"|pq|", r["pq_signature"].encode()]
    if r["slh_signature"] is not None:
        parts += [b"|slh|", r["slh_signature"].encode()]
    return sha256(*parts)


class State:
    def __init__(self, salt, name):
        self.trusted, self.retired, self.pq, self.slh = set(), {}, {}, {}
        self.raised = None
        self.hashes, self.records, self.sealed = [], [], set()
        self.last_time, self.seals = None, []
        self.salt, self.name, self.slots, self.starts = salt, name, 0, []
        self.trusted_list, self.retired_list, self.grants = [], [], []
        self.councils, self.approvals = [], []
        self.tree, self.seal_list = Frontier(), []

    def record(self, r):
        n = len(self.hashes)
        if r["id"] != n:
            raise Bad(f"record {n} carries id {r['id']}")
        cipher = r["cipher"]
        if cipher is not None and cipher.removeprefix("lz4+") not in CIPHERS:
            raise Bad(f"record {n} names an unknown cipher")
        # Fields outside the signed text only appear on records whose signature covers them.
        if r["db"] is None and (cipher, r["labels"], r["time"]) != (None, None, None):
            raise Bad(f"record {n} carries fields its signature does not cover")
        if cipher is None and r["time"] is not None:
            raise Bad(f"record {n} carries a time its signature does not cover")
        if r["db"] is None and self.records and self.records[-1]["db"] is not None:
            raise Bad(f"record {n} uses the oldest layout after newer records")
        if r["db"] is not None and r["db"] != self.salt:
            raise Bad(f"record {n} belongs to another database")
        if (r["labels"] if r["labels"] is not None else "toshi") != self.name:
            raise Bad(f"record {n} names another format name")
        prev = self.hashes[-1].hex() if self.hashes else "00" * 32
        if r["prev_hash"] != prev:
            raise Bad(f"hash chain broken at record {n}")
        author = r["author"]
        if author not in self.trusted:
            raise Bad(f"record {n} is signed by an untrusted key")
        if author in self.retired and n >= self.retired[author]:
            raise Bad(f"record {n} is signed by a retired key")
        msg = signed_text(r)
        if not ed25519.verify(bytes.fromhex(author), msg, bytes.fromhex(r["signature"])):
            raise Bad(f"record {n} has a bad Ed25519 signature")
        # As in Rust: once records carry a time, every later one must, and it never goes back.
        signed = r["db"] is not None and cipher is not None
        last, now = self.last_time, r["time"]
        if (last is not None and (now is None or now < last)) or (last is None and now is not None
                                                                   and not signed):
            raise Bad(f"record {n}'s signed time goes backwards")
        if now is not None:
            self.last_time = now
        self.hashes.append(record_hash(r))
        self.tree.add(self.hashes[-1])
        self.records.append(r)

    def seal(self, s):
        if s["last"] >= len(self.hashes) or s["head"] != self.hashes[s["last"]].hex():
            raise Bad("a seal names a head that is not in the chain")
        self.seal_list.append(s)
        # Seals come in order of last, at most one per author and last: no copied seals.
        in_order = not self.seals or self.seals[-1][1] <= s["last"]
        if s["first"] > s["last"] or not in_order or (s["author"], s["last"]) in self.seals:
            raise Bad("a seal is out of place or repeated")
        self.seals.append((s["author"], s["last"]))
        self.sealed.update((s["author"], i) for i in range(s["first"], s["last"] + 1))

    def check_seal_keys(self):
        """As in Rust: a seal needs the author's ML-DSA key at its first record, and SLH-DSA exactly when it has one, in the committed key lists."""
        for s in self.seal_list:
            has_slh = rules.key_at(self.slh, s["author"], s["first"]) is not None
            if rules.key_at(self.pq, s["author"], s["first"]) is None or has_slh != (
                    s["slh_signature"] is not None):
                raise Bad("a seal's signatures don't match its author's keys")

    def check_retired(self):
        """As in Rust: every record against every committed retirement, also one written later."""
        for r in self.records:
            until = self.retired.get(r["author"])
            if until is not None and r["id"] >= until:
                raise Bad(f"record {r['id']} is signed by a retired key")

    def missing_signature(self):
        """A record whose post-quantum signatures don't match its author's keys at that record.

        As in Rust: a key needs its signature and a signature needs a key, unless the record
        carries neither and a seal by the same author covers it.
        """
        for r in self.records:
            author, n = r["author"], r["id"]
            if (r["pq_signature"], r["slh_signature"]) == (None, None) and (author, n) in self.sealed:
                continue
            for keys, sig in ((self.pq, r["pq_signature"]), (self.slh, r["slh_signature"])):
                if (rules.key_at(keys, author, n) is None) != (sig is None):
                    return n
        return None


def apply(state, e):
    """One committed entry other than a commit."""
    kind = e["type"]
    # As in Rust: a raised key's proof comes just before it (its ML-DSA signatures: library only).
    raised, state.raised = state.raised, None
    if raised and (kind != "pq_signer" or raised != (e["public_key"], e["ml_dsa"])):
        raise Bad("a key_raise entry not followed by its key")
    if kind == "key_raise":
        rules.ed25519_key(e["public_key"])
        state.raised = (e["public_key"], e["ml_dsa"])
    elif kind == "signer":
        rules.ed25519_key(e["public_key"])
        state.trusted.add(e["public_key"])
        state.trusted_list.append(e["public_key"])
    elif kind == "pq_signer":
        if state.pq.get(e["public_key"]) and raised != (e["public_key"], e["ml_dsa"]):
            raise Bad("a signer's stronger ml_dsa key comes without its key_raise proof")
        rules.push_key(state.pq, e, "ml_dsa", rules.ML_DSA_LENS)
    elif kind == "slh_signer":
        rules.push_key(state.slh, e, "slh", rules.SLH_LENS)
    elif kind == "signer_retired":
        # As in Rust: any retirement of a key counts, so the earliest one wins.
        until = state.retired.get(e["public_key"], e["until"])
        state.retired[e["public_key"]] = min(until, e["until"])
        state.retired_list.append((e["public_key"], e["until"]))
    elif kind == "grant":
        rules.grant(e)
        state.grants.append((e["public_key"], e["since"], e["collections"]))
    elif kind == "council":
        state.councils.append(council.council(e))
    elif kind == "approval":
        state.approvals.append(council.approval(e))
    elif kind == "key_slot":
        state.slots += 1
    elif kind == "key_epoch":
        state.starts.append(e["since"])
    elif kind == "record":
        state.record(e)
    elif kind == "seal":
        state.seal(e)


def verify(data):
    payloads = frames(data)
    if not payloads:
        raise Bad("the file has no entries")
    entries = [decode(p) for p in payloads]
    init = entries[0]
    if init["type"] != "init":
        raise Bad("the first entry is not init")
    if init["version"] != 8:
        raise Bad(f"version {init['version']} is not format 8")
    rules.kdf(init["kdf"])
    if len(init["salt"]) != 32 or any(c not in "0123456789abcdef" for c in init["salt"]):
        raise Bad("the init entry's salt is not 16 bytes of lower-case hex")
    name = init["labels"] if init["labels"] is not None else "toshi"
    if name not in ("vathidb", "toshi") or data[:5] != name[:5].upper().encode():
        raise Bad("the file's name does not match its first bytes")
    # As in Rust: init comes once, every slot in the file is checked, sealed or not.
    if any(e["type"] == "init" for e in entries[1:]):
        raise Bad("a second init entry")
    slots = [e for e in entries if e["type"] == "key_slot"]
    if len(slots) > rules.MAX_SLOTS:
        raise Bad("more key slots than the limit")
    for slot in slots:
        rules.slot(slot)
    last_commit = max((i for i, e in enumerate(entries) if e["type"] == "commit"), default=-1)
    if last_commit < 0:
        raise Bad("the file has no commit")
    state, commits, changed, pending = State(init["salt"], name), 0, False, []
    for e in entries[1:last_commit + 1]:
        # As in Rust: a commit seals at least one change.
        if e["type"] == "commit" and commits and not changed:
            raise Bad(f"commit {commits} seals no change")
        changed = e["type"] != "commit"
        # As in Rust: a key_raise is followed in the file by its key, before entries are sorted.
        if pending and pending[-1]["type"] == "key_raise" and e["type"] != "pq_signer":
            raise Bad("a key_raise entry not followed by its key")
        if e["type"] != "commit":
            pending.append(e)
            continue
        # As in Rust: keys apply first; records and seals keep their file order, so a seal follows its records.
        pending.sort(key=lambda p: 1 if p["type"] in ("record", "seal") else 0)
        for p in pending:
            apply(state, p)
        if state.raised:
            raise Bad("a key_raise entry not followed by its key")
        pending = []
        if e["root"] is not None and e["root"] != state.tree.root().hex():
            raise Bad(f"commit {commits} names the wrong Merkle root")
        rules.signer_starts(state.pq, len(state.hashes))
        rules.signer_starts(state.slh, len(state.hashes))
        commits += 1
    # A file with key slots can't be opened without one, so a copy with none is no backup.
    if not state.slots:
        raise Bad("the file has no committed key slot")
    rules.epochs(state.starts, len(state.hashes))
    state.check_retired()
    state.check_seal_keys()
    council.check(state)
    # As in Rust: a record with a signed time was always written by a signer with an ML-DSA key.
    for r in state.records:
        if r["time"] is not None and rules.key_at(state.pq, r["author"], r["id"]) is None:
            raise Bad(f"record {r['id']} has a signed time but its signer has no ML-DSA key")
    missing = state.missing_signature()
    if missing is not None:
        raise Bad(f"record {missing}'s post-quantum signatures don't match its signer's keys")
    return len(state.hashes), commits


def main():
    if len(sys.argv) != 2:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    try:
        with open(sys.argv[1], "rb") as f:
            records, commits = verify(f.read())
    except (Bad, OSError) as e:
        print(f"FAILED: {e}")
        return 1
    # Any other error is a file this reader can't make sense of, never a pass.
    except Exception as e:  # noqa: BLE001
        print(f"FAILED: the file could not be read ({type(e).__name__})")
        return 1
    print(f"ok: {records} records, {commits} commits; chain, Ed25519 signatures, signers, "
          "times and Merkle roots check out")
    return 0


if __name__ == "__main__":
    sys.exit(main())
