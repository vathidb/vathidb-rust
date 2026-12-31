"""k-of-n owner signing: admin changes after a council need k members' signatures (FORMAT.md)."""

import hashlib

import ed25519
from entries import Bad

ML_DSA_87 = 2592


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def decimal(s):
    """A number in its one spelling, as Rust reads it: ASCII digits, no sign, no leading zero."""
    return s != "" and all(c in "0123456789" for c in s) and (s == "0" or s[0] != "0")


def council(e):
    """Parse a council entry as Rust's open does."""
    members = []
    for line in e["members"].split("\n"):
        ed, _, ml = line.partition(":")
        if len(ed) != 64 or len(ml) != 2 * ML_DSA_87 or ed.lower() != ed or ml.lower() != ml:
            raise Bad("a council member line is malformed")
        if any(ch not in "0123456789abcdef" for ch in ed + ml):
            raise Bad("a council member line is malformed")
        members.append((ed, ml))
    if not all(decimal(c) for c in e["counts"].split(",")):
        raise Bad("a council's counts are malformed")
    counts = [int(c) for c in e["counts"].split(",")]
    eds = {m[0] for m in members}
    if len(counts) != 4 or not 0 < len(members) <= 16 or len(eds) != len(members):
        raise Bad("a council has a bad shape")
    if not 0 < e["k"] <= len(members):
        raise Bad("a council needs k from 1 to its number of members")
    return {"members": members, "k": e["k"], "counts": counts, "state": e["state"],
            "text": e["members"]}


def approval(e):
    sigs = []
    for line in e["signatures"].split("\n"):
        parts = line.split(":")
        hexes = len(parts) == 3 and all(ch in "0123456789abcdef" for ch in parts[1] + parts[2])
        if not hexes or not decimal(parts[0]) or len(parts[1]) != 128 or len(parts[2]) % 2:
            raise Bad("an approval signature line is malformed")
        sigs.append((int(parts[0]), parts[1], parts[2]))
    return {"action": e["action"], "sigs": sigs}


def action(c):
    counts = ",".join(str(n) for n in c["counts"])
    return f"council|{c['k']}|{counts}|{c['state']}|{sha(c['text'])}"


def approves(c, salt, a):
    """At least k members' Ed25519 signatures check (their ML-DSA ones: library only)."""
    msg = f"vathidb|council-approval|v1|salt={salt}|{a['action']}".encode()
    ok = set()
    for i, ed_sig, _ in a["sigs"]:
        if i < len(c["members"]):
            key = bytes.fromhex(c["members"][i][0])
            if ed25519.verify(key, msg, bytes.fromhex(ed_sig)):
                ok.add(i)
    return len(ok) >= c["k"]


def state_hash(s, counts):
    t, r, g, e = counts
    if t > len(s.trusted_list) or r > len(s.retired_list) or g > len(s.grants) or e > len(s.starts):
        return None
    h = hashlib.sha256()
    for k in s.trusted_list[:t]:
        h.update(bytes.fromhex(k))
    h.update(",".join(f"{k}:{u}" for k, u in s.retired_list[:r]).encode() + b"|")
    h.update(",".join(f"{k}:{n}:{sha(c)}" for k, n, c in s.grants[:g]).encode() + b"|")
    for since in s.starts[:e]:
        h.update(since.to_bytes(8, "big"))
    return h.hexdigest()


def check(s):
    """Fail on the first admin change no council approved, as Rust's open does."""
    if not s.councils:
        return
    def approved(c, act):
        return any(a["action"] == act and approves(c, s.salt, a) for a in s.approvals)
    def over(kind, i):
        return next((c for c in reversed(s.councils) if c["counts"][kind] <= i), None)
    for j, c in enumerate(s.councils):
        if state_hash(s, c["counts"]) != c["state"]:
            raise Bad("a council's earlier admin state was changed")
        if j and not approved(s.councils[j - 1], action(c)):
            raise Bad("a council change lacks the earlier council's approval")
    owners = []
    # Two rotations with no record between them share since, so each approval counts for one rotation only.
    used = set()
    # Each approved rotation retires its old owner at the same position, with no approval of its own.
    rotated = []
    for i, since in enumerate(s.starts):
        c = over(3, i)
        if c is None:
            continue
        prefix = f"rotate|{since}|"
        fits = (n for n, a in enumerate(s.approvals) if n not in used and a["action"].startswith(prefix) and approves(c, s.salt, a))
        n = next(fits, None)
        if n is None:
            raise Bad("a key rotation lacks the council's approval")
        used.add(n)
        owners.append(s.approvals[n]["action"][len(prefix):])
        rotated.append((since, owners[-1]))
    acts = [(0, i, f"signer|{i}|{k}") for i, k in enumerate(s.trusted_list) if k not in owners]
    for i, (k, u) in enumerate(s.retired_list):
        at = next((r for r in rotated if r[0] == u and r[1] != k), None)
        if at is not None:
            rotated.remove(at)
        else:
            acts.append((1, i, f"retire|{k}|{u}"))
    acts += [(2, i, f"grant|{k}|{n}|{sha(c)}") for i, (k, n, c) in enumerate(s.grants)]
    for kind, i, act in acts:
        c = over(kind, i)
        if c is not None and not approved(c, act):
            raise Bad(f"an admin change lacks the council's approval: {act.split('|')[0]}")
