"""Frames and binary entries of a format 8 vathidb file (docs/FORMAT.md, sections 1 and 2)."""

import struct
import zlib

MAGICS = (b"VATHILG2", b"TOSHILG2")
KINDS = {
    1: ("init", "u32 version, hex salt, kdf kdf, opt_str labels"),
    2: ("key_slot", "u8 kind, hex salt, opt_kdf kdf, hex wrapped, opt_str cipher"),
    3: ("key_epoch", "u64 since, hex previous"),
    4: ("signer", "hex public_key"),
    5: ("pq_signer", "hex public_key, hex ml_dsa, u64 since"),
    6: ("slh_signer", "hex public_key, hex slh, u64 since"),
    7: ("signer_retired", "hex public_key, u64 until"),
    8: ("record", "u64 id, hex prev_hash, hex ciphertext, hex author, hex signature, "
        "opt_hex pq_signature, opt_hex slh_signature, opt_hex db, opt_str labels, "
        "opt_str cipher, opt_u64 time"),
    9: ("seal", "hex author, u64 first, u64 last, hex head, hex pq_signature, "
        "opt_hex slh_signature"),
    10: ("commit", "hex tag, opt_hex root"),
    11: ("grant", "hex public_key, str collections, u64 since"),
    12: ("key_raise", "hex public_key, hex ml_dsa, hex new_sig, hex old_sig"),
    13: ("council", "str members, u32 k, str counts, hex state"),
    14: ("approval", "str action, str signatures"),
}


class Bad(Exception):
    """The file breaks the format."""


class Reader:
    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, n):
        if self.at + n > len(self.data):
            raise Bad("a field runs past the end of its entry")
        part = self.data[self.at:self.at + n]
        self.at += n
        return part

    def field(self, kind):
        if kind.startswith("opt_"):
            flag = self.take(1)[0]
            if flag > 1:
                raise Bad("an option byte is neither 0 nor 1")
            return self.field(kind[4:]) if flag else None
        if kind in ("u8", "u32", "u64"):
            size = {"u8": 1, "u32": 4, "u64": 8}[kind]
            return int.from_bytes(self.take(size), "little")
        if kind == "kdf":
            return struct.unpack("<III", self.take(12))
        raw = self.take(int.from_bytes(self.take(4), "little"))
        if kind == "str":
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                raise Bad("a text field is not valid UTF-8") from None
        return raw.hex()


def decode(payload):
    """One entry as a dict with its kind under "type"."""
    if not payload or payload[0] not in KINDS:
        raise Bad("unknown entry kind")
    name, spec = KINDS[payload[0]]
    r = Reader(payload[1:])
    entry = {"type": name}
    for item in spec.split(", "):
        kind, key = item.split()
        entry[key] = r.field(kind)
    # A member slot (kind 3) also carries its ML-KEM-1024 ciphertext.
    if name == "key_slot" and entry["kind"] == 3:
        entry["kem"] = r.field("hex")
    if r.at != len(r.data):
        raise Bad(f"bytes left over after a {name} entry")
    return entry


def frames(data):
    """Payloads of every frame; a frame cut off at the end by a crash is dropped."""
    if data[:8] not in MAGICS:
        raise Bad("not a format 8 vathidb file")
    at, out = 8, []
    # As in Rust: 8 or more zeros at the end, or zeros from the last 512-byte boundary, are a crash.
    run = len(data) - len(data.rstrip(b"\0"))
    tail = len(data) % 512 or 512
    zeros_from = len(data) - run if run > 0 and run >= min(8, tail) else len(data)
    while at < len(data):
        if at + 12 > len(data):
            break
        length, crc_payload, crc_header = struct.unpack("<III", data[at:at + 12])
        # As in Rust: zeros from inside the header to the end are a crash, not tampering.
        rest_is_zero = at + 11 >= zeros_from
        if crc_header != zlib.crc32(data[at:at + 8]):
            if rest_is_zero:
                break
            raise Bad(f"frame header checksum fails at byte {at}")
        end = at + 12 + length
        if end > len(data):
            break
        payload = data[at + 12:end]
        if zlib.crc32(payload) != crc_payload:
            # Zeros from inside this frame to the end, or a last frame ending in zeros: a crash.
            if end - 1 >= zeros_from or (end == len(data) and run > 0):
                break
            raise Bad(f"frame checksum fails at byte {at}")
        out.append(payload)
        at += 12 + length
    return out
