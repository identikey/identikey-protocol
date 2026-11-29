#!/usr/bin/env python3
"""Independent check of the IdentiKey Group v1 test vectors.

What this is
    A second implementation of docs/standards/identikey-group-v1.md (as
    amended 2026-11-28 and 2026-11-29, at 8865878: the four-part second
    check of sec. 9.2, with the proposer, consent, and the added keys
    tested against the set of keys the chain names), run against every file in
    docs/standards/vectors/group-v1/. It recomputes the group XID (sec. 3),
    the core map, entry bytes, entry_hash and sign_digest (sec. 4.1, 4.2),
    the signed entry bytes and assertion digests (sec. 4.3), checks every
    signature under the strict Ed25519 profile (sec. 2.1, 4.4), replays
    every chain (sec. 6) and recomputes the state digest at every entry
    (sec. 5.1), checks the limits and nesting depth (sec. 5.4), the
    receipt, exit receipt and head transcripts and signatures (sec. 9,
    9.4, 10), quorum counting (sec. 4.4, 8, the role and key guard of
    sec. 8.3, and check 3 of sec. 15), the second check of a rival below
    the end of the chain and the reach of the stored tip or head (sec.
    9.2, 13, 14.1 step 3), the grant digest and liveness (sec. 11), and
    follows the order for a bundle (sec. 14, 14.1) to compute each step's
    verdict and the stored record after the call, and compares all of it
    with the vectors. It also checks that every reason, cause and grant
    refusal a vector names is in the tables of sec. 17.1.

    It was written from the standard's text (and the documents it cites,
    RFC 8032 and RFC 8949) without reading the Rust implementation in
    crates/identikey-group or crates/identikey-log, its tests, or its
    design notes. CBOR is decoded and encoded by the small code below, not
    by a library.

    Nothing is taken from a vector's expected result: every verdict and
    stored record is computed, and a step either passes or fails.

How to run
    python3 -m venv /some/scratch/venv
    /some/scratch/venv/bin/pip install cryptography blake3
    /some/scratch/venv/bin/python docs/standards/vectors/check_group_v1.py [-v] [file.json ...]

    With no file arguments it reads every file in group-v1/ next to this
    script, and the standard at ../identikey-group-v1.md for the sec. 17.1
    names. -v prints every individual check. Exit status is 1 if any check
    fails, else 0.

Packages
    cryptography  (Ed25519 verification equation, via OpenSSL)
    blake3        (unkeyed BLAKE3, 32-byte output)
    hashlib.sha256 from the standard library.

Ed25519 strictness (sec. 2.1)
    The library is used only for the group equation. Before calling it,
    this script itself decodes the key and R per RFC 8032 sec. 5.1.3,
    re-encodes and requires the same 32 bytes (canonical y, no sign bit on
    a zero x), rejects a key or R of small order ([8]P is the identity),
    and requires S < L. OpenSSL compares the recomputed R with the given R
    as encoded bytes and does no cofactor multiplication.
"""

import glob
import hashlib
import json
import os
import re
import sys

try:
    from blake3 import blake3
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey)
except ImportError as e:  # pragma: no cover
    sys.exit("missing package (%s): pip install cryptography blake3" % e)


# ---------------------------------------------------------------------------
# CBOR: a decoder that accepts any well-formed item (so that non-canonical
# input can be recognised by re-encoding), and a deterministic encoder.
# RFC 8949 sec. 3, 4.2.1; dCBOR rules of dcbor-determinism.md.
# ---------------------------------------------------------------------------

class CborError(Exception):
    pass


class Tag:
    __slots__ = ("tag", "value")

    def __init__(self, tag, value):
        self.tag, self.value = tag, value

    def __eq__(self, o):
        return isinstance(o, Tag) and o.tag == self.tag and o.value == self.value

    def __hash__(self):
        return hash(("tag", self.tag))

    def __repr__(self):
        return "Tag(%d, %r)" % (self.tag, self.value)


class Simple:
    """false/true/null/undefined and other simple values (kept apart from int)."""
    __slots__ = ("n",)

    def __init__(self, n):
        self.n = n

    def __eq__(self, o):
        return isinstance(o, Simple) and o.n == self.n

    def __hash__(self):
        return hash(("simple", self.n))

    def __repr__(self):
        return "Simple(%d)" % self.n


class Float:
    """A float item. dCBOR here has no floats, so it never re-encodes."""
    __slots__ = ("raw",)

    def __init__(self, raw):
        self.raw = raw

    def __eq__(self, o):
        return isinstance(o, Float) and o.raw == self.raw

    def __hash__(self):
        return hash(("float", self.raw))


BREAK = object()


def _decode(b, i, depth=0):
    if depth > 64:
        raise CborError("nesting too deep")
    if i >= len(b):
        raise CborError("truncated")
    ib = b[i]
    mt, ai = ib >> 5, ib & 31
    i += 1
    if mt == 7:
        if ai < 24:
            return Simple(ai), i
        if ai == 24:
            if i >= len(b):
                raise CborError("truncated")
            return Simple(b[i]), i + 1
        if ai in (25, 26, 27):
            n = {25: 2, 26: 4, 27: 8}[ai]
            if i + n > len(b):
                raise CborError("truncated")
            return Float(b[i:i + n]), i + n
        if ai == 31:
            return BREAK, i
        raise CborError("reserved simple")
    if ai < 24:
        arg = ai
    elif ai in (24, 25, 26, 27):
        n = 1 << (ai - 24)
        if i + n > len(b):
            raise CborError("truncated")
        arg = int.from_bytes(b[i:i + n], "big")
        i += n
    elif ai == 31 and mt in (2, 3, 4, 5):
        arg = None  # indefinite length
    else:
        raise CborError("reserved additional info %d" % ai)
    if mt == 0:
        return arg, i
    if mt == 1:
        return -1 - arg, i
    if mt in (2, 3):
        if arg is None:
            parts = []
            while True:
                v, i = _decode(b, i, depth + 1)
                if v is BREAK:
                    break
                parts.append(v)
            if mt == 2:
                if not all(isinstance(p, bytes) for p in parts):
                    raise CborError("bad chunk")
                return b"".join(parts), i
            if not all(isinstance(p, str) for p in parts):
                raise CborError("bad chunk")
            return "".join(parts), i
        if i + arg > len(b):
            raise CborError("truncated string")
        s = bytes(b[i:i + arg])
        i += arg
        if mt == 2:
            return s, i
        try:
            return s.decode("utf-8"), i
        except UnicodeDecodeError:
            raise CborError("invalid utf-8")
    if mt == 4:
        out = []
        if arg is None:
            while True:
                v, i = _decode(b, i, depth + 1)
                if v is BREAK:
                    return out, i
                out.append(v)
        for _ in range(arg):
            v, i = _decode(b, i, depth + 1)
            if v is BREAK:
                raise CborError("unexpected break")
            out.append(v)
        return out, i
    if mt == 5:
        out = {}
        count = 0
        while arg is None or count < arg:
            k, i = _decode(b, i, depth + 1)
            if k is BREAK:
                if arg is None:
                    return out, i
                raise CborError("unexpected break")
            v, i = _decode(b, i, depth + 1)
            if v is BREAK:
                raise CborError("unexpected break")
            if isinstance(k, (list, dict)):
                raise CborError("unhashable map key")
            if k in out:
                raise CborError("duplicate map key")
            out[k] = v
            count += 1
        return out, i
    if mt == 6:
        v, i = _decode(b, i, depth + 1)
        if v is BREAK:
            raise CborError("unexpected break")
        return Tag(arg, v), i
    raise CborError("unreachable")


def cbor_decode(b):
    v, i = _decode(bytes(b), 0)
    if v is BREAK:
        raise CborError("stray break")
    if i != len(b):
        raise CborError("trailing bytes")
    return v


def _head(mt, n):
    if n < 24:
        return bytes([(mt << 5) | n])
    if n < 0x100:
        return bytes([(mt << 5) | 24, n])
    if n < 0x10000:
        return bytes([(mt << 5) | 25]) + n.to_bytes(2, "big")
    if n < 0x100000000:
        return bytes([(mt << 5) | 26]) + n.to_bytes(4, "big")
    if n < 1 << 64:
        return bytes([(mt << 5) | 27]) + n.to_bytes(8, "big")
    raise CborError("integer too large")


def cbor_encode(v):
    """Deterministic encoding: shortest heads, definite lengths, map keys
    sorted by their encoded bytes."""
    if isinstance(v, Simple):
        return bytes([0xE0 | v.n]) if v.n < 24 else bytes([0xF8, v.n])
    if isinstance(v, bool):
        raise CborError("python bool not used")
    if isinstance(v, int):
        return _head(0, v) if v >= 0 else _head(1, -1 - v)
    if isinstance(v, (bytes, bytearray)):
        return _head(2, len(v)) + bytes(v)
    if isinstance(v, str):
        u = v.encode("utf-8")
        return _head(3, len(u)) + u
    if isinstance(v, list):
        return _head(4, len(v)) + b"".join(cbor_encode(x) for x in v)
    if isinstance(v, dict):
        items = sorted((cbor_encode(k), cbor_encode(x)) for k, x in v.items())
        for a, b2 in zip(items, items[1:]):
            if a[0] == b2[0]:
                raise CborError("duplicate key")
        return _head(5, len(items)) + b"".join(k + x for k, x in items)
    if isinstance(v, Tag):
        return _head(6, v.tag) + cbor_encode(v.value)
    if isinstance(v, Float):
        raise CborError("float")
    raise CborError("cannot encode %r" % type(v))


def is_canonical(b):
    """(value, True) when b decodes and re-encodes to the same bytes."""
    v = cbor_decode(b)
    try:
        return v, cbor_encode(v) == bytes(b)
    except CborError:
        return v, False


# ---------------------------------------------------------------------------
# Hashes
# ---------------------------------------------------------------------------

def sha256(b):
    return hashlib.sha256(b).digest()


def b3(b):
    return blake3(b).digest(length=32)


def u64(n):
    return n.to_bytes(8, "big")


def transcript(label, *fields):
    """sec. 2: ASCII label, one zero byte, fields concatenated."""
    return label.encode("ascii") + b"\x00" + b"".join(fields)


# ---------------------------------------------------------------------------
# Ed25519, strict profile of sec. 2.1
# ---------------------------------------------------------------------------

FP = 2 ** 255 - 19
LORDER = 2 ** 252 + 27742317777372353535851937790883648493
ED_D = (-121665 * pow(121666, FP - 2, FP)) % FP
SQRT_M1 = pow(2, (FP - 1) // 4, FP)


def _enc_point(x, y):
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _dec_point(b):
    """RFC 8032 sec. 5.1.3. Returns ((x, y), None) or (None, fault)."""
    if len(b) != 32:
        return None, "key-length"
    n = int.from_bytes(b, "little")
    sign, y = n >> 255, n & ((1 << 255) - 1)
    if y >= FP:
        return None, "key-non-canonical"
    x2 = (y * y - 1) * pow(ED_D * y * y + 1, FP - 2, FP) % FP
    if x2 == 0:
        if sign:
            return None, "key-non-canonical"
        x = 0
    else:
        x = pow(x2, (FP + 3) // 8, FP)
        if (x * x - x2) % FP:
            x = x * SQRT_M1 % FP
        if (x * x - x2) % FP:
            return None, "key-not-a-point"
        if (x & 1) != sign:
            x = FP - x
    if _enc_point(x, y) != b:  # sec. 2.1: re-encode and require the same bytes
        return None, "key-non-canonical"
    return (x, y), None


def _add(p, q):
    (x1, y1), (x2, y2) = p, q
    t = ED_D * x1 * x2 * y1 * y2 % FP
    x3 = (x1 * y2 + y1 * x2) * pow(1 + t, FP - 2, FP) % FP
    y3 = (y1 * y2 + x1 * x2) * pow(1 - t, FP - 2, FP) % FP
    return x3, y3


def _small_order(p):
    q = p
    for _ in range(3):
        q = _add(q, q)
    return q == (0, 1)


_key_cache = {}


def key_fault(b):
    """None when b is a valid, non-weak Ed25519 key (sec. 2.1)."""
    if b in _key_cache:
        return _key_cache[b]
    pt, f = _dec_point(b)
    if f is None and _small_order(pt):
        f = "key-weak"
    _key_cache[b] = f
    return f


_ver_cache = {}


def verify_strict(key, sig, msg):
    """None when sig is a strict Ed25519 signature of msg under key."""
    ck = (key, sig, msg)
    if ck in _ver_cache:
        return _ver_cache[ck]
    f = key_fault(key)
    if f is None:
        if len(sig) != 64:
            f = "signature-length"
        elif int.from_bytes(sig[32:], "little") >= LORDER:
            f = "signature-s-non-canonical"
        else:
            r, rf = _dec_point(sig[:32])
            if rf is not None:
                f = "signature-r-invalid"
            elif _small_order(r):
                f = "signature-r-small-order"
            else:
                try:
                    Ed25519PublicKey.from_public_bytes(key).verify(sig, msg)
                except InvalidSignature:
                    f = "signature-invalid"
    _ver_cache[ck] = f
    return f


def seed_public(n):
    k = Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32)
    from cryptography.hazmat.primitives import serialization as ser
    return k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)




# ---------------------------------------------------------------------------
# Nesting depth (sec. 5.4)
# ---------------------------------------------------------------------------

def depth(v):
    """Depth of a decoded item, counted from the item itself."""
    if isinstance(v, list):
        return 1 + max((depth(x) for x in v), default=0)
    if isinstance(v, dict):
        return 1 + max((max(depth(k), depth(x)) for k, x in v.items()), default=0)
    if isinstance(v, Tag):
        return 1 + depth(v.value)
    return 0


MAX_DEPTH = 16


# ---------------------------------------------------------------------------
# Signed entry (sec. 4.1 - 4.3)
# ---------------------------------------------------------------------------

KINDS = ("group.found", "group.roster", "group.policy", "group.delegate",
         "group.revoke")
CORE_KEYS = {"hlc", "body", "kind", "type", "actor", "parent-hashes",
             "format-version"}
SIGNED_PRED_DIGEST = sha256(bytes.fromhex("d99c4003"))  # 'signed' as tag 40000


def assertion_bytes(sig):
    return bytes.fromhex("a103d8c9d99c5482025840") + sig


def assertion_digest(sig):
    return sha256(SIGNED_PRED_DIGEST + sha256(bytes.fromhex("d99c5482025840") + sig))


def entry_bytes_of(core_map):
    return bytes.fromhex("d8c8d8c9") + core_map


def sign_digest_of(core_map):
    return sha256(sha256(core_map))


def build_signed_entry(core_map, sigs):
    """sec. 4.3 from the parts: content and signatures (any order)."""
    asr = sorted(set(sigs), key=assertion_digest)
    return (bytes.fromhex("d8c8") + _head(4, 1 + len(asr)) +
            entry_bytes_of(core_map) + b"".join(assertion_bytes(s) for s in asr))


class Fault(Exception):
    def __init__(self, code, detail=""):
        Exception.__init__(self, code)
        self.code, self.detail = code, detail


class ParsedEntry:
    pass


def parse_signed_entry(op):
    """sec. 14 step 1 for one entry. .faults is a list of (code, detail),
    all of step 1. .core, .core_map, .sigs, .body when recoverable."""
    e = ParsedEntry()
    e.op, e.faults, e.core, e.core_map, e.sigs, e.body = op, [], None, None, [], None
    f = e.faults
    if len(op) > 65536:
        f.append(("entry-too-large", "%d bytes" % len(op)))
    try:
        v, canon = is_canonical(op)
    except CborError as x:
        f.append(("entry-encoding", "not CBOR: %s" % x))
        return e
    if not canon:
        f.append(("entry-encoding", "does not re-encode to the bytes given"))
    if isinstance(v, Tag) and v.tag == 200 and isinstance(v.value, Tag) and \
            v.value.tag == 201 and isinstance(v.value.value, dict):
        f.append(("entry-unsigned", "bare entry bytes, no assertion (sec. 4.3: n >= 1)"))
        e.core = v.value.value
    elif not (isinstance(v, Tag) and v.tag == 200 and isinstance(v.value, list) and v.value):
        f.append(("entry-envelope", "not tag 200 around an array"))
        return e
    else:
        subj, rest = v.value[0], v.value[1:]
        if isinstance(subj, bytes):
            f.append(("entry-elided", "content is an elided digest"))
        elif isinstance(subj, Tag) and subj.tag == 200:
            inner = subj.value
            if isinstance(inner, Tag) and inner.tag == 201 and isinstance(inner.value, dict):
                e.core = inner.value
            elif isinstance(inner, list):
                elided = any(isinstance(a, bytes) for a in inner[1:])
                f.append(("entry-elided" if elided else "entry-assertion",
                          "content carries %d assertion(s)" % (len(inner) - 1)))
                if inner and isinstance(inner[0], Tag) and inner[0].tag == 201 \
                        and isinstance(inner[0].value, dict):
                    e.core = inner[0].value
            else:
                f.append(("entry-envelope", "wrapped content is not a leaf"))
        else:
            f.append(("entry-envelope", "first element is not the wrapped content"))
        if not rest:
            f.append(("entry-unsigned", "array of one item, no assertion"))
        layout_ok = True
        for a in rest:
            if isinstance(a, bytes):
                f.append(("entry-elided", "assertion elided"))
                layout_ok = False
                continue
            if not (isinstance(a, dict) and len(a) == 1 and 3 in a):
                f.append(("entry-assertion", "assertion with another predicate"))
                layout_ok = False
                continue
            obj = a[3]
            if isinstance(obj, bytes):
                f.append(("entry-elided", "signature object elided"))
                layout_ok = False
                continue
            s = obj.value.value if (isinstance(obj, Tag) and obj.tag == 201 and
                                    isinstance(obj.value, Tag) and obj.value.tag == 40020) else None
            if isinstance(s, list) and len(s) == 2 and s[0] == 2 and \
                    isinstance(s[1], bytes) and len(s[1]) == 64:
                e.sigs.append(s[1])
            else:
                f.append(("signature-algorithm", "'signed' object is not an Ed25519 signature"))
                layout_ok = False
        if e.core is not None and layout_ok and e.sigs and canon and \
                not any(c in ("entry-elided", "entry-assertion", "entry-envelope") for c, _ in f):
            try:
                rebuilt = build_signed_entry(cbor_encode(e.core), e.sigs)
            except CborError:
                rebuilt = None
            if rebuilt != op:
                if len(set(e.sigs)) != len(e.sigs):
                    f.append(("signature-repeated", "one assertion appears twice"))
                elif e.sigs != sorted(e.sigs, key=assertion_digest):
                    f.append(("signature-order", "assertions not in ascending digest order"))
                else:
                    f.append(("entry-envelope", "bytes differ from the sec. 4.3 layout"))
    if e.core is None:
        return e
    try:
        e.core_map = cbor_encode(e.core)
    except CborError:
        f.append(("entry-encoding", "core map does not encode"))
        return e
    c = e.core
    if set(c.keys()) != CORE_KEYS:
        f.append(("entry-core", "core map keys %s" % sorted(map(str, c.keys()))))
        return e
    hlc = c["hlc"]
    if not (isinstance(hlc, list) and len(hlc) == 2 and
            all(isinstance(x, int) and x >= 0 for x in hlc) and
            isinstance(c["body"], bytes) and isinstance(c["kind"], str) and
            c["type"] == "ball.action" and isinstance(c["actor"], bytes) and
            len(c["actor"]) == 32 and c["format-version"] == 4 and
            isinstance(c["parent-hashes"], list) and
            all(isinstance(p, bytes) and len(p) == 32 for p in c["parent-hashes"])):
        f.append(("entry-core", "core map value of the wrong type"))
        return e
    want = 0 if c["kind"] == "group.found" else 1
    if len(c["parent-hashes"]) != want:
        f.append(("entry-parents", "%d parent hashes" % len(c["parent-hashes"])))
    # sec. 4.1, 5.4, 14 step 1: the body is canonical dCBOR within depth 16
    try:
        body, bcanon = is_canonical(c["body"])
        if not bcanon:
            f.append(("body-encoding", "body is not canonical dCBOR"))
        elif depth(body) > MAX_DEPTH:
            f.append(("body-encoding", "body nests %d deep" % depth(body)))
        else:
            e.body = body
    except CborError as x:
        f.append(("body-encoding", "body is not CBOR: %s" % x))
    return e


# ---------------------------------------------------------------------------
# Shape rules (sec. 5, 5.2), keys (sec. 2.2), mechanisms (sec. 5.3, 15)
# ---------------------------------------------------------------------------

ROLE_RE = re.compile(r"^[a-z0-9-]{1,32}$")
MECH_V1 = {"auth": "quorum-v1", "settle": "witness-v1", "anchor": "none",
           "release": "none"}
# sec. 15, transcribed from the standard: "the bytes of the v1 map".
MECH_V1_BYTES_STD = bytes.fromhex(
    "A4 64 61757468 69 71756F72756D2D7631"
    "66 616E63686F72 64 6E6F6E65"
    "66 736574746C65 6A 7769746E6573732D7631"
    "67 72656C65617365 64 6E6F6E65".replace(" ", ""))
VIS_V1_BYTES_STD = bytes.fromhex("667075626C6963")


def s_map(v, req, opt, where):
    if not isinstance(v, dict):
        raise Fault("shape-type", where + " is not a map")
    for k in v:
        if k not in req and k not in opt:
            raise Fault("shape-unknown-key", "%s has key %r" % (where, k))
    for k in req:
        if k not in v:
            raise Fault("shape-missing-key", "%s lacks %r" % (where, k))


def s_uint(v, where):
    if not (isinstance(v, int) and 0 <= v < 1 << 64):
        raise Fault("shape-type", where + " is not an unsigned integer")


def s_bstr(v, n, where):
    if not isinstance(v, bytes):
        raise Fault("shape-type", where + " is not a byte string")
    if len(v) != n:
        raise Fault("shape-length", "%s is %d bytes, not %d" % (where, len(v), n))


def s_array(v, where, required, sortkey):
    if not isinstance(v, list):
        raise Fault("shape-type", where + " is not an array")
    if not v:
        raise Fault("shape-empty-required" if required else "shape-empty-optional",
                    where + " is empty")
    keys = [sortkey(x) for x in v]
    for a, b in zip(keys, keys[1:]):
        if a == b:
            raise Fault("shape-duplicate", where + " has a duplicate")
        if a > b:
            raise Fault("shape-unsorted", where + " is not sorted")


def s_key(v, where):
    """sec. 2.2 under quorum-v1 / witness-v1: the default form only."""
    if isinstance(v, dict):
        if set(v.keys()) == {"alg", "key"} and isinstance(v["alg"], str) \
                and isinstance(v["key"], bytes):
            if v["alg"] == "ed25519":
                raise Fault("key-ed25519-map", where + " is Ed25519 written as a map")
            raise Fault("key-tagged-form", "%s is tagged form alg=%r" % (where, v["alg"]))
        raise Fault("key-shape", where + " is not the closed tagged-form map")
    if not isinstance(v, bytes):
        raise Fault("key-shape", where + " is neither a byte string nor a key map")
    if len(v) != 32:
        raise Fault("key-length", "%s is %d bytes" % (where, len(v)))
    f = key_fault(v)
    if f:
        raise Fault(f, where)


def s_role(v, where):
    if not (isinstance(v, str) and ROLE_RE.match(v)):
        raise Fault("shape-role", "%s %r" % (where, v))


def _keysort(k):
    try:
        return cbor_encode(k)
    except CborError:
        return b""


def s_member(m, where):
    s_map(m, ("xid", "keys", "roles"), (), where)
    s_bstr(m["xid"], 32, where + ".xid")
    if not isinstance(m["keys"], list):
        raise Fault("shape-type", where + ".keys")
    for i, k in enumerate(m["keys"]):
        s_key(k, "%s.keys[%d]" % (where, i))
    s_array(m["keys"], where + ".keys", True, _keysort)
    if not isinstance(m["roles"], list):
        raise Fault("shape-type", where + ".roles")
    for r in m["roles"]:
        s_role(r, where + ".roles[]")
    s_array(m["roles"], where + ".roles", True, lambda r: r.encode())


def s_members(v, where, required):
    if not isinstance(v, list):
        raise Fault("shape-type", where + " is not an array")
    for i, m in enumerate(v):
        s_member(m, "%s[%d]" % (where, i))
    s_array(v, where, required, lambda m: m["xid"])


def s_rule(r, where):
    s_map(r, ("k", "role"), (), where)
    k = r["k"]
    if isinstance(k, str):
        if k not in ("majority", "all"):
            raise Fault("threshold-form", "%s.k = %r" % (where, k))
    elif not (isinstance(k, int) and 0 <= k < 1 << 64):
        raise Fault("threshold-form", "%s.k is %r" % (where, k))
    s_role(r["role"], where + ".role")


def s_policy(p, where, founding):
    # A founding policy that names another mech or visibility is step 2
    # (mechanism-unknown, see analyse); here the slots are only shape.
    s_map(p, ("mech", "rules", "witness", "visibility"), ("exit",), where)
    s_map(p["mech"], tuple(MECH_V1), (), where + ".mech")
    for slot, val in MECH_V1.items():
        if p["mech"][slot] != val:
            raise Fault("mechanism-unknown", "%s.mech.%s" % (where, slot))
    if p["visibility"] != "public":
        raise Fault("mechanism-unknown", where + ".visibility")
    s_map(p["rules"], ("roster", "policy"), ("delegate", "revoke"), where + ".rules")
    for name, r in p["rules"].items():
        s_rule(r, "%s.rules.%s" % (where, name))
    s_map(p["witness"], ("key",), (), where + ".witness")
    s_key(p["witness"]["key"], where + ".witness.key")
    if "exit" in p:
        s_key(p["exit"], where + ".exit")


def s_digests(v, where):
    if not isinstance(v, list):
        raise Fault("shape-type", where + " is not an array")
    for d in v:
        s_bstr(d, 32, where + "[]")
    s_array(v, where, False, lambda d: d)


def classify_policy(body):
    """sec. 15, the four tests for a group.policy entry after the founding
    one. Returns 'malformed:<code>', 'unreadable' or 'readable'."""
    if not isinstance(body, dict):
        return "malformed:shape-type"
    if "policy" not in body:
        return "malformed:shape-missing-key"
    p = body["policy"]
    if not isinstance(p, dict):
        return "malformed:shape-type"
    if "mech" in p:
        try:
            if cbor_encode(p["mech"]) != MECH_V1_BYTES_STD:
                return "unreadable"
        except CborError:
            return "unreadable"
    if "visibility" in p and p["visibility"] != "public":
        return "unreadable"
    if "mech" not in p or "visibility" not in p:
        return "malformed:shape-missing-key"
    return "readable"


def shape_body(kind, body):
    """sec. 14 step 3. Raises Fault."""
    if kind == "group.found":
        s_map(body, ("v", "salt", "roster", "policy", "state"), (), "body")
        if body["v"] != 1:
            raise Fault("shape-version", "v = %r" % (body["v"],))
        s_bstr(body["salt"], 16, "body.salt")
        s_members(body["roster"], "body.roster", True)
        s_policy(body["policy"], "body.policy", True)
        s_bstr(body["state"], 32, "body.state")
        return
    common = ("group", "seq", "exp")
    if kind == "group.roster":
        s_map(body, common + ("state",), ("set", "drop"), "body")
        if "set" in body:
            s_members(body["set"], "body.set", False)
        if "drop" in body:
            s_digests(body["drop"], "body.drop")
    elif kind == "group.policy":
        s_map(body, common + ("policy", "state"), ("keep",), "body")
        s_policy(body["policy"], "body.policy", False)
        if "keep" in body:
            s_digests(body["keep"], "body.keep")
    else:
        s_map(body, common + ("grant", "state"), (), "body")
        s_bstr(body["grant"], 32, "body.grant")
    s_bstr(body["group"], 32, "body.group")
    s_uint(body["seq"], "body.seq")
    s_uint(body["exp"], "body.exp")
    s_bstr(body["state"], 32, "body.state")


# ---------------------------------------------------------------------------
# Replay (sec. 6), roster rules (sec. 7), lockout (sec. 8.4)
# ---------------------------------------------------------------------------

def state_bytes(st):
    return cbor_encode(st)


def state_digest(st):
    return sha256(state_bytes(st))


def member_keys(roster):
    out = {}
    for m in roster:
        for k in m["keys"]:
            out[cbor_encode(k)] = m["xid"]
    return out


def tentative_roster(prior, kind, body):
    """The roster after the entry, applied leniently, for candidate keys
    and limits in step 4 (the transition is only checked in step 5)."""
    if kind == "group.found":
        return body["roster"]
    if kind != "group.roster":
        return prior["roster"]
    cur = {m["xid"]: m for m in prior["roster"]}
    for d in body.get("drop", []):
        cur.pop(d, None)
    for m in body.get("set", []):
        cur[m["xid"]] = m
    return [cur[x] for x in sorted(cur)]


def apply_entry(prior, kind, body):
    """sec. 6. Returns the new State or raises Fault."""
    if kind == "group.found":
        return {"seq": 0, "roster": body["roster"], "policy": body["policy"],
                "grants": []}
    st = {"seq": prior["seq"] + 1, "roster": prior["roster"],
          "policy": prior["policy"], "grants": prior["grants"]}
    if kind == "group.roster":
        sets, drops = body.get("set", []), body.get("drop", [])
        if not sets and not drops:
            raise Fault("roster-no-change", "neither set nor drop")
        if {m["xid"] for m in sets} & set(drops):
            raise Fault("roster-set-and-drop", "an xid is in set and drop")
        cur = {m["xid"]: m for m in prior["roster"]}
        for d in drops:
            if d not in cur:
                raise Fault("roster-drop-absent", "drop names no member")
        for m in sets:
            if cur.get(m["xid"]) == m:
                raise Fault("roster-set-unchanged", "set member identical to present")
        for d in drops:
            del cur[d]
        for m in sets:
            cur[m["xid"]] = m
        st["roster"] = [cur[x] for x in sorted(cur)]
        before, after = member_keys(prior["roster"]), {}
        for m in st["roster"]:
            for k in m["keys"]:
                kb = cbor_encode(k)
                if kb in after:
                    raise Fault("key-shared", "a key is under two members")
                after[kb] = m["xid"]
        for kb, x in after.items():
            if kb in before and before[kb] != x:
                raise Fault("roster-key-moved", "a key moved between members")
    elif kind == "group.policy":
        keep = body.get("keep", [])
        for g in keep:
            if g not in prior["grants"]:
                raise Fault("keep-not-standing", "keep names a grant not standing")
        st["policy"] = body["policy"]
        st["grants"] = list(keep)
    elif kind == "group.delegate":
        if body["grant"] in prior["grants"]:
            raise Fault("delegate-standing", "digest already standing")
        if len(prior["grants"]) >= 1024:
            raise Fault("limit-grants", "1,024 grants already stand")
        st["grants"] = sorted(prior["grants"] + [body["grant"]])
    elif kind == "group.revoke":
        if body["grant"] not in prior["grants"]:
            raise Fault("revoke-not-standing", "digest not standing")
        st["grants"] = [g for g in prior["grants"] if g != body["grant"]]
    if dict(st, seq=prior["seq"]) == prior:
        raise Fault("no-op", "result equals the prior state apart from seq")
    return st


def roster_rules(st):
    """sec. 7 (step 5)."""
    seen = set()
    for m in st["roster"]:
        for k in m["keys"]:
            kb = cbor_encode(k)
            if kb in seen:
                raise Fault("key-shared", "a key is under two members")
            seen.add(kb)
    w = cbor_encode(st["policy"]["witness"]["key"])
    ex = cbor_encode(st["policy"]["exit"]) if "exit" in st["policy"] else None
    if ex is not None and ex == w:
        raise Fault("exit-is-witness", "exit key is the witness key")
    if w in seen:
        raise Fault("witness-is-member-key", "witness key is a member key")
    if ex is not None and ex in seen:
        raise Fault("exit-is-member-key", "exit key is a member key")


def lockout(st):
    """sec. 8.4 (step 6). Returns a list of faults."""
    out = []
    for name, r in sorted(st["policy"]["rules"].items()):
        n = sum(1 for m in st["roster"] if r["role"] in m["roles"])
        if n == 0:
            out.append(("lockout-no-holder", "rule %s" % name))
            continue
        k = r["k"]
        if isinstance(k, int):
            if k == 0:
                out.append(("lockout-k-zero", "rule %s" % name))
                continue
            if k > n:
                out.append(("lockout-k-above-holders", "rule %s: k=%d, %d holders" % (name, k, n)))
            need = k
        elif k == "majority":
            need = n // 2 + 1
        else:
            need = n
        if need > 48:
            out.append(("lockout-over-48", "rule %s needs %d" % (name, need)))
    return out


# ---------------------------------------------------------------------------
# One entry (sec. 14 steps 1-8, and sec. 15 for an unreadable entry)
# ---------------------------------------------------------------------------

KIND_RULE = {"group.roster": "roster", "group.policy": "policy",
             "group.delegate": "delegate", "group.revoke": "revoke"}


def rule_need(rule, roster):
    """sec. 8: the number of members a rule needs, counted in roster."""
    n = sum(1 for m in roster if rule["role"] in m["roles"])
    k = rule["k"]
    if isinstance(k, int):
        return k
    return n // 2 + 1 if k == "majority" else n


def count_rule(name, rule, prior, supplied):
    """sec. 4.4, 8: the approvals of one rule. An approval is a signature
    by an old key; it counts once per member, toward each rule whose role
    the member held in the state before the entry. Returns a RuleCount
    tuple (name, role, need, approvers) where approvers maps a member XID
    to the set of its old keys (encoded) that signed."""
    owner = member_keys(prior["roster"])
    roles = {m["xid"]: set(m["roles"]) for m in prior["roster"]}
    approvers = {}
    for kb in supplied:
        x = owner.get(kb)
        if x is not None and rule["role"] in roles[x]:
            approvers.setdefault(x, set()).add(kb)
    return (name, rule["role"], rule_need(rule, prior["roster"]), approvers)


def affected_roles(prior, st):
    """sec. 8.3: roles whose holders differ, or a holder in both whose
    keys differ. Dropping a member affects every role it held."""
    b = {m["xid"]: m for m in prior["roster"]}
    a = {m["xid"]: m for m in st["roster"]}
    out = set()
    for role in {r for m in prior["roster"] + st["roster"] for r in m["roles"]}:
        hb = {x for x, m in b.items() if role in m["roles"]}
        ha = {x for x, m in a.items() if role in m["roles"]}
        if hb != ha:
            out.add(role)
            continue
        for x in hb:
            if {cbor_encode(k) for k in b[x]["keys"]} != {cbor_encode(k) for k in a[x]["keys"]}:
                out.add(role)
                break
    return out


def named_keys(st):
    """sec. 9.2 part 4: the keys a state names, encoded: every member's
    key, the witness key, and the exit key when there is one."""
    out = {cbor_encode(k) for m in st["roster"] for k in m["keys"]}
    out.add(cbor_encode(st["policy"]["witness"]["key"]))
    if "exit" in st["policy"]:
        out.add(cbor_encode(st["policy"]["exit"]))
    return out


def second_check(r, end, named):
    """sec. 9.2, the second check of a rival below the end of the chain,
    against the end state and the set of keys the chain names in any of
    its states (founding to end). None when all four parts hold, else why
    the rival is retired evidence."""
    pol = end["policy"]
    if r.settled["by"] == "witness":
        in_office = cbor_encode(pol["witness"]["key"]) == r.settle_key
    else:
        in_office = "exit" in pol and cbor_encode(pol["exit"]) == r.settle_key
    if not in_office:
        return "the %s key that settled it is not in office in the end state" % r.settled["by"]
    roster = {m["xid"]: m for m in end["roster"]}
    for name, role, need, approvers in r.rules:
        live = 0
        for x, keys in approvers.items():
            m = roster.get(x)
            if m is not None and role in m["roles"] and \
                    keys & {cbor_encode(k) for k in m["keys"]}:
                live += 1
        if live < need:
            return "rule %s: %d live approval(s), %d needed" % (name, live, need)
    # part 3, the other signatures by old keys the rival needed. The
    # proposer: the actor key is, in the end state, a key of the member
    # that held it in the state before the rival (no role asked, there or
    # here). Like part 2 it reads the end state and nothing between.
    if r.actor_member is not None:
        m = roster.get(r.actor_member)
        if m is None or r.actor_key not in {cbor_encode(k) for k in m["keys"]}:
            return "the proposer no longer holds the actor key"
    # Consent (sec. 8.5) to a role gained in a group.roster entry. A member
    # that signed with an added key on its seat was dropped from r.consents
    # in analyse (the consent test does not look at an added key again;
    # part 4 below tests every added key on its own). For
    # the rest, one of the old keys that signed, that the entry left with
    # the member, must still be held by that member in the end state. The
    # member is not asked to hold the gained role at the end (the text asks
    # only that it hold the key).
    for x, kept in r.consents:
        m = roster.get(x)
        if m is None or not (kept & {cbor_encode(k) for k in m["keys"]}):
            return "member %s's consent is not given again" % x.hex()[:12]
    # part 4: an added key of the rival that the chain names in any state
    # is, in the end state, a key of the member the rival gives it to. An
    # added key the chain names in no state is not tested. r.added_to is
    # empty for an unreadable rival (it has no added keys the verifier can
    # tell). The set is keys only; when and for whom a key was named is
    # not used. The test covers every named key, so a key the chain
    # names and never replaces (the witness in office, or another member's
    # key) also fails unless the end state gives it to the same member.
    # The standard says so since 2f89c00: "whether or not the chain ever
    # replaced the key".
    for kb, x in r.added_to.items():
        if kb not in named:
            continue
        m = roster.get(x)
        if m is None or kb not in {cbor_encode(k) for k in m["keys"]}:
            return "an added key the chain has named is not member %s's key in the end state" \
                % x.hex()[:12]
    return None


class Entry:
    """status: settled | pending | rejected | established | retired
    .step and .faults describe the first failing step."""

    def __init__(self, pos):
        self.pos = pos
        self.status = None
        self.step = None
        self.faults = []
        self.cause = None
        self.state = self.state_digest = self.entry_hash = None
        self.core_map = self.parsed = self.kind = self.body = None
        self.unreadable = False
        self.rules = []               # RuleCounts the first check applied
        self.settle_key = None        # encoded key that signed the receipt
        self.retired = None           # why the second check failed
        self.actor_key = None         # encoded actor key (sec. 9.2 part 3)
        self.actor_member = None      # XID holding it in the state before
        self.consents = []            # (xid, kept old keys that signed) per
                                      # member whose consent rests on old keys
        self.added_to = {}            # encoded added key -> XID of the member
                                      # whose seat it is on after (sec. 9.2 part 4)
        self.passed = []              # categories this entry passed

    def reject(self, step, faults):
        self.status, self.step, self.faults = "rejected", step, faults
        return self

    def reasons(self):
        return [c for c, _ in self.faults]


def check_supplied_keys(e, keys, sigs, digest, old, cand, actor):
    """sec. 4.4 and sec. 13 for the keys a bundle supplies. cand is None
    for an unreadable entry (sec. 15 check 2: a key that is not old is
    not counted and not a reason to reject)."""
    out = []
    if len(keys) != len(sigs):
        out.append(("signature-key-count", "%d keys for %d signatures" % (len(keys), len(sigs))))
    good = []
    for i, k in enumerate(keys):
        try:
            s_key(k, "keys[%d]" % i)
            good.append(k)
        except Fault as f:
            out.append((f.code, "supplied " + f.detail))
            good.append(None)
    enc = [_keysort(k) for k in keys]
    if len(set(enc)) != len(enc):
        out.append(("key-repeated", "a key is supplied twice"))
    if len(keys) == len(sigs):
        for i, (k, s) in enumerate(zip(good, sigs)):
            if k is not None:
                r = verify_strict(k, s, digest)
                if r is not None:
                    out.append(("signature-invalid", "signature %d: %s" % (i, r)))
    supplied = [cbor_encode(k) for k in good if k is not None]
    if cand is not None:
        for i, kb in enumerate(supplied):
            if kb not in cand:
                out.append(("signature-unattributable", "key %d is not a candidate key" % i))
    a = cbor_encode(actor)
    if a not in old:
        out.append(("actor-not-member", "actor is not a member key before the entry"))
    if a not in supplied:
        out.append(("actor-not-signer", "actor did not sign"))
    return out, supplied


def analyse(settled, pos, xid, prev):
    """One Settled record at sequence pos, against prev (the Entry at
    pos - 1, settled) or None at 0."""
    e = Entry(pos)
    e.settled = settled
    prior = prev.state if prev is not None else None
    pe = parse_signed_entry(settled["op"])
    e.parsed = pe
    if pe.core_map is not None:
        e.core_map = pe.core_map
        e.entry_hash = b3(entry_bytes_of(pe.core_map))
        e.sign_digest = sign_digest_of(pe.core_map)
    if pe.faults:
        return e.reject(1, pe.faults)
    e.passed.append("signed-entry-bytes")
    core, body = pe.core, pe.body
    e.kind = kind = core["kind"]
    if kind not in KINDS:
        if pos == 0:
            return e.reject(2, [("founding-unreadable", "kind %r" % kind)])
        e.unreadable = "kind %r" % kind
        return analyse_unreadable(e, settled, xid, prev)
    if kind == "group.policy" and pos > 0:
        c = classify_policy(body)
        if c == "unreadable":
            e.unreadable = "policy mech or visibility"
            return analyse_unreadable(e, settled, xid, prev)
        # a malformed policy entry is reported by the shape rule it breaks
        # (sec. 15), which is step 3: step 2 still runs first.
        malformed = c.split(":")[1] if c.startswith("malformed:") else None
    else:
        malformed = None
    # step 2: position and identity (sec. 14, "Three points")
    f2 = []
    if pos == 0:
        if kind != "group.found":
            return e.reject(2, [("kind-position", "first entry is %s" % kind)])
        p = body.get("policy") if isinstance(body, dict) else None
        if isinstance(p, dict):
            try:
                mech_ok = "mech" not in p or cbor_encode(p["mech"]) == MECH_V1_BYTES_STD
            except CborError:
                mech_ok = False
            if not mech_ok or ("visibility" in p and p["visibility"] != "public"):
                f2.append(("mechanism-unknown", "founding policy names a mech or visibility "
                           "v1 does not accept"))
        x = sha256(transcript("identikey/group/xid/v1", entry_bytes_of(pe.core_map)))
        if x != xid:
            f2.append(("xid-mismatch", "computed %s" % x.hex()))
    else:
        if kind == "group.found":
            return e.reject(2, [("kind-position", "group.found at %d" % pos)])
        # sec. 14 "Step 2 reads group and seq this way": only when the body
        # is a map, and each field on its own. group is compared when the
        # value under the text key "group" is a 32-byte string; seq when the
        # value under the text key "seq" is an unsigned integer that fits in
        # 64 bits. No other key stops either comparison, a key that is not
        # text included (the closed-map rule is step 3). A field absent or
        # of another shape is left to step 3.
        if isinstance(body, dict):
            g = body.get("group")
            if isinstance(g, bytes) and len(g) == 32 and g != xid:
                f2.append(("group-mismatch", "body.group is another XID"))
            sq = body.get("seq")
            if isinstance(sq, int) and 0 <= sq < 1 << 64 and sq != prior["seq"] + 1:
                f2.append(("seq-mismatch", "body.seq %d after %d" % (body["seq"], prior["seq"])))
        if core["parent-hashes"][0] != prev.entry_hash:
            f2.append(("parent-mismatch", "parent is not the predecessor's entry hash"))
    if f2:
        return e.reject(2, f2)
    e.passed.append("xid" if pos == 0 else "chain-linkage")
    # step 3
    if malformed:
        return e.reject(3, [(malformed, "sec. 15: malformed policy entry")])
    try:
        shape_body(kind, body)
    except Fault as f:
        return e.reject(3, [(f.code, f.detail)])
    e.passed.append("body-shape")
    e.body = body
    # step 4
    after = tentative_roster(prior, kind, body)
    old = member_keys(prior["roster"]) if prior else {}
    new = member_keys(after)
    # sec. 14: the added keys are the keys of the members in the founding
    # roster or in set that are not old keys.
    introduced = body["roster"] if kind == "group.found" else body.get("set", []) \
        if kind == "group.roster" else []
    added = {cbor_encode(k) for m in introduced for k in m["keys"]} - set(old)
    cand = set(old) | added
    actor_pool = old if prior else new
    f4, supplied = check_supplied_keys(e, settled["keys"], pe.sigs, e.sign_digest,
                                       actor_pool, cand, core["actor"])
    if len(after) > 256:
        f4.append(("limit-members", "%d members" % len(after)))
    for m in after:
        if len(m["keys"]) > 8:
            f4.append(("limit-member-keys", "a member has %d keys" % len(m["keys"])))
        if len(m["roles"]) > 64:
            f4.append(("limit-member-roles", "a member has %d roles" % len(m["roles"])))
    if prior is None:
        if len(new) > 64:
            f4.append(("limit-founding-keys", "%d keys" % len(new)))
    else:
        if len(added) > 16:
            f4.append(("limit-added-keys", "%d added keys" % len(added)))
        n_old = sum(1 for kb in supplied if kb in old)
        if n_old > 64:
            f4.append(("limit-old-signatures", "%d signatures by old keys" % n_old))
    if f4:
        return e.reject(4, f4)
    e.passed.append("signatures")
    # step 5
    try:
        st = apply_entry(prior, kind, body)
        roster_rules(st)
    except Fault as f:
        return e.reject(5, [(f.code, f.detail)])
    e.state = st
    e.state_digest = state_digest(st)
    # step 6: the rule for the kind (sec. 8), the role and key guard (sec.
    # 8.3), the lockout guard (sec. 8.4), acceptance (sec. 8.5). The
    # founding entry is counted by its own rule, which is met exactly when
    # every key signs (acceptance) and the lockout guard passes (sec. 8.1).
    f6 = []
    if prior is not None:
        rules = prior["policy"]["rules"]
        name = KIND_RULE[kind]
        if name not in rules:
            f6.append(("rule-absent", "no %s rule" % name))
        else:
            rc = count_rule(name, rules[name], prior, supplied)
            e.rules.append(rc)
            if len(rc[3]) < rc[2]:
                f6.append(("rule-not-met", "rule %s: %d of %d" % (name, len(rc[3]), rc[2])))
        if kind == "group.roster":
            aff = affected_roles(prior, st)
            for gname, r in sorted(rules.items()):
                if gname == name or r["role"] not in aff:
                    continue
                rc = count_rule(gname, r, prior, supplied)
                e.rules.append(rc)
                if len(rc[3]) < rc[2]:
                    f6.append(("guard-not-met", "rule %s on affected role %s: %d of %d" % (
                        gname, r["role"], len(rc[3]), rc[2])))
    f6 += lockout(st)
    before_roles = {m["xid"]: set(m["roles"]) for m in prior["roster"]} if prior else {}
    before_keys = {m["xid"]: {cbor_encode(k) for k in m["keys"]} for m in prior["roster"]} \
        if prior else {}
    sup = set(supplied)
    for m in st["roster"]:
        if set(m["roles"]) - before_roles.get(m["xid"], set()):
            after_keys = {cbor_encode(k) for k in m["keys"]}
            if not (after_keys & sup):
                f6.append(("acceptance-member-unsigned",
                           "member %s gains a role, unsigned by a key it holds after" % m["xid"].hex()[:12]))
            elif prior is not None and not (after_keys & added & sup):
                # sec. 9.2 part 3: this consent rests on old keys the entry
                # leaves with the member; the second check asks for one of
                # them again in the end state.
                e.consents.append((m["xid"], after_keys & before_keys.get(m["xid"], set()) & sup))
    if prior is not None:
        # sec. 9.2 part 4: each added key and the member the entry gives it to
        e.added_to = {cbor_encode(k): m["xid"] for m in st["roster"] for k in m["keys"]
                      if cbor_encode(k) in added}
        # sec. 9.2 part 3, the proposer: the member that holds actor before
        e.actor_key = cbor_encode(core["actor"])
        e.actor_member = old.get(e.actor_key)
    if added - sup:
        f6.append(("acceptance-key-unsigned", "%d added key(s) unsigned" % len(added - sup)))
    if f6:
        e.state = None
        return e.reject(6, f6)
    if prior is not None:
        e.passed.append("quorum")
    # step 7
    if e.state_digest != body["state"]:
        e.state = None
        return e.reject(7, [("state-digest-mismatch", "computed %s, body has %s" % (
            e.state_digest.hex(), body["state"].hex()))])
    e.passed.append("state-digest")
    # step 8
    e.cause = check_receipt(settled, e, prior, st, xid)
    if e.cause:
        e.status = "pending"
        return e
    e.passed.append("receipt")
    e.status = "settled"
    return e


def check_receipt(settled, e, prior, st, xid):
    """sec. 9, 9.4. None when the receipt is a settlement record."""
    by, t, sig = settled["by"], settled["time"], settled["receipt"]
    if by == "witness":
        key = (prior or st)["policy"]["witness"]["key"]
        label = "identikey/group/settle/v1"
    else:
        if e.kind != "group.policy" or prior is None:
            return "exit-not-admissible"
        p2, n2 = dict(prior["policy"]), dict(st["policy"])
        p2.pop("witness")
        n2.pop("witness")
        if p2 != n2 or st["grants"] != prior["grants"] or st["roster"] != prior["roster"] \
                or st["policy"]["witness"] == prior["policy"]["witness"]:
            return "exit-not-admissible"
        if "exit" not in prior["policy"]:
            return "exit-absent"
        key, label = prior["policy"]["exit"], "identikey/group/exit/v1"
    msg = transcript(label, xid, u64(st["seq"]), e.entry_hash, u64(t))
    e.receipt_transcript = msg
    e.settle_key = cbor_encode(key)
    if verify_strict(key, sig, msg) is not None:
        return "receipt-invalid"
    if prior is not None and t > e.body["exp"]:
        return "receipt-expired"
    return None


def analyse_unreadable(e, settled, xid, prev):
    """sec. 15 checks 1 to 4."""
    prior = prev.state
    pe = e.parsed
    # check 1 (parent; the sequence is the parent's plus one)
    if pe.core["parent-hashes"][0] != prev.entry_hash:
        return e.reject(2.1, [("parent-mismatch", "unreadable entry's parent")])
    seq = prior["seq"] + 1
    # check 2
    old = member_keys(prior["roster"])
    f, supplied = check_supplied_keys(e, settled["keys"], pe.sigs, e.sign_digest, old, None,
                                      pe.core["actor"])
    if f:
        return e.reject(2.2, f)
    e.passed.append("signatures")
    # sec. 9.2 part 3: the proposer is checked again for an unreadable
    # rival (check 2 of sec. 15); it has no consent the verifier can read.
    e.actor_key = cbor_encode(pe.core["actor"])
    e.actor_member = old.get(e.actor_key)
    # check 3: the signatures by old keys meet the policy rule before the
    # entry (supplied keys that are not old are not counted).
    rc = count_rule("policy", prior["policy"]["rules"]["policy"], prior, supplied)
    e.rules.append(rc)
    if len(rc[3]) < rc[2]:
        return e.reject(2.3, [("unreadable-not-approved", "policy rule: %d of %d" % (
            len(rc[3]), rc[2]))])
    e.passed.append("quorum")
    # check 4
    wkey = prior["policy"]["witness"]["key"]
    ok = settled["by"] == "witness" and verify_strict(
        wkey, settled["receipt"],
        transcript("identikey/group/settle/v1", xid, u64(seq), e.entry_hash,
                   u64(settled["time"]))) is None
    if not ok:
        return e.reject(2.4, [("unreadable-unsettled", e.unreadable)])
    e.settle_key = cbor_encode(wkey)
    e.passed.append("receipt")
    e.status = "established"
    return e


# ---------------------------------------------------------------------------
# Bundle (sec. 13) and the order for a bundle (sec. 14.1)
# ---------------------------------------------------------------------------

def bundle_shape(b):
    """sec. 13. None or a description."""
    if not isinstance(b, dict) or not all(isinstance(k, str) for k in b):
        return "LogBundle is not a map with text keys"
    if set(b) - {"v", "entries", "rival", "head"} or not {"v", "entries"} <= set(b):
        return "LogBundle keys"
    if not (isinstance(b["v"], int) and b["v"] == 1):
        return "v is not 1"
    if not isinstance(b["entries"], list) or not b["entries"]:
        return "entries empty or not an array"
    if "rival" in b and (not isinstance(b["rival"], list) or not b["rival"]):
        return "rival empty or not an array"
    for s in b["entries"] + b.get("rival", []):
        if not isinstance(s, dict) or set(s) != {"op", "keys", "by", "time", "receipt"}:
            return "Settled keys"
        if not isinstance(s["op"], bytes) or not isinstance(s["keys"], list) or not s["keys"] \
                or s["by"] not in ("witness", "exit") or not (isinstance(s["time"], int) and
                                                            0 <= s["time"] < 1 << 64) \
                or not isinstance(s["receipt"], bytes) or len(s["receipt"]) != 64:
            return "Settled value"
    if "head" in b:
        h = b["head"]
        if not isinstance(h, dict) or set(h) != {"seq", "entry", "time", "nonce", "sig"}:
            return "head keys"
        if not (isinstance(h["seq"], int) and h["seq"] >= 0 and isinstance(h["time"], int)
                and h["time"] >= 0 and isinstance(h["entry"], bytes) and len(h["entry"]) == 32
                and isinstance(h["nonce"], bytes) and len(h["nonce"]) == 32
                and isinstance(h["sig"], bytes) and len(h["sig"]) == 64):
            return "head value"
    return None


def head_faults(h, chain, xid, now, nonce):
    """sec. 10 for the bundle's head (step 7)."""
    settled = [e for e in chain if e.status == "settled"]
    last = len(settled) - 1
    if h["seq"] > last:
        return [("head-past-chain", "head at %d, last settled entry %d" % (h["seq"], last))]
    out = []
    target = chain[h["seq"]]
    if h["entry"] != target.entry_hash:
        out.append(("head-entry-mismatch", "head names another entry"))
    msg = transcript("identikey/group/head/v1", xid, u64(h["seq"]), h["entry"], u64(h["time"]),
                     h["nonce"])
    if verify_strict(target.state["policy"]["witness"]["key"], h["sig"], msg) is not None:
        out.append(("head-signature", "head does not verify under the witness at its sequence"))
    if h["time"] > now + 60:
        out.append(("head-future", "head %d s ahead" % (h["time"] - now)))
    if nonce is not None and h["nonce"] != nonce:
        out.append(("head-nonce", "nonce differs"))
    return out


GRANT_KEYS = {"v", "group", "holder", "scope", "nbf", "exp", "head_age", "salt"}


def grant_faults(gb, xid):
    """sec. 11 body rules. Returns (set of refusals, digest, body)."""
    digest = sha256(transcript("identikey/group/grant/v1", gb))
    try:
        g, canon = is_canonical(gb)
    except CborError:
        return {"grant-encoding"}, digest, None
    if not canon or depth(g) > MAX_DEPTH:
        return {"grant-encoding"}, digest, g
    out = set()
    if not isinstance(g, dict):
        return {"grant-shape"}, digest, g
    if any(k not in GRANT_KEYS for k in g):
        out.add("grant-unknown-key")
    if any(k not in g for k in GRANT_KEYS):
        out.add("grant-shape")
        return out, digest, g
    if g["v"] != 1:
        out.add("grant-version")
    for k in ("nbf", "exp", "head_age"):
        if not (isinstance(g[k], int) and 0 <= g[k] < 1 << 64):
            out.add("grant-shape")
    if not isinstance(g["group"], bytes) or not isinstance(g["salt"], bytes):
        out.add("grant-shape")
    else:
        if len(g["group"]) != 32 or len(g["salt"]) != 16:
            out.add("grant-length")
        elif g["group"] != xid:
            out.add("grant-group")
    if not (isinstance(g["holder"], dict) and all(isinstance(k, str) for k in g["holder"])):
        out.add("grant-shape")
    sc = g["scope"]
    if not (isinstance(sc, dict) and all(isinstance(k, str) for k in sc)
            and isinstance(sc.get("kind"), str)):
        out.add("grant-shape")
    if isinstance(g["head_age"], int) and g["head_age"] == 0:
        out.add("grant-head-age-zero")
    return out, digest, g


class Outcome:
    pass


def rec_encode(rec):
    return cbor_encode(rec)


def evaluate(inp, xid):
    """sec. 14.1 for one call."""
    o = Outcome()
    o.chain, o.rivals = [], []
    now = inp["now"]
    nonce = bytes.fromhex(inp["nonce"]) if inp["nonce"] else None
    rec = {"v": 1}
    if inp["stored"]:
        rec = cbor_decode(bytes.fromhex(inp["stored"]))
    rec0 = dict(rec)

    def finish(verdict, **kw):
        o.verdict = verdict
        for k, v in kw.items():
            setattr(o, k, v)
        for k in ("seq", "reasons", "cause", "entries", "state_digest", "entry_hash", "head"):
            if not hasattr(o, k):
                setattr(o, k, None)
        return o

    def pred_digest(seq):
        if seq is None or seq < 1 or seq - 1 >= len(o.chain):
            return None
        p = o.chain[seq - 1]
        return p.state_digest.hex() if p.status == "settled" else None

    def governs(r):
        c, u = r.get("conflict"), r.get("unsupported")
        if c is None and u is None:
            return None
        o.stored = r
        if u is not None and (c is None or u <= c["seq"]):
            return finish("reject", seq=u, reasons=["unsupported"], state_digest=pred_digest(u))
        return finish("conflict", seq=c["seq"], entries=[x.hex() for x in c["entries"]],
                      state_digest=pred_digest(c["seq"]))

    # step 1
    raw = bytes.fromhex(inp["bundle"]) if all(ch in "0123456789abcdef" for ch in inp["bundle"]) \
        and len(inp["bundle"]) % 2 == 0 else b"\xff"
    why = None
    bundle = None
    if inp.get("cap") is not None and len(raw) > inp["cap"]:
        why = "bundle-too-large"
    else:
        try:
            bundle, canon = is_canonical(raw)
            if not canon or depth(bundle) > MAX_DEPTH:
                why = "bundle-encoding"
            elif bundle_shape(bundle):
                why = "bundle-shape"
        except CborError:
            why = "bundle-encoding"
    o.bundle = bundle if why is None else None
    if why:
        o.stored = rec0
        return governs(rec) or finish("reject", reasons=[why])
    # step 2: the chain
    prev = None
    stop = None
    for i, s in enumerate(bundle["entries"]):
        e = analyse(s, i, xid, prev)
        o.chain.append(e)
        if e.status != "settled":
            stop = e
            break
        prev = e
    settled = [e for e in o.chain if e.status == "settled"]
    if stop is not None and stop.status == "rejected":
        o.stored = rec0
        return governs(rec) or finish("reject", seq=stop.pos, reasons=stop.reasons(),
                                      step=stop.step)
    all_settled = stop is None
    # step 2: the rivals (sec. 13), each checked against the state at its
    # parent, a settled entry the walk reached.
    by_hash = {e.entry_hash: e for e in settled}
    for j, s in enumerate(bundle.get("rival", [])):
        try:
            v = cbor_decode(s["op"])
            subj = v.value[0] if isinstance(v.value, list) else v
            ph = subj.value.value["parent-hashes"]
            parent = by_hash.get(ph[0]) if isinstance(ph, list) and len(ph) == 1 else None
        except Exception:
            parent = None
        if parent is None:
            o.rivals.append((j, None, None))
            continue
        seq = parent.pos + 1
        r = analyse(s, seq, xid, parent)
        if seq < len(o.chain) and r.entry_hash == o.chain[seq].entry_hash:
            o.rivals.append((j, seq, None))   # the chain's own entry: ignored
            continue
        o.rivals.append((j, seq, r))
    # step 3, the second check (sec. 9.2): a rival below the end of the
    # chain (its sequence is not past the chain's last settled entry) is
    # checked again against the end state, the state at that entry. One
    # that fails is retired evidence and is ignored. A rival whose parent
    # is the last settled entry is not below the end. Applied in every
    # bundle (sec. 13 "That holds in every bundle"); in a bundle whose
    # chain does not reach the record it changes nothing, since such a
    # rival could count only toward a finding. The end state is the bundle's
    # own chain, which may run past the stored tip (or exist with no record
    # at all); sec. 13 and 14.1 say so, though sec. 9.2 frames retirement
    # by what the verifier "has verified" (its stored tip).
    end = settled[-1] if settled else None
    # sec. 9.2 part 4: the keys the chain names in any state, from the
    # founding entry to the end state (its settled entries).
    named = set()
    for e in settled:
        named |= named_keys(e.state)
    for _, seq, r in o.rivals:
        if r is not None and r.status in ("settled", "established") and seq <= end.pos:
            why = second_check(r, end.state, named)
            if why:
                r.status, r.retired = "retired", why
            else:
                r.passed.append("second-check")
    srivals = [(seq, r) for _, seq, r in o.rivals if r is not None and r.status == "settled"]
    urivals = [(seq, r) for _, seq, r in o.rivals if r is not None and r.status == "established"]
    # step 3, the chain reaches the record: the stored tip entry, or with
    # no tip the stored head's entry, is a settled entry of the chain at its
    # sequence. A tip carried only as a rival does not reach. A record with
    # neither is reached by every chain.
    def in_chain(ref):
        return ref["seq"] < len(o.chain) and o.chain[ref["seq"]].status == "settled" \
            and o.chain[ref["seq"]].entry_hash == ref["entry"]
    if "tip" in rec0:
        o.reached = in_chain(rec0["tip"])
    elif "head" in rec0:
        o.reached = in_chain(rec0["head"])
    else:
        o.reached = True
    # step 4: merge the findings (none from a bundle that does not reach)
    conflicts, unsup = [], []
    if o.reached:
        bys = {}
        for e in settled:
            bys.setdefault(e.pos, set()).add(e.entry_hash)
        for seq, r in srivals:
            bys.setdefault(seq, set()).add(r.entry_hash)
        conflicts = sorted((s, sorted(h)[:2]) for s, h in bys.items() if len(h) >= 2)
        unsup = [stop.pos] if stop is not None and stop.status == "established" else []
        unsup += [s for s, _ in urivals]
    o.found_conflict = conflicts[0] if conflicts else None
    o.found_unsupported = min(unsup) if unsup else None
    rec = dict(rec)
    if o.found_conflict:
        s, pair = o.found_conflict
        if "conflict" not in rec or s < rec["conflict"]["seq"]:
            rec["conflict"] = {"seq": s, "entries": pair}
    if o.found_unsupported is not None:
        if "unsupported" not in rec or o.found_unsupported < rec["unsupported"]:
            rec["unsupported"] = o.found_unsupported
    # step 5
    g = governs(rec)
    if g:
        return g
    o.stored = rec0
    # step 6: a settled rival (or two) beside a pending entry
    if stop is not None and stop.status == "pending":
        if any(seq == stop.pos for seq, _ in srivals):
            return finish("reject", seq=stop.pos, reasons=["sibling-settled"])
    # A rival extends the chain only when every chain entry is settled and
    # the chain has no entry at its sequence. Several can (two settled
    # rivals after the last entry, in a bundle that does not reach the
    # record: the worked example of sec. 14.1). The one that is the tip at
    # step 7 is the stored tip when one of them is; otherwise a single
    # extending rival is.
    extending = [r for seq, r in srivals if all_settled and seq == len(o.chain)]
    ext = None
    if "tip" in rec0:
        ext = next((r for r in extending if r.pos == rec0["tip"]["seq"]
                    and r.entry_hash == rec0["tip"]["entry"]), None)
    if ext is None and len(extending) == 1:
        ext = extending[0]
    # step 7
    if "tip" in rec0:
        t = rec0["tip"]
        have = in_chain(t) or (ext is not None and ext.pos == t["seq"]
                               and ext.entry_hash == t["entry"])
        if not have:
            return finish("reject", reasons=["tip-rollback"])
    elif "head" in rec0:
        if not in_chain(rec0["head"]):
            return finish("reject", reasons=["head-rollback"])
    # step 8
    head = bundle.get("head")
    view = None
    if head is not None:
        hf = head_faults(head, o.chain, xid, now, nonce)
        if hf:
            return finish("reject", reasons=[c for c, _ in hf])
        # sec. 10: current when the verdict is accept, the head is over the
        # last entry, and no settled rival extends the chain.
        current = all_settled and not extending and head["seq"] == len(o.chain) - 1
        view = {"seq": head["seq"], "entry_hash": head["entry"].hex(), "time": head["time"],
                "age": max(0, now - head["time"]), "current": current}
    # step 9
    new = dict(rec0)
    if head is not None:
        sh = new.get("head")
        if sh is None or (head["seq"], head["time"]) > (sh["seq"], sh["time"]):
            new["head"] = {"seq": head["seq"], "entry": head["entry"], "time": head["time"]}
    if all_settled:
        tip = ext if ext is not None else o.chain[-1]
    else:
        tip = o.chain[stop.pos - 1] if stop.pos > 0 else None
    if tip is not None and ("tip" not in new or tip.pos > new["tip"]["seq"]):
        new["tip"] = {"seq": tip.pos, "entry": tip.entry_hash}
    o.stored = new
    o.ext = ext
    if all_settled:
        last = o.chain[-1]
        return finish("accept", seq=last.pos, entry_hash=last.entry_hash.hex(),
                      state_digest=last.state_digest.hex(), head=view)
    return finish("pending", seq=stop.pos, cause=stop.cause,
                  state_digest=(o.chain[stop.pos - 1].state_digest.hex() if stop.pos else None),
                  head=view)


def grant_result(o, inp, xid):
    """sec. 11 and the refusal names of sec. 17.1."""
    if not inp["grant"]:
        return None, None
    gb = bytes.fromhex(inp["grant"])
    if o.verdict == "pending":
        return {"live": False, "reasons": {"log-pending"}}, None
    if o.verdict == "conflict":
        return {"live": False, "reasons": {"group-conflict"}}, None
    if o.verdict == "reject":
        return {"live": False, "reasons": {"group-unsupported" if o.reasons == ["unsupported"]
                                           else "log-rejected"}}, None
    f, digest, g = grant_faults(gb, xid)
    if not f:
        head = o.bundle.get("head")
        if head is None:
            f.add("grant-no-head")
        else:
            if not o.head["current"]:
                f.add("grant-head-behind")
            st = o.chain[head["seq"]].state
            if digest not in st["grants"]:
                f.add("grant-not-standing")
            if o.head["age"] > g["head_age"]:
                f.add("grant-head-too-old")
        if not (g["nbf"] <= g["exp"] and g["nbf"] <= inp["now"] <= g["exp"]):
            f.add("grant-window")
    if f:
        return {"live": False, "reasons": f}, digest
    return {"live": True, "digest": digest.hex()}, digest


# ---------------------------------------------------------------------------
# Comparison with a step's expectation
# ---------------------------------------------------------------------------

def compare(o, exp, inp, xid):
    """Returns a list of (check, ok, detail)."""
    out = []
    ev = exp["verdict"]
    mine = "%s seq=%s %s" % (o.verdict, o.seq, ",".join(o.reasons or []) or o.cause or "")
    want = "%s seq=%s %s" % (ev, exp.get("seq"), exp.get("reason") or exp.get("cause") or "")
    ok = o.verdict == ev and o.seq == exp.get("seq")
    if ok and ev == "reject":
        ok = exp["reason"] in (o.reasons or [])
    if ok and ev == "pending":
        ok = o.cause == exp["cause"]
    if ok and ev == "conflict":
        ok = o.entries == exp["entries"]
    out.append(("verdict", ok, "computed %s; vector %s" % (mine, want)))
    vals = []
    if ev == o.verdict:
        if ev in ("accept", "pending", "conflict") or ev == "reject":
            vals.append(("state_digest", o.state_digest, exp.get("state_digest")))
        if ev == "accept":
            vals.append(("entry_hash", o.entry_hash, exp["entry_hash"]))
        if ev in ("accept", "pending"):
            vals.append(("head", o.head, exp["head"]))
    bad = [(n, a, b) for n, a, b in vals if a != b]
    if vals:
        out.append(("expect-values", not bad,
                    "; ".join("%s computed %r, vector %r" % x for x in bad) or
                    ", ".join(n for n, _, _ in vals)))
    gr, _ = grant_result(o, inp, xid)
    eg = exp.get("grant")
    if gr is not None or eg is not None:
        if gr is None or eg is None:
            ok = gr == eg
        elif eg.get("live"):
            ok = gr.get("live") and gr["digest"] == eg["digest"]
        else:
            ok = (not gr.get("live")) and eg["reason"] in gr["reasons"]
        out.append(("grant", ok, "computed %r; vector %r" % (
            gr if gr is None or gr.get("live") else sorted(gr["reasons"]), eg)))
    mine_rec = rec_encode(o.stored).hex()
    out.append(("stored-record", mine_rec == exp["stored"],
                "computed %s; vector %s" % (describe_rec(o.stored), describe_rec(
                    cbor_decode(bytes.fromhex(exp["stored"]))))))
    return out


def describe_rec(r):
    parts = []
    if "head" in r:
        parts.append("head@%d/%s/t%d" % (r["head"]["seq"], r["head"]["entry"].hex()[:8], r["head"]["time"]))
    if "tip" in r:
        parts.append("tip@%d/%s" % (r["tip"]["seq"], r["tip"]["entry"].hex()[:8]))
    if "conflict" in r:
        parts.append("conflict@%d[%s]" % (r["conflict"]["seq"],
                                          ",".join(x.hex()[:8] for x in r["conflict"]["entries"])))
    if "unsupported" in r:
        parts.append("unsupported@%d" % r["unsupported"])
    return "{" + " ".join(parts) + "}"


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------

class Results:
    def __init__(self):
        self.rows = []  # (file, case, check, status, detail)

    def add(self, f, case, check, status, detail=""):
        self.rows.append((f, case, check, status, detail))


def run_step(R, fname, cname, step):
    inp, exp = step["input"], step["expect"]
    xid = bytes.fromhex(inp["xid"])
    add = lambda check, status, detail="": R.add(fname, cname, check, status, detail)
    a = evaluate(inp, xid)
    # per-entry categories
    for e in a.chain + [r for _, _, r in a.rivals if r is not None]:
        for cat in e.passed:
            add(cat, "pass", "entry %d%s" % (e.pos, " (rival)" if e not in a.chain else ""))
    for check, ok, detail in compare(a, exp, inp, xid):
        add(check, "pass" if ok else "fail", detail)
    return a


# ---------------------------------------------------------------------------
# Intermediates
# ---------------------------------------------------------------------------

def check_intermediates(R, fname, case, a):
    inter = case.get("intermediate") or {}
    if not inter or a is None:
        return
    chain, bundle = a.chain, a.bundle
    step = case["steps"][0]
    xid = bytes.fromhex(step["input"]["xid"])
    # sec. 17: a name with no number is a value of the last entry of the
    # step's bundle; a number counts signatures in wire order or entries
    # by sequence.
    last = chain[-1] if chain else None

    for name, want in inter.items():
        m = re.match(r"^(.*?)_(\d+)$", name)
        base, idx = (m.group(1), int(m.group(2))) if m else (name, None)
        got = None
        try:
            pe = last.parsed
            if name == "core_map":
                got = last.core_map.hex()
            elif name == "entry_bytes":
                got = entry_bytes_of(last.core_map).hex()
            elif name == "entry_hash":
                got = last.entry_hash.hex()
            elif name in ("xid", "rival_xid"):
                got = sha256(transcript("identikey/group/xid/v1",
                                        entry_bytes_of(chain[0].core_map))).hex()
            elif name == "signed_entry":
                got = build_signed_entry(last.core_map, pe.sigs).hex()
            elif name == "sign_digest":
                got = sign_digest_of(last.core_map).hex()
            elif base == "key":
                got = cbor_encode(last.settled["keys"][idx]).hex()
            elif base == "signature":
                got = pe.sigs[idx].hex()
                if verify_strict(last.settled["keys"][idx], pe.sigs[idx], last.sign_digest):
                    got = "does-not-verify"
            elif base == "assertion_digest":
                got = assertion_digest(pe.sigs[idx]).hex()
            elif name == "state_bytes":
                got = state_bytes(last.state).hex()
            elif name == "state_digest":
                got = last.state_digest.hex()
            elif base == "state_digest":
                got = chain[idx].state_digest.hex()
            elif base == "entry_hash":
                got = chain[idx].entry_hash.hex()
            elif name == "witness_key":
                got = chain[-1].state["policy"]["witness"]["key"].hex()
            elif name == "exit_key":
                got = chain[-2].state["policy"]["exit"].hex()
            elif base in ("receipt_transcript", "exit_transcript"):
                r = chain[idx]
                label = "settle" if base == "receipt_transcript" else "exit"
                got = transcript("identikey/group/%s/v1" % label, xid, u64(idx), r.entry_hash,
                                 u64(r.settled["time"])).hex()
            elif base in ("receipt", "exit_receipt"):
                r = chain[idx]
                got = r.settled["receipt"].hex() if r.status == "settled" else "does-not-verify"
            elif name == "head_transcript":
                h = bundle["head"]
                got = transcript("identikey/group/head/v1", xid, u64(h["seq"]), h["entry"],
                                 u64(h["time"]), h["nonce"]).hex()
            elif name == "head_sig":
                h = bundle["head"]
                got = h["sig"].hex() if not head_faults(h, chain, xid, step["input"]["now"], None) \
                    else "does-not-verify"
            elif name == "grant_body":
                got = cbor_encode(cbor_decode(bytes.fromhex(step["input"]["grant"]))).hex()
            elif name == "grant_preimage":
                got = transcript("identikey/group/grant/v1", bytes.fromhex(step["input"]["grant"])).hex()
            elif name == "grant_digest":
                got = sha256(transcript("identikey/group/grant/v1",
                                        bytes.fromhex(step["input"]["grant"]))).hex()
        except Exception:
            got = None
        check = "intermediate"
        if got is None:
            R.add(fname, case["name"], check, "not checked", name + ": could not compute")
        elif got == want:
            R.add(fname, case["name"], check, "pass", name)
        else:
            R.add(fname, case["name"], check, "fail", "%s: computed %s, vector %s" % (
                name, got[:80], want[:80]))


# ---------------------------------------------------------------------------
# Names (sec. 17.1)
# ---------------------------------------------------------------------------

def load_names(std_path):
    """The three tables of sec. 17.1, read from the standard."""
    text = open(std_path, encoding="utf-8").read()
    sec = text.split("### 17.1 Names", 1)[1].split("\n## 18", 1)[0]
    tables, cur = {}, None
    for line in sec.splitlines():
        if line.startswith("**Rejections.**"):
            cur = "reason"
        elif line.startswith("**Pending causes.**"):
            cur = "cause"
        elif line.startswith("**Grant refusals.**"):
            cur = "grant"
        m = re.match(r"^\| `([a-z0-9-]+)` \|", line)
        if m and cur:
            tables.setdefault(cur, []).append(m.group(1))
    return tables


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------

def run_file(R, path, names, used):
    fname = os.path.basename(path)
    with open(path) as fh:
        d = json.load(fh)
    if d.get("format") != "identikey-group-v1-vectors/1":
        R.add(fname, "-", "format", "fail", "unknown format %r" % d.get("format"))
        return
    named = d.get("seeds", {}).get("named", {})
    bad = [n for n, s in named.items() if seed_public(s["seed"]).hex() != s["public"]]
    R.add(fname, "-", "seeds", "fail" if bad else "pass",
          ("public keys differ for " + ", ".join(bad)) if bad else "%d seed keys" % len(named))
    for case in d["cases"]:
        first = None
        for si, step in enumerate(case["steps"]):
            cname = case["name"] + ("" if len(case["steps"]) == 1 else " [step %d]" % (si + 1))
            exp = step["expect"]
            for kind, val in (("reason", exp.get("reason")), ("cause", exp.get("cause")),
                              ("grant", (exp.get("grant") or {}).get("reason"))):
                if val is not None:
                    used.setdefault(kind, set()).add(val)
                    ok = val in names.get(kind, [])
                    R.add(fname, cname, "names", "pass" if ok else "fail",
                          "%s %s %s sec. 17.1" % (kind, val, "in" if ok else "NOT in"))
            try:
                a = run_step(R, fname, cname, step)
            except Exception as x:  # a crash is a failed check, not a pass
                import traceback
                R.add(fname, cname, "script", "fail", "exception %s: %s | %s" % (
                    type(x).__name__, x, traceback.format_exc().strip().splitlines()[-3]))
                a = None
            if si == 0:
                first = a
        check_intermediates(R, fname, case, first)


def main(argv):
    verbose = "-v" in argv
    files = [a for a in argv if not a.startswith("-")]
    here = os.path.dirname(os.path.abspath(__file__))
    if not files:
        files = sorted(glob.glob(os.path.join(here, "group-v1", "*.json")))
    R = Results()
    names = load_names(os.path.join(here, "..", "identikey-group-v1.md"))
    R.add("(standard)", "-", "mech-bytes",
          "pass" if cbor_encode(MECH_V1) == MECH_V1_BYTES_STD and len(MECH_V1_BYTES_STD) == 59
          and cbor_encode("public") == VIS_V1_BYTES_STD else "fail",
          "sec. 15: the 59 bytes of the v1 mech map and the bytes of \"public\"")
    used = {}
    for p in files:
        run_file(R, p, names, used)
    from collections import OrderedDict
    per = OrderedDict()
    for f, case, check, status, detail in R.rows:
        per.setdefault(f, OrderedDict()).setdefault(check, []).append((status, case, detail))
    totals, nfail = {}, 0
    for f, checks in per.items():
        print(f)
        for check, items in checks.items():
            cnt = {s: sum(1 for x in items if x[0] == s) for s in ("pass", "fail", "not checked")}
            t = totals.setdefault(check, {"pass": 0, "fail": 0, "not checked": 0, "files": 0})
            t["files"] += 1
            for s, n in cnt.items():
                t[s] += n
            nfail += cnt["fail"]
            print("  %-18s pass %4d  fail %3d  not checked %3d" % (
                check, cnt["pass"], cnt["fail"], cnt["not checked"]))
            for status, case, detail in items:
                if status != "pass" or verbose:
                    print("      %s: [%s] %s" % (status.upper(), case, detail))
    print()
    print("TOTAL over %d files" % (len(per) - 1))
    for check, cnt in sorted(totals.items()):
        print("  %-18s files %3d  pass %5d  fail %4d  not checked %4d" % (
            check, cnt["files"], cnt["pass"], cnt["fail"], cnt["not checked"]))
    if len(files) > 1:
        print()
        for kind in ("reason", "cause", "grant"):
            unused = [n for n in names.get(kind, []) if n not in used.get(kind, set())]
            print("sec. 17.1 %s names used by no vector: %s" % (kind, ", ".join(unused) or "none"))
    print("FAILED CHECKS: %d" % nfail)
    return 1 if nfail else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
