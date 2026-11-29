#!/usr/bin/env python3
"""Independent check of the IdentiKey Group v1 test vectors.

What this is
    A second implementation of the byte-level constructions of
    docs/standards/identikey-group-v1.md, run against every file in
    docs/standards/vectors/group-v1/. It recomputes the group XID (sec. 3),
    the core map, entry bytes, entry_hash and sign_digest (sec. 4.1, 4.2),
    the signed entry bytes and assertion digests (sec. 4.3), checks every
    signature under the strict Ed25519 profile (sec. 2.1, 4.4), replays the
    chain (sec. 6) and recomputes every state digest (sec. 5.1), the
    receipt, exit receipt and head transcripts and signatures (sec. 9, 9.4,
    10) and the grant digest (sec. 11), and compares each with the vectors.

    It was written from the standard's text (and the documents it cites,
    RFC 8032 and RFC 8949) without reading the Rust implementation in
    crates/identikey-group or crates/identikey-log, its tests, or its
    design notes. CBOR is decoded and encoded by the small code below, not
    by a library.

    It is not a verdict engine. Quorum counting (sec. 8 rules, the role
    and key guard of sec. 8.3), the stored-record logic and freeze
    bookkeeping are not implemented. A case whose expected fault needs one
    of those is reported as "not checked" with the reason.

How to run
    python3 -m venv /some/scratch/venv
    /some/scratch/venv/bin/pip install cryptography blake3
    /some/scratch/venv/bin/python docs/standards/vectors/check_group_v1.py [-v] [file.json ...]

    With no file arguments it reads every file in group-v1/ next to this
    script. -v prints every individual check. Exit status is 1 if any
    check fails, else 0.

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
# Signed entry (sec. 4.1 - 4.3)
# ---------------------------------------------------------------------------

KINDS = ("group.found", "group.roster", "group.policy", "group.delegate",
         "group.revoke")
CORE_KEYS = {"hlc", "body", "kind", "type", "actor", "parent-hashes",
             "format-version"}
SIGNED_PRED_DIGEST = sha256(bytes.fromhex("d99c4003"))  # 'signed' as tag 40000


def array_header(n):
    """sec. 4.3: dCBOR array header for n items."""
    return _head(4, n)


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
    return (bytes.fromhex("d8c8") + array_header(1 + len(asr)) +
            entry_bytes_of(core_map) + b"".join(assertion_bytes(s) for s in asr))


class Fault(Exception):
    def __init__(self, code, detail=""):
        Exception.__init__(self, code)
        self.code, self.detail = code, detail


class ParsedEntry:
    pass


def parse_signed_entry(op):
    """Decode a signed entry. Returns ParsedEntry with .faults (list of
    (code, detail)) and, when recoverable, .core, .core_map, .sigs."""
    e = ParsedEntry()
    e.op, e.faults, e.core, e.core_map, e.sigs = op, [], None, None, []
    e.rebuilt = None
    if len(op) > 65536:
        e.faults.append(("entry-too-large", "%d bytes" % len(op)))
    try:
        v = cbor_decode(op)
    except CborError as x:
        e.faults.append(("entry-encoding", "not CBOR: %s" % x))
        return e
    if isinstance(v, Tag) and v.tag == 200 and isinstance(v.value, Tag) and \
            v.value.tag == 201 and isinstance(v.value.value, dict):
        # Bare entry bytes, not wrapped: an entry with no signature at all.
        # sec. 4.3 does not say how n = 0 is written (see the report).
        e.faults.append(("entry-unsigned", "bare entry bytes, no signature envelope"))
        e.core = v.value.value
        try:
            e.core_map = cbor_encode(e.core)
        except CborError:
            pass
        return e
    if not (isinstance(v, Tag) and v.tag == 200 and isinstance(v.value, list)
            and len(v.value) >= 1):
        e.faults.append(("entry-encoding", "not tag 200 around an array"))
        return e
    subj, rest = v.value[0], v.value[1:]
    if isinstance(subj, bytes):
        e.faults.append(("entry-elided", "content is an elided digest"))
    elif isinstance(subj, Tag) and subj.tag == 200:
        inner = subj.value
        if isinstance(inner, Tag) and inner.tag == 201 and isinstance(inner.value, dict):
            e.core = inner.value
        elif isinstance(inner, list):
            # the wrapped content is itself a node: it carries assertions
            elided = any(isinstance(a, bytes) for a in inner[1:])
            e.faults.append(("entry-elided" if elided else "entry-assertion",
                             "content carries %d assertion(s)%s" %
                             (len(inner) - 1, ", elided" if elided else "")))
            if inner and isinstance(inner[0], Tag) and inner[0].tag == 201 \
                    and isinstance(inner[0].value, dict):
                e.core = inner[0].value
        else:
            e.faults.append(("entry-encoding", "wrapped content is not a leaf"))
    else:
        e.faults.append(("entry-encoding", "first element is not the wrapped content"))
    if not rest:
        e.faults.append(("entry-unsigned", "no signature assertion"))
    algs_ok = True
    for a in rest:
        if isinstance(a, bytes):
            e.faults.append(("entry-elided", "assertion elided"))
            algs_ok = False
            continue
        if not (isinstance(a, dict) and len(a) == 1 and 3 in a):
            e.faults.append(("entry-assertion", "assertion with another predicate"))
            algs_ok = False
            continue
        obj = a[3]
        if not (isinstance(obj, Tag) and obj.tag == 201 and
                isinstance(obj.value, Tag) and obj.value.tag == 40020):
            e.faults.append(("signature-algorithm", "'signed' object is not a tag-40020 signature"))
            algs_ok = False
            continue
        s = obj.value.value
        if isinstance(s, list) and len(s) == 2 and s[0] == 2 and isinstance(s[1], bytes) \
                and len(s[1]) == 64:
            e.sigs.append(s[1])
        else:
            e.faults.append(("signature-algorithm", "signature is not Ed25519 [2, bstr .size 64]: %r"
                             % (s[0] if isinstance(s, list) and s else type(s).__name__)))
            algs_ok = False
    if e.core is not None:
        try:
            e.core_map = cbor_encode(e.core)
        except CborError:
            e.faults.append(("entry-encoding", "core map does not encode"))
    if e.core_map is not None and algs_ok and e.sigs and \
            not any(c in ("entry-elided", "entry-assertion") for c, _ in e.faults):
        e.rebuilt = build_signed_entry(e.core_map, e.sigs)
        if e.rebuilt != op:
            if len(set(e.sigs)) != len(e.sigs):
                e.faults.append(("signature-repeated", "one assertion appears twice"))
            elif e.sigs != sorted(e.sigs, key=assertion_digest):
                e.faults.append(("signature-order", "assertions not in ascending digest order"))
            else:
                e.faults.append(("entry-encoding", "bytes differ from the sec. 4.3 rebuild"))
    if e.core is not None:
        check_core(e)
    return e


def check_core(e):
    c = e.core
    if set(c.keys()) != CORE_KEYS:
        e.faults.append(("entry-core", "core map keys %s" % sorted(map(str, c.keys()))))
        return
    hlc = c["hlc"]
    ok = (isinstance(hlc, list) and len(hlc) == 2 and
          all(isinstance(x, int) and x >= 0 for x in hlc) and
          isinstance(c["body"], bytes) and isinstance(c["kind"], str) and
          c["type"] == "ball.action" and isinstance(c["actor"], bytes) and
          len(c["actor"]) == 32 and c["format-version"] == 4 and
          isinstance(c["parent-hashes"], list))
    if not ok:
        e.faults.append(("entry-core", "core map value of the wrong type"))
        return
    ph = c["parent-hashes"]
    if not all(isinstance(p, bytes) and len(p) == 32 for p in ph):
        e.faults.append(("entry-parents", "parent hash not 32 bytes"))
        return
    want = 0 if c["kind"] == "group.found" else 1
    if len(ph) != want:
        e.faults.append(("entry-parents", "%d parent hashes" % len(ph)))


# ---------------------------------------------------------------------------
# Bodies, shape rules (sec. 5, 5.2), mechanisms (sec. 5.3)
# ---------------------------------------------------------------------------

ROLE_RE = re.compile(r"^[a-z0-9-]{1,32}$")
MECH_V1 = {"auth": "quorum-v1", "settle": "witness-v1", "anchor": "none",
           "release": "none"}


class Unreadable(Exception):
    pass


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
    if not (isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 1 << 64):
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
        if set(v.keys()) == {"alg", "key"} and isinstance(v.get("alg"), str):
            if v["alg"] == "ed25519":
                raise Fault("key-ed25519-map", where + " is Ed25519 written as a map")
            raise Fault("key-tagged-form", "%s is tagged form alg=%r" % (where, v["alg"]))
        raise Fault("shape-type", where + " is neither a key nor a key map")
    if not isinstance(v, bytes):
        raise Fault("shape-type", where + " is not a key")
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
    if len(m["keys"]) > 8:
        raise Fault("limit-member-keys", "%s has %d keys" % (where, len(m["keys"])))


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
        raise Fault("threshold-form", "%s.k is %r" % (where, type(k).__name__))
    s_role(r["role"], where + ".role")


def policy_mech_known(p):
    """sec. 15: read mech and visibility before anything else.
    Returns None when known, else a description of the unknown value."""
    if not isinstance(p, dict):
        return None
    mech = p.get("mech")
    if isinstance(mech, dict):
        for slot, val in mech.items():
            if slot in MECH_V1 and val != MECH_V1[slot]:
                return "mech.%s = %r" % (slot, val)
    vis = p.get("visibility")
    if vis is not None and vis != "public":
        return "visibility = %r" % (vis,)
    return None


def s_policy(p, where):
    s_map(p, ("mech", "rules", "witness", "visibility"), ("exit",), where)
    s_map(p["mech"], tuple(MECH_V1), (), where + ".mech")
    for slot, val in MECH_V1.items():
        if p["mech"][slot] != val:
            raise Fault("mechanism-unknown", "%s.mech.%s = %r" % (where, slot, p["mech"][slot]))
    if p["visibility"] != "public":
        raise Fault("mechanism-unknown", where + ".visibility")
    s_map(p["rules"], ("roster", "policy"), ("delegate", "revoke"), where + ".rules")
    for name, r in p["rules"].items():
        s_rule(r, "%s.rules.%s" % (where, name))
    s_map(p["witness"], ("key",), (), where + ".witness")
    s_key(p["witness"]["key"], where + ".witness.key")
    if "exit" in p:
        s_key(p["exit"], where + ".exit")


def s_digests(v, where, required):
    if not isinstance(v, list):
        raise Fault("shape-type", where + " is not an array")
    for d in v:
        s_bstr(d, 32, where + "[]")
    if v or not required:
        s_array(v, where, required, lambda d: d)


def parse_body(kind, body_bytes, seq_index):
    """Decode and shape-check a body. Raises Fault or Unreadable."""
    try:
        body, canon = is_canonical(body_bytes)
    except CborError as x:
        raise Fault("body-encoding", "body is not CBOR: %s" % x)
    if kind not in KINDS:
        raise Unreadable("kind %r" % kind)
    if kind == "group.policy" and isinstance(body, dict):
        u = policy_mech_known(body.get("policy"))
        if u:
            raise Unreadable(u)
    if not canon:
        raise Fault("body-encoding", "body is not deterministic CBOR")
    if kind == "group.found":
        s_map(body, ("v", "salt", "roster", "policy", "state"), (), "body")
        if body["v"] != 1:
            raise Fault("shape-version", "v = %r" % (body["v"],))
        s_bstr(body["salt"], 16, "body.salt")
        s_members(body["roster"], "body.roster", True)
        s_policy(body["policy"], "body.policy")
        s_bstr(body["state"], 32, "body.state")
        return body
    common = ("group", "seq", "exp")
    if kind == "group.roster":
        s_map(body, common + ("state",), ("set", "drop"), "body")
        if "set" in body:
            s_members(body["set"], "body.set", False)
        if "drop" in body:
            s_digests(body["drop"], "body.drop", False)
    elif kind == "group.policy":
        s_map(body, common + ("policy", "state"), ("keep",), "body")
        s_policy(body["policy"], "body.policy")
        if "keep" in body:
            s_digests(body["keep"], "body.keep", False)
    else:
        s_map(body, common + ("grant", "state"), (), "body")
        s_bstr(body["grant"], 32, "body.grant")
    s_bstr(body["group"], 32, "body.group")
    s_uint(body["seq"], "body.seq")
    s_uint(body["exp"], "body.exp")
    s_bstr(body["state"], 32, "body.state")
    return body


# ---------------------------------------------------------------------------
# Replay (sec. 6), roster rules (sec. 7), lockout (sec. 8.4), limits (5.4)
# ---------------------------------------------------------------------------

def state_bytes(st):
    return cbor_encode(st)


def state_digest(st):
    return sha256(state_bytes(st))


def member_keys(st):
    """{key bytes(dCBOR) -> member xid}"""
    out = {}
    for m in st["roster"]:
        for k in m["keys"]:
            out[cbor_encode(k)] = m["xid"]
    return out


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
        setx = {m["xid"] for m in sets}
        if setx & set(drops):
            raise Fault("roster-set-and-drop", "an xid is in set and drop")
        cur = {m["xid"]: m for m in prior["roster"]}
        for d in drops:
            if d not in cur:
                raise Fault("roster-drop-absent", "drop %s names no member" % d.hex()[:16])
        for m in sets:
            if cur.get(m["xid"]) == m:
                raise Fault("roster-set-unchanged", "set member identical to present")
        for d in drops:
            del cur[d]
        for m in sets:
            cur[m["xid"]] = m
        st["roster"] = [cur[x] for x in sorted(cur)]
        before, after = member_keys(prior), {}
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
        st["grants"] = sorted(prior["grants"] + [body["grant"]])
    elif kind == "group.revoke":
        if body["grant"] not in prior["grants"]:
            raise Fault("revoke-not-standing", "digest not standing")
        st["grants"] = [g for g in prior["grants"] if g != body["grant"]]
    if dict(st, seq=prior["seq"]) == prior:
        raise Fault("no-op", "result equals the prior state apart from seq")
    return st


def roster_rules(st):
    """sec. 7, sec. 5.4 roster size, sec. 8.4 lockout."""
    seen = set()
    for m in st["roster"]:
        for k in m["keys"]:
            kb = cbor_encode(k)
            if kb in seen:
                raise Fault("key-shared", "a key is under two members")
            seen.add(kb)
    if len(st["roster"]) > 256:
        raise Fault("limit-roster", "%d members" % len(st["roster"]))
    w = cbor_encode(st["policy"]["witness"]["key"])
    ex = cbor_encode(st["policy"]["exit"]) if "exit" in st["policy"] else None
    if ex is not None and ex == w:
        raise Fault("exit-is-witness", "exit key is the witness key")
    if w in seen:
        raise Fault("witness-is-member-key", "witness key is a member key")
    if ex is not None and ex in seen:
        raise Fault("exit-is-member-key", "exit key is a member key")
    for name, r in sorted(st["policy"]["rules"].items()):
        n = sum(1 for m in st["roster"] if r["role"] in m["roles"])
        if n == 0:
            raise Fault("lockout-no-holder", "rule %s: role %r has no holder" % (name, r["role"]))
        k = r["k"]
        if isinstance(k, int):
            if k == 0:
                raise Fault("lockout-k-zero", "rule %s" % name)
            if k > n:
                raise Fault("lockout-k-above-holders", "rule %s: k=%d, %d holders" % (name, k, n))
            need = k
        elif k == "majority":
            need = n // 2 + 1
        else:
            need = n
        if need > 48:
            raise Fault("lockout-over-48", "rule %s needs %d" % (name, need))


def roles_by_member(st):
    return {m["xid"]: set(m["roles"]) for m in st["roster"]} if st else {}


# ---------------------------------------------------------------------------
# Per-entry analysis (sec. 14 steps 1-5, 7 and 8; step 6 quorum excluded)
# ---------------------------------------------------------------------------

class EntryResult:
    pass


def analyse_entry(settled, index, xid, prev):
    """prev: None for position 0, else the EntryResult of the predecessor
    (its .state and .entry_hash). Returns an EntryResult with .faults
    (list of (code, detail)), .receipt (None or cause), .state, etc."""
    r = EntryResult()
    r.index, r.faults, r.state, r.receipt = index, [], None, None
    r.entry_hash = r.sign_digest = r.core_map = None
    r.kind, r.body, r.unreadable = None, None, None
    r.notes = []
    prior = prev.state if prev is not None else None
    r.settled = settled
    if not isinstance(settled, dict) or set(settled) != {"op", "keys", "by", "time", "receipt"} \
            or not isinstance(settled.get("op"), bytes) or not isinstance(settled.get("keys"), list) \
            or not isinstance(settled.get("receipt"), bytes) or not isinstance(settled.get("time"), int):
        r.faults.append(("bundle-shape", "Settled record malformed"))
        return r
    pe = parse_signed_entry(settled["op"])
    r.parsed = pe
    r.faults.extend(pe.faults)
    if pe.core_map is None:
        return r
    r.core_map = pe.core_map
    r.entry_hash = b3(entry_bytes_of(pe.core_map))
    r.sign_digest = sign_digest_of(pe.core_map)
    if any(c in ("entry-core", "entry-encoding") for c, _ in pe.faults):
        return r
    core = pe.core
    r.kind = core["kind"]
    # sec. 14 step 2 / sec. 4: position and linkage
    if index == 0 and r.kind != "group.found":
        r.faults.append(("kind-position", "first entry is %s" % r.kind))
        return r
    if index > 0 and r.kind == "group.found":
        r.faults.append(("kind-position", "group.found at position %d" % index))
        return r
    if index == 0:
        r.xid = sha256(transcript("identikey/group/xid/v1", entry_bytes_of(pe.core_map)))
        if r.xid != xid:
            r.faults.append(("xid-mismatch", "computed %s" % r.xid.hex()))
    else:
        ph = core["parent-hashes"]
        if len(ph) == 1 and (prev.entry_hash is None or ph[0] != prev.entry_hash):
            r.faults.append(("parent-mismatch", "parent %s, predecessor %s" % (
                ph[0].hex()[:16], prev.entry_hash.hex()[:16] if prev.entry_hash else None)))
    # signatures under supplied keys (sec. 4.4 first bullet), keys well formed
    keys = settled["keys"]
    sigs = pe.sigs
    key_bytes = []
    if len(keys) != len(sigs) and not any(c in ("signature-algorithm", "signature-repeated",
                                                "entry-elided", "entry-unsigned")
                                          for c, _ in pe.faults):
        r.faults.append(("bundle-shape", "%d keys for %d signatures" % (len(keys), len(sigs))))
    for i, k in enumerate(keys):
        try:
            s_key(k, "keys[%d]" % i)
        except Fault as f:
            r.faults.append((f.code, f.detail))
            key_bytes.append(None)
            continue
        key_bytes.append(k)
    kb_enc = [cbor_encode(k) for k in keys if isinstance(k, (bytes, dict))]
    if len(set(kb_enc)) != len(kb_enc):
        r.faults.append(("key-repeated", "a key is supplied twice"))
    r.sig_ok = []
    for i, (k, s) in enumerate(zip(key_bytes, sigs)):
        if k is None:
            r.sig_ok.append(False)
            continue
        f = verify_strict(k, s, r.sign_digest)
        r.sig_ok.append(f is None)
        if f is not None:
            r.faults.append(("signature-invalid", "signature %d: %s" % (i, f)))
    # body
    try:
        body = parse_body(r.kind, core["body"], index)
    except Unreadable as u:
        r.unreadable = str(u)
        analyse_unreadable(r, prev, xid, key_bytes)
        return r
    except Fault as f:
        r.faults.append((f.code, f.detail))
        return r
    r.body = body
    if index > 0:
        if body["group"] != xid:
            r.faults.append(("group-mismatch", "body.group is another XID"))
        if prior is None:
            r.faults.append(("seq-mismatch", "no accepted predecessor"))
            return r
        if body["seq"] != prior["seq"] + 1:
            r.faults.append(("seq-mismatch", "body.seq %d after %d" % (
                body["seq"], prior["seq"])))
    # replay
    try:
        st = apply_entry(prior, r.kind, body)
        roster_rules(st)
    except Fault as f:
        r.faults.append((f.code, f.detail))
        return r
    r.state = st
    r.state_digest = state_digest(st)
    if r.state_digest != body["state"]:
        r.faults.append(("state-digest-mismatch", "computed %s, body has %s" % (
            r.state_digest.hex(), body["state"].hex())))
    # candidate keys, actor, acceptance, limits (sec. 4.4, 5.4, 8.5)
    old = member_keys(prior) if prior else {}
    new = member_keys(st)
    added = {k for k in new if k not in old}
    supplied = [cbor_encode(k) for k in key_bytes if k is not None]
    for i, kb in enumerate(supplied):
        if kb not in old and kb not in added:
            r.faults.append(("signature-unattributable", "key %d is not a candidate key" % i))
    actor_enc = cbor_encode(core["actor"])
    actor_pool = old if prior else new
    if actor_enc not in actor_pool or actor_enc not in supplied:
        r.faults.append(("actor-not-signer", "actor is not a member key that signed"))
    unsigned = added - set(supplied)
    before_roles, after_roles = roles_by_member(prior), roles_by_member(st)
    gainers = [x for x, rs in after_roles.items() if rs - before_roles.get(x, set())]
    xkeys = {m["xid"]: {cbor_encode(k) for k in m["keys"]} for m in st["roster"]}
    for x in gainers:
        if not (xkeys[x] & set(supplied)):
            r.faults.append(("acceptance-member-unsigned", "member %s gains a role, unsigned" % x.hex()[:12]))
    if unsigned:
        r.faults.append(("acceptance-key-unsigned", "%d added key(s) unsigned" % len(unsigned)))
    if prior is None:
        if len(new) > 64:
            r.faults.append(("limit-founding-keys", "%d keys" % len(new)))
    else:
        if len(added) > 16:
            r.faults.append(("limit-added-keys", "%d added keys" % len(added)))
        n_old = sum(1 for kb in supplied if kb in old)
        if n_old > 64:
            r.faults.append(("limit-old-signatures", "%d signatures by old keys" % n_old))
    # receipt (sec. 9, 9.4)
    r.receipt = check_receipt(settled, r, prior, st, xid)
    return r


def check_receipt(settled, r, prior, st, xid):
    """None when the receipt is a settlement record, else its cause."""
    by, t, sig = settled["by"], settled["time"], settled["receipt"]
    seq = st["seq"]
    if by == "witness":
        pol = (prior or st)["policy"]
        key, label = pol["witness"]["key"], "identikey/group/settle/v1"
    elif by == "exit":
        # sec. 9.4: admissible on one kind of entry only. The founding
        # entry is "any other entry". (Which cause name wins when the prior
        # policy also lacks an exit key is not fixed by the standard.)
        if r.kind != "group.policy" or prior is None:
            return "exit-not-admissible"
        if "exit" not in prior["policy"]:
            return "exit-absent"
        p2 = dict(prior["policy"])
        n2 = dict(st["policy"])
        p2.pop("witness")
        n2.pop("witness")
        if r.kind != "group.policy" or p2 != n2 or st["grants"] != prior["grants"] \
                or st["roster"] != prior["roster"] or \
                st["policy"]["witness"] == prior["policy"]["witness"]:
            return "exit-not-admissible"
        key, label = prior["policy"]["exit"], "identikey/group/exit/v1"
    else:
        return "receipt-by"
    msg = transcript(label, xid, u64(seq), r.entry_hash, u64(t))
    r.receipt_transcript, r.receipt_key = msg, key
    if verify_strict(key, sig, msg) is not None:
        return "receipt-invalid"
    if prior is not None and t > r.body["exp"]:
        return "receipt-expired"
    return None


def analyse_unreadable(r, prev, xid, key_bytes):
    """sec. 15 checks 1, 2 and 4. Check 3 (the policy rule) is quorum
    counting and is not implemented here."""
    prior = prev.state if prev is not None else None
    if prior is None:
        r.faults.append(("unreadable-founding", r.unreadable))
        return
    supplied = [cbor_encode(k) for k in key_bytes if k is not None]
    old = member_keys(prior)
    if cbor_encode(r.parsed.core["actor"]) not in old or \
            cbor_encode(r.parsed.core["actor"]) not in supplied:
        r.faults.append(("unreadable-actor", "proposer is not an old key that signed"))
    s = r.settled
    seq = prior["seq"] + 1
    ok = s["by"] == "witness" and verify_strict(
        prior["policy"]["witness"]["key"], s["receipt"],
        transcript("identikey/group/settle/v1", xid, u64(seq), r.entry_hash,
                   u64(s["time"]))) is None
    if not ok:
        r.faults.append(("unreadable-unsettled", r.unreadable))
    elif not any(c.startswith("signature") or c.startswith("key") or c == "parent-mismatch"
                 or c == "unreadable-actor" for c, _ in r.faults):
        r.faults.append(("unsupported", "%s (sec. 15 check 3, the policy rule, not evaluated)"
                         % r.unreadable))


# ---------------------------------------------------------------------------
# Head (sec. 10) and grant (sec. 11)
# ---------------------------------------------------------------------------

def check_head(head, chain, xid, now, nonce, stored):
    """Returns (faults, head_view)."""
    faults = []
    if not isinstance(head, dict) or set(head) != {"seq", "entry", "time", "nonce", "sig"}:
        return [("bundle-shape", "head malformed")], None
    seq, t = head["seq"], head["time"]
    view = {"seq": seq, "entry_hash": head["entry"].hex(), "time": t,
            "age": max(0, now - t), "current": None}
    if len(head["nonce"]) != 32 or len(head["entry"]) != 32 or len(head["sig"]) != 64:
        faults.append(("bundle-shape", "head field length"))
        return faults, view
    if seq >= len(chain) or chain[seq].state is None:
        faults.append(("head-past-chain", "head seq %d, chain ends at %d" % (seq, len(chain) - 1)))
        return faults, view
    view["current"] = seq == len(chain) - 1
    if head["entry"] != chain[seq].entry_hash:
        faults.append(("head-entry-mismatch", "head names another entry at %d" % seq))
    key = chain[seq].state["policy"]["witness"]["key"]
    msg = transcript("identikey/group/head/v1", xid, u64(seq), head["entry"], u64(t),
                     head["nonce"])
    if verify_strict(key, head["sig"], msg) is not None:
        faults.append(("head-signature", "head does not verify under the witness at %d" % seq))
    if t > now + 60:
        faults.append(("head-future", "head %d s ahead" % (t - now)))
    if nonce is not None and head["nonce"] != nonce:
        faults.append(("head-nonce", "nonce differs"))
    return faults, view


def stored_rollback(stored, chain, bundle):
    """sec. 10: a verifier refuses a log that does not extend its stored head."""
    if not isinstance(stored, dict) or not isinstance(stored.get("head"), dict):
        return None
    h = stored["head"]
    s = h.get("seq")
    if not isinstance(s, int):
        return None
    if s >= len(bundle["entries"]):
        return ("head-rollback", "stored head at %d, log ends at %d" % (s, len(bundle["entries"]) - 1))
    if s < len(chain) and chain[s].entry_hash is not None and chain[s].entry_hash != h.get("entry"):
        return ("head-rollback", "stored head at %d names another entry" % s)
    return None


GRANT_KEYS = {"v", "group", "holder", "scope", "nbf", "exp", "head_age", "salt"}


def check_grant(gb, xid):
    """Shape and digest of a grant body (sec. 11). Returns (fault, digest, body)."""
    digest = sha256(transcript("identikey/group/grant/v1", gb))
    try:
        g, canon = is_canonical(gb)
    except CborError:
        return "grant-encoding", digest, None
    if not canon:
        return "grant-encoding", digest, g
    if not isinstance(g, dict):
        return "grant-shape", digest, g
    if set(g) - GRANT_KEYS:
        return "grant-unknown-key", digest, g
    if GRANT_KEYS - set(g):
        return "grant-shape", digest, g
    if g["v"] != 1:
        return "grant-version", digest, g
    for k in ("nbf", "exp", "head_age"):
        if not (isinstance(g[k], int) and 0 <= g[k] < 1 << 64):
            return "grant-shape", digest, g
    if not isinstance(g["group"], bytes) or not isinstance(g["salt"], bytes):
        return "grant-shape", digest, g
    if len(g["group"]) != 32 or len(g["salt"]) != 16:
        return "grant-length", digest, g
    if not (isinstance(g["holder"], dict) and all(isinstance(k, str) for k in g["holder"])):
        return "grant-shape", digest, g
    sc = g["scope"]
    if not (isinstance(sc, dict) and all(isinstance(k, str) for k in sc)
            and isinstance(sc.get("kind"), str)):
        return "grant-shape", digest, g
    if g["head_age"] < 1:
        return "grant-head-age-zero", digest, g
    if g["group"] != xid:
        return "grant-group", digest, g
    return None, digest, g


# ---------------------------------------------------------------------------
# Reasons this script can find itself. Anything else is verdict logic.
# ---------------------------------------------------------------------------

DETECTABLE = {
    "xid-mismatch", "entry-encoding", "entry-elided", "entry-assertion",
    "entry-core", "entry-parents", "entry-unsigned", "entry-too-large",
    "body-encoding", "kind-position", "signature-order", "signature-repeated",
    "signature-algorithm", "signature-invalid", "signature-unattributable",
    "key-repeated", "actor-not-signer", "key-weak", "key-not-a-point",
    "key-non-canonical", "key-tagged-form", "key-ed25519-map", "key-length",
    "parent-mismatch", "state-digest-mismatch", "roster-no-change",
    "roster-set-and-drop", "roster-drop-absent", "roster-set-unchanged",
    "roster-key-moved", "keep-not-standing", "delegate-standing",
    "revoke-not-standing", "no-op", "key-shared", "witness-is-member-key",
    "exit-is-member-key", "exit-is-witness", "lockout-no-holder",
    "lockout-k-zero", "lockout-k-above-holders", "lockout-over-48",
    "limit-member-keys", "limit-founding-keys", "limit-added-keys",
    "limit-old-signatures", "mechanism-unknown", "threshold-form",
    "shape-type", "shape-unknown-key", "shape-missing-key", "shape-length",
    "shape-unsorted", "shape-duplicate", "shape-empty-required",
    "shape-empty-optional", "shape-role", "shape-version",
    "acceptance-member-unsigned", "acceptance-key-unsigned",
    "unsupported", "unreadable-unsettled",
    "head-past-chain", "head-entry-mismatch", "head-signature", "head-future",
    "head-nonce", "bundle-shape", "head-rollback",
}
# Receipt causes (pending) this script can find.
DETECTABLE_CAUSES = {"receipt-invalid", "receipt-expired", "exit-not-admissible",
                     "exit-absent"}
NOT_IMPLEMENTED = {
    "rule-not-met": "quorum counting (sec. 8) is not implemented",
    "guard-not-met": "the role and key guard (sec. 8.3) is not implemented",
    "rule-absent": "rule lookup for the kind (sec. 8) is part of quorum, not implemented",
    "unreadable-not-approved": "sec. 15 check 3 (policy rule) is quorum counting",
    "sibling-settled": "sibling selection (sec. 9) is verdict logic",
}


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------

class Results:
    def __init__(self, verbose):
        self.rows = []  # (file, case, check, status, detail)
        self.verbose = verbose

    def add(self, f, case, check, status, detail=""):
        self.rows.append((f, case, check, status, detail))


def hx(b):
    return b.hex() if isinstance(b, bytes) else b


def first_fault_index(chain):
    for r in chain:
        if r.faults:
            return r.index
    return None


def run_step(R, fname, cname, step, inter_ctx):
    inp, exp = step["input"], step["expect"]
    xid = bytes.fromhex(inp["xid"])
    now, nonce = inp["now"], (bytes.fromhex(inp["nonce"]) if inp["nonce"] else None)
    verdict = exp["verdict"]
    reason = exp.get("reason") or exp.get("cause")
    eseq = exp.get("seq")
    add = lambda check, status, detail="": R.add(fname, cname, check, status, detail)

    # The stored record (sec. 14, format in sec. 17). A stored conflict or
    # unsupported finding governs whatever bundle is given (sec. 9.3, 15).
    stored = None
    if inp["stored"]:
        try:
            stored, sc = is_canonical(bytes.fromhex(inp["stored"]))
            add("stored-cbor", "pass" if sc else "fail",
                "" if sc else "stored record is not deterministic CBOR")
        except CborError as x:
            add("stored-cbor", "fail", "stored record does not decode: %s" % x)
    governed = False
    if isinstance(stored, dict):
        if verdict == "reject" and reason == "unsupported" and stored.get("unsupported") == eseq:
            add("verdict-fault", "pass", "unsupported at %d from the stored record" % eseq)
            governed = True
        if verdict == "conflict" and isinstance(stored.get("conflict"), dict):
            sc = stored["conflict"]
            ok = sc.get("seq") == eseq and [hx(x) for x in sc.get("entries", [])] == exp["entries"]
            add("verdict-fault", "pass" if ok else "fail",
                "conflict at %d from the stored record" % eseq if ok else
                "stored conflict %r differs from the expected one" % sc)
            governed = True

    # bundle CBOR (sec. 13 is dCBOR)
    try:
        bundle, canon = is_canonical(bytes.fromhex(inp["bundle"]))
    except (CborError, ValueError) as x:
        bundle, canon = None, False
        if verdict == "reject" and reason == "bundle-shape" or governed:
            add("bundle-cbor", "pass", "bundle is not CBOR (%s); the case does not need it" % x)
        else:
            add("bundle-cbor", "fail", "bundle does not decode: %s" % x)
        return
    add("bundle-cbor", "pass" if canon else "fail",
        "" if canon else "bundle is not deterministic CBOR")
    if not (isinstance(bundle, dict) and bundle.get("v") == 1 and
            isinstance(bundle.get("entries"), list) and bundle["entries"] and
            set(bundle) <= {"v", "entries", "rival", "head"}):
        if verdict == "reject" and reason == "bundle-shape":
            add("verdict-fault", "pass", "bundle-shape found")
        else:
            add("bundle-shape", "fail", "bundle does not have the sec. 13 shape")
        return

    # chain
    chain = []
    prev = None
    for i, s in enumerate(bundle["entries"]):
        r = analyse_entry(s, i, xid, prev)
        chain.append(r)
        if r.faults or r.state is None:
            break
        prev = r
    inter_ctx["chain"], inter_ctx["bundle"] = chain, bundle
    ff = first_fault_index(chain)
    pend = next((r.index for r in chain if not r.faults and r.receipt), None)

    # which entries must be clean
    if verdict == "accept":
        clean_upto = len(bundle["entries"])
    elif verdict in ("reject", "pending") and eseq is not None:
        clean_upto = eseq
    elif verdict == "conflict":
        clean_upto = min(len(bundle["entries"]), eseq + 1)
    else:
        clean_upto = len(bundle["entries"])

    # per-entry checks over the entries that must be clean
    for r in chain[:clean_upto]:
        tag = "entry %d" % r.index
        if r.index >= clean_upto:
            break
        if r.faults:
            codes = ", ".join("%s (%s)" % c for c in r.faults)
            add("entry-valid", "fail", "%s: unexpected %s" % (tag, codes))
            continue
        add("signed-entry-bytes", "pass", tag + ": sec. 4.3 rebuild equals the bytes")
        add("signatures", "pass", "%s: %d strict signature(s) over sign_digest" % (tag, len(r.sig_ok)))
        if r.index == 0:
            add("xid", "pass", "XID recomputed from the founding entry bytes")
        else:
            add("chain-linkage", "pass", tag + ": seq and parent hash")
        add("body-shape", "pass", tag)
        add("state-digest", "pass", tag + ": replayed state digest equals body.state")
        if r.receipt is None:
            add("receipt", "pass", tag + " (" + r.settled["by"] + ")")
        elif verdict == "reject" and eseq is None:
            add("receipt", "not checked", "%s: no settlement record (%s); the case is a head or "
                "bundle rejection" % (tag, r.receipt))
        elif not (verdict == "pending" and r.index == eseq):
            add("receipt", "fail", "%s: receipt is not a settlement record: %s" % (tag, r.receipt))
    if verdict == "accept" and len(chain) < len(bundle["entries"]):
        pass  # reported above as a fault at the last analysed entry

    # the entry the case names
    if verdict == "reject":
        r = chain[eseq] if eseq is not None and eseq < len(chain) else None
        if eseq is None or governed:
            pass  # head, bundle or stored-record rejection
        elif reason in NOT_IMPLEMENTED:
            extra = (" (this script found: %s)" % ", ".join(c for c, _ in r.faults)) if r and r.faults else ""
            add("verdict-fault", "not checked", "%s at %d: %s%s" % (reason, eseq, NOT_IMPLEMENTED[reason], extra))
            if r and not r.faults:
                check_entry_clean_parts(add, r)
        elif reason in DETECTABLE:
            codes = [c for c, _ in r.faults] if r else []
            where = ""
            if reason not in codes and reason == "unsupported":
                # sec. 13: an established unreadable rival is reported as unsupported
                for rv in bundle.get("rival", []):
                    rr, rs = analyse_rival(rv, chain, xid)
                    if rr is not None and rs == eseq and "unsupported" in [c for c, _ in rr.faults]:
                        codes, where = ["unsupported"], " (in rival)"
                        break
            if reason in codes:
                others = [c for c in codes if c != reason]
                add("verdict-fault", "pass", "%s at %d%s%s" % (
                    reason, eseq, where, ("; also found " + ", ".join(others)) if others else ""))
            else:
                add("verdict-fault", "fail", "expected %s at %d, found %s" % (
                    reason, eseq, ", ".join("%s (%s)" % c for c in r.faults) if r and r.faults
                    else "nothing" if r else "no entry analysed there"))
        elif reason is not None:
            add("verdict-fault", "not checked", "reason %s is not one this script detects" % reason)
        if reason == "unsupported" and eseq and eseq - 1 < len(chain) and chain[eseq - 1].state:
            want = exp.get("state_digest")
            got = chain[eseq - 1].state_digest.hex()
            add("expect-values", "pass" if want == got else "fail",
                "predecessor state digest" if want == got else
                "predecessor state digest: computed %s, vector %s" % (got, want))
    elif verdict == "pending":
        r = chain[eseq] if eseq < len(chain) else None
        if r is None:
            add("verdict-fault", "fail", "no entry at %d" % eseq)
        elif r.faults:
            add("verdict-fault", "fail", "pending entry %d has faults: %s" % (
                eseq, ", ".join("%s (%s)" % c for c in r.faults)))
        elif reason in DETECTABLE_CAUSES:
            add("verdict-fault", "pass" if r.receipt == reason else "fail",
                "cause %s at %d" % (reason, eseq) if r.receipt == reason else
                "expected cause %s at %d, computed %s" % (reason, eseq, r.receipt))
        else:
            add("verdict-fault", "not checked", "cause %s" % reason)
        if r is not None and not r.faults:
            want = exp.get("state_digest")
            got = chain[eseq - 1].state_digest.hex() if eseq > 0 else None
            add("expect-values", "pass" if want == got else "fail",
                "predecessor state digest" if want == got else
                "predecessor state digest: computed %s, vector %s" % (got, want))
    elif verdict == "conflict":
        hashes = set()
        if eseq < len(chain) and not chain[eseq].faults and chain[eseq].receipt is None:
            hashes.add(chain[eseq].entry_hash.hex())
        for rv in bundle.get("rival", []):
            rr, rs = analyse_rival(rv, chain, xid)
            if rr is not None and rs == eseq and not rr.faults and rr.receipt is None:
                hashes.add(rr.entry_hash.hex())
        want = set(exp["entries"])
        if (hashes == want) or (governed and hashes <= want):
            if hashes:
                add("verdict-fault", "pass", "settled entries at %d: %d of the 2 conflict hashes "
                    "recomputed from this bundle" % (eseq, len(hashes)))
        else:
            add("verdict-fault", "fail", "settled hashes at %d %s not within %s" % (eseq, hashes, want))
        if exp.get("state_digest") is not None and eseq - 1 < len(chain) and chain[eseq - 1].state:
            got = chain[eseq - 1].state_digest.hex()
            add("expect-values", "pass" if got == exp["state_digest"] else "fail",
                "predecessor state digest" + ("" if got == exp["state_digest"] else
                                              ": computed %s, vector %s" % (got, exp["state_digest"])))

    # accept: last entry, state digest
    if verdict == "accept":
        last = chain[-1]
        if len(chain) == len(bundle["entries"]) and not last.faults and last.state:
            ok = (last.index == eseq and last.entry_hash.hex() == exp["entry_hash"] and
                  last.state_digest.hex() == exp["state_digest"])
            add("expect-values", "pass" if ok else "fail",
                "seq, entry_hash and state_digest of the last entry" if ok else
                "computed seq %d entry_hash %s state %s; vector %s %s %s" % (
                    last.index, last.entry_hash.hex(), last.state_digest.hex(),
                    eseq, exp["entry_hash"], exp["state_digest"]))
        # rivals: a rival that this script finds valid and settled should
        # have produced a conflict; one rejected only by quorum is unknown.
        for rv in bundle.get("rival", []):
            check_rival_in_accept(add, rv, chain, xid)

    # head, and the stored head (sec. 10: refuse a log that does not extend it)
    rb = stored_rollback(stored, chain, bundle)
    hfaults, view = [], None
    if "head" in bundle:
        hfaults, view = check_head(bundle["head"], chain, xid, now, nonce, inp["stored"])
    allf = hfaults + ([rb] if rb else [])
    codes = [c for c, _ in allf]
    if verdict == "reject" and eseq is None and not governed:
        if reason in codes:
            add("verdict-fault", "pass", "%s found" % reason)
            if "head" in bundle and not hfaults:
                add("head", "pass", "head transcript and signature (sec. 10)")
        elif reason in DETECTABLE:
            add("verdict-fault", "fail", "expected %s, found %s" % (reason, codes or "nothing"))
        else:
            add("verdict-fault", "not checked", "reason %s is verdict logic" % reason)
    elif hfaults and verdict in ("accept", "pending"):
        add("head", "fail", "; ".join("%s (%s)" % f for f in hfaults))
    elif "head" in bundle and not hfaults:
        add("head", "pass", "head transcript and signature (sec. 10)")
        eh = exp.get("head")
        if eh is not None:
            same = eh == view
            add("expect-values", "pass" if same else "fail",
                "head view" if same else "head view: computed %r, vector %r" % (view, eh))
    elif "head" in bundle:
        add("head", "not checked", "head faults %s in a %s case" % (codes, verdict))
    if rb and verdict in ("accept", "pending"):
        add("head", "fail", "the log does not extend the stored head, yet the case expects %s" % verdict)

    # grant
    if inp["grant"]:
        run_grant(add, inp, exp, chain, bundle, xid, now, verdict)


def check_entry_clean_parts(add, r):
    add("signatures", "pass", "entry %d: signatures verify (fault is elsewhere)" % r.index)
    add("state-digest", "pass" if r.state is not None else "not checked",
        "entry %d: replayed state digest equals body.state" % r.index)


def analyse_rival(rv, chain, xid):
    """sec. 13: a rival is checked against the state at its sequence's
    predecessor. Its sequence is found from its one parent hash."""
    try:
        v = cbor_decode(rv["op"])
        subj = v.value[0] if isinstance(v.value, list) else v
        core = subj.value.value
        ph = core["parent-hashes"]
        parent = ph[0] if len(ph) == 1 else None
    except Exception:
        return None, None
    for k, r in enumerate(chain):
        if r.state is not None and parent == r.entry_hash:
            return analyse_entry(rv, k + 1, xid, r), k + 1
    return None, None


def check_rival_in_accept(add, rv, chain, xid):
    rr, seq = analyse_rival(rv, chain, xid)
    if rr is None:
        add("rival", "pass", "rival is not a signed entry whose parent is in the chain; ignored")
    elif seq < len(chain) and rr.entry_hash == chain[seq].entry_hash:
        add("rival", "pass", "rival at %d is the chain's own entry, ignored" % seq)
    elif rr.faults or rr.receipt:
        add("rival", "pass", "rival at %d fails (%s), ignored" % (
            seq, ", ".join(c for c, _ in rr.faults) or rr.receipt))
    elif seq >= len(chain):
        add("rival", "pass", "rival at %d has no chain entry to compete with; ignored "
            "(sec. 13 defines a rival only beside a chain entry)" % seq)
    else:
        add("rival", "not checked", "rival at %d passes every check here; its rejection must "
            "come from quorum or guard logic not implemented" % seq)


def run_grant(add, inp, exp, chain, bundle, xid, now, verdict):
    gb = bytes.fromhex(inp["grant"])
    fault, digest, g = check_grant(gb, xid)
    eg = exp.get("grant")
    if eg is None:
        add("grant", "not checked", "grant body given, no grant result expected")
        return
    if eg.get("live"):
        ok = fault is None and digest.hex() == eg["digest"]
        add("grant", "pass" if ok else "fail",
            "grant digest (sec. 11)" if ok else "grant: fault %s, digest %s vs %s" % (
                fault, digest.hex(), eg["digest"]))
        if verdict == "accept" and chain[-1].state is not None:
            st = chain[-1].state
            ok2 = digest in st["grants"] and g["nbf"] <= now <= g["exp"] and g["nbf"] <= g["exp"]
            add("grant", "pass" if ok2 else "fail", "grant standing in the replayed state and in window"
                if ok2 else "grant not standing or out of window in the replayed state")
        return
    why = eg.get("reason")
    if why in ("grant-encoding", "grant-unknown-key", "grant-shape", "grant-version",
               "grant-length", "grant-group", "grant-head-age-zero"):
        add("verdict-fault", "pass" if fault == why else "fail",
            "grant %s" % why if fault == why else "grant: expected %s, found %s" % (why, fault))
        return
    if fault is not None:
        add("verdict-fault", "fail", "grant: expected %s, shape check found %s" % (why, fault))
        return
    if why == "grant-not-standing" and verdict == "accept" and chain[-1].state:
        add("verdict-fault", "pass" if digest not in chain[-1].state["grants"] else "fail",
            "grant digest is not in the replayed state")
        return
    if why == "grant-window":
        okw = not (g["nbf"] <= g["exp"] and g["nbf"] <= now <= g["exp"])
        add("verdict-fault", "pass" if okw else "fail", "grant window (sec. 11)")
        return
    if why == "grant-head-too-old" and "head" in bundle:
        age = max(0, now - bundle["head"]["time"])
        add("verdict-fault", "pass" if age > g["head_age"] else "fail",
            "head age %d vs head_age %d" % (age, g["head_age"]))
        return
    if why == "grant-no-head":
        add("verdict-fault", "pass" if "head" not in bundle else "fail", "no head in bundle")
        return
    if why == "grant-head-behind" and "head" in bundle:
        add("verdict-fault", "pass" if bundle["head"]["seq"] < len(chain) - 1 else "fail",
            "head is behind the last entry")
        return
    add("grant", "not checked", "grant body shape and digest computed; refusal %s is verdict "
        "logic (stored record) not implemented" % why)


# ---------------------------------------------------------------------------
# Intermediates
# ---------------------------------------------------------------------------

def check_intermediates(R, fname, case, ctx):
    inter = case.get("intermediate") or {}
    if not inter:
        return
    chain, bundle = ctx.get("chain"), ctx.get("bundle")
    step = case["steps"][0]
    xid = bytes.fromhex(step["input"]["xid"])
    now = step["input"]["now"]
    # Unsuffixed entry values refer to the last entry of the bundle (the
    # vector format does not say; see the report).
    last = chain[-1] if chain else None
    pe = last.parsed if last is not None and hasattr(last, "parsed") else None

    def cmp(name, got):
        want = inter[name]
        if got is None:
            R.add(fname, case["name"], "intermediate:" + name, "not checked", "could not compute")
        elif got == want:
            R.add(fname, case["name"], "intermediate:" + name, "pass", "")
        else:
            R.add(fname, case["name"], "intermediate:" + name, "fail",
                  "computed %s, vector %s" % (got[:80], want[:80]))

    for name in inter:
        m = re.match(r"^(.*?)_(\d+)$", name)
        base, idx = (m.group(1), int(m.group(2))) if m else (name, None)
        got = None
        try:
            if name == "core_map":
                got = last.core_map.hex()
            elif name == "entry_bytes":
                got = entry_bytes_of(last.core_map).hex()
            elif name == "entry_hash":
                got = last.entry_hash.hex()
            elif name == "xid":
                got = sha256(transcript("identikey/group/xid/v1",
                                        entry_bytes_of(chain[0].core_map))).hex()
            elif name == "rival_xid":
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
                # and it verifies under key_idx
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
                got = r.settled["receipt"].hex()
                if r.receipt is not None:
                    got = "does-not-verify"
            elif name == "head_transcript":
                h = bundle["head"]
                got = transcript("identikey/group/head/v1", xid, u64(h["seq"]), h["entry"],
                                 u64(h["time"]), h["nonce"]).hex()
            elif name == "head_sig":
                h = bundle["head"]
                got = h["sig"].hex()
                if check_head(h, chain, xid, now, None, None)[0]:
                    got = "does-not-verify"
            elif name == "grant_body":
                got = cbor_encode(cbor_decode(bytes.fromhex(step["input"]["grant"]))).hex()
            elif name == "grant_preimage":
                got = transcript("identikey/group/grant/v1", bytes.fromhex(step["input"]["grant"])).hex()
            elif name == "grant_digest":
                got = sha256(transcript("identikey/group/grant/v1",
                                        bytes.fromhex(step["input"]["grant"]))).hex()
        except Exception as x:  # noqa
            got = None
        cmp(name, got)


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------

def check_seeds(R, fname, d):
    named = d.get("seeds", {}).get("named", {})
    bad = [n for n, s in named.items() if seed_public(s["seed"]).hex() != s["public"]]
    R.add(fname, "-", "seeds", "fail" if bad else "pass",
          ("public keys differ for " + ", ".join(bad)) if bad else "%d seed keys" % len(named))


def run_file(R, path):
    fname = os.path.basename(path)
    with open(path) as fh:
        d = json.load(fh)
    if d.get("format") != "identikey-group-v1-vectors/1":
        R.add(fname, "-", "format", "fail", "unknown format %r" % d.get("format"))
        return
    check_seeds(R, fname, d)
    for case in d["cases"]:
        ctx = {}
        for si, step in enumerate(case["steps"]):
            cname = case["name"] + ("" if len(case["steps"]) == 1 else " [step %d]" % (si + 1))
            c2 = {}
            try:
                run_step(R, fname, cname, step, c2)
            except Exception as x:  # a crash is a failed check, not a pass
                R.add(fname, cname, "script", "fail", "exception %s: %s" % (type(x).__name__, x))
            if si == 0:
                ctx = c2
        check_intermediates(R, fname, case, ctx)


def main(argv):
    verbose = "-v" in argv
    files = [a for a in argv if not a.startswith("-")]
    here = os.path.dirname(os.path.abspath(__file__))
    if not files:
        files = sorted(glob.glob(os.path.join(here, "group-v1", "*.json")))
    R = Results(verbose)
    for p in files:
        run_file(R, p)
    # per file, per check summary
    from collections import OrderedDict
    per = OrderedDict()
    for f, case, check, status, detail in R.rows:
        per.setdefault(f, OrderedDict()).setdefault(check, []).append((status, case, detail))
    totals = {}
    nfail = 0
    for f, checks in per.items():
        print(f)
        for check, items in checks.items():
            cnt = {s: sum(1 for x in items if x[0] == s) for s in ("pass", "fail", "not checked")}
            for s, n in cnt.items():
                totals.setdefault(check, {"pass": 0, "fail": 0, "not checked": 0})[s] += n
            nfail += cnt["fail"]
            line = "  %-22s pass %3d  fail %3d  not checked %3d" % (
                check, cnt["pass"], cnt["fail"], cnt["not checked"])
            print(line)
            for status, case, detail in items:
                if status != "pass" or verbose:
                    print("      %s: [%s] %s" % (status.upper(), case, detail))
    print()
    print("TOTAL over %d files" % len(per))
    for check, cnt in sorted(totals.items()):
        print("  %-22s pass %4d  fail %4d  not checked %4d" % (
            check, cnt["pass"], cnt["fail"], cnt["not checked"]))
    print("FAILED CHECKS: %d" % nfail)
    return 1 if nfail else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
