//! The entry (§4): its bytes, its three values, and its signatures.
//!
//! This module reads a signed entry with `dcbor` and nothing else. It does not
//! use `identikey-log` or `bc-envelope`. A test shows the bytes agree with
//! what `identikey-log` writes for the same content.

use dcbor::{CBORCase, CBOR};
use sha2::{Digest, Sha256};

use crate::{
    cbor::{self, as_tagged, as_unsigned},
    reason::Reason,
};

/// Tag 200 (envelope) then tag 201 (leaf): the prefix of the entry bytes.
pub const ENTRY_PREFIX: [u8; 4] = [0xd8, 0xc8, 0xd8, 0xc9];
/// The largest signed entry, in bytes (§4.3, §5.4).
pub const MAX_SIGNED_ENTRY: usize = 65_536;
/// Domain label of the XID (§3).
pub const XID_LABEL: &[u8] = b"identikey/group/xid/v1";
/// The log format's frozen `type` string.
pub const OP_TYPE: &str = "ball.action";
/// The log format version of a group entry.
pub const FORMAT_VERSION: u64 = 4;

pub const KIND_FOUND: &str = "group.found";
pub const KIND_ROSTER: &str = "group.roster";
pub const KIND_POLICY: &str = "group.policy";
pub const KIND_DELEGATE: &str = "group.delegate";
pub const KIND_REVOKE: &str = "group.revoke";

const TAG_ENVELOPE: u64 = 200;
const TAG_LEAF: u64 = 201;
const TAG_SIGNATURE: u64 = 40020;
const TAG_MLDSA_SIGNATURE: u64 = 40105;
/// The known value `'signed'`.
const SIGNED: u64 = 3;
/// `40000(3)`: `'signed'` as a digest input.
const SIGNED_DIGEST_INPUT: [u8; 4] = [0xd9, 0x9c, 0x40, 0x03];
/// `40020([2, h'<64 bytes>'])` up to the signature bytes.
const SIGNATURE_PREFIX: [u8; 7] = [0xd9, 0x9c, 0x54, 0x82, 0x02, 0x58, 0x40];
/// `{3: 201(...)}` up to the signature object.
const ASSERTION_PREFIX: [u8; 4] = [0xa1, 0x03, 0xd8, 0xc9];

/// The five kinds v1 implements (§4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Found,
    Roster,
    Policy,
    Delegate,
    Revoke,
}

impl Kind {
    pub fn from_text(kind: &str) -> Option<Kind> {
        match kind {
            KIND_FOUND => Some(Kind::Found),
            KIND_ROSTER => Some(Kind::Roster),
            KIND_POLICY => Some(Kind::Policy),
            KIND_DELEGATE => Some(Kind::Delegate),
            KIND_REVOKE => Some(Kind::Revoke),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Kind::Found => KIND_FOUND,
            Kind::Roster => KIND_ROSTER,
            Kind::Policy => KIND_POLICY,
            Kind::Delegate => KIND_DELEGATE,
            Kind::Revoke => KIND_REVOKE,
        }
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] { Sha256::digest(data).into() }

/// The entry bytes (§4.2): `D8 C8 D8 C9` followed by the core map.
pub fn entry_bytes(core_map: &[u8]) -> Vec<u8> { [&ENTRY_PREFIX[..], core_map].concat() }

/// `entry_hash` (§4.2): BLAKE3 of the entry bytes.
pub fn entry_hash(entry_bytes: &[u8]) -> [u8; 32] { *blake3::hash(entry_bytes).as_bytes() }

/// `sign_digest` (§4.2): SHA-256 of SHA-256 of the core map.
pub fn sign_digest(core_map: &[u8]) -> [u8; 32] { sha256(&sha256(core_map)) }

/// The XID (§3) of a group whose founding entry has these entry bytes.
pub fn xid(founding_entry_bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(XID_LABEL);
    h.update([0u8]);
    h.update(founding_entry_bytes);
    h.finalize().into()
}

/// The digest of a `'signed'` assertion carrying `signature` (§4.3).
pub fn assertion_digest(signature: &[u8; 64]) -> [u8; 32] {
    let predicate = sha256(&SIGNED_DIGEST_INPUT);
    let object = sha256(&[&SIGNATURE_PREFIX[..], signature].concat());
    sha256(&[predicate, object].concat())
}

/// The dCBOR array header for `count` items.
fn array_header(count: usize) -> Vec<u8> {
    // Every cast below is guarded by the range of its arm.
    match count {
        0..=23 => vec![0x80 | count as u8],
        24..=0xff => vec![0x98, count as u8],
        0x100..=0xffff => {
            let [a, b] = (count as u16).to_be_bytes();
            vec![0x99, a, b]
        }
        _ => {
            let mut out = vec![0x9a];
            out.extend_from_slice(&(count as u32).to_be_bytes());
            out
        }
    }
}

/// The signed entry bytes (§4.3) for these entry bytes and these signatures,
/// written in the order given. A conforming signed entry passes them in
/// ascending assertion-digest order.
pub fn signed_entry_bytes(entry_bytes: &[u8], signatures: &[[u8; 64]]) -> Vec<u8> {
    let mut out = vec![0xd8, 0xc8];
    out.extend(array_header(signatures.len().saturating_add(1)));
    out.extend_from_slice(entry_bytes);
    for sig in signatures {
        out.extend_from_slice(&ASSERTION_PREFIX);
        out.extend_from_slice(&SIGNATURE_PREFIX);
        out.extend_from_slice(sig);
    }
    out
}

/// A signed entry, read and checked against §4.1 and §4.3.
///
/// Decoding checks the bytes only. It does not interpret the body beyond
/// requiring canonical dCBOR, so an entry of a kind this verifier does not
/// implement still decodes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The `kind` text, which may be a kind v1 does not implement.
    pub kind: String,
    /// The body bytes: canonical dCBOR, not yet interpreted.
    pub body: Vec<u8>,
    pub actor: [u8; 32],
    /// `None` for `group.found`, the one parent hash otherwise.
    pub parent: Option<[u8; 32]>,
    pub hlc: (u64, u64),
    /// The raw Ed25519 signatures, in wire order.
    pub signatures: Vec<[u8; 64]>,
    /// The core map bytes.
    pub core_map: Vec<u8>,
    pub entry_bytes: Vec<u8>,
    pub entry_hash: [u8; 32],
    pub sign_digest: [u8; 32],
}

impl Entry {
    /// Read a signed entry (§14 step 1).
    pub fn decode(signed: &[u8]) -> Result<Entry, Reason> {
        if signed.len() > MAX_SIGNED_ENTRY {
            return Err(Reason::EntryTooLarge);
        }
        let outer = cbor::decode(signed).ok_or(Reason::EntryEncoding)?;
        let node = match as_tagged(&outer) {
            Some((TAG_ENVELOPE, inner)) => inner,
            _ => return Err(Reason::EntryEnvelope),
        };
        let items = match node.as_case() {
            CBORCase::Array(items) => items.as_slice(),
            CBORCase::Tagged(tag, _) if tag.value() == TAG_LEAF => {
                return Err(Reason::EntryUnsigned);
            }
            CBORCase::ByteString(b) if b.len() == 32 => return Err(Reason::EntryElided),
            _ => return Err(Reason::EntryEnvelope),
        };
        let Some((subject, assertions)) = items.split_first() else {
            return Err(Reason::EntryEnvelope);
        };
        if assertions.is_empty() {
            return Err(Reason::EntryEnvelope);
        }
        let core = read_subject(subject)?;
        let mut signatures = Vec::with_capacity(assertions.len());
        for assertion in assertions {
            signatures.push(read_assertion(assertion)?);
        }
        let digests: Vec<[u8; 32]> = signatures.iter().map(assertion_digest).collect();
        for pair in digests.windows(2) {
            if let [a, b] = pair {
                match a.cmp(b) {
                    core::cmp::Ordering::Less => {}
                    core::cmp::Ordering::Equal => return Err(Reason::SignatureRepeated),
                    core::cmp::Ordering::Greater => return Err(Reason::SignatureOrder),
                }
            }
        }

        let fields = read_core(core)?;
        let core_map = core.to_cbor_data();
        let entry_bytes = entry_bytes(&core_map);
        // The bytes are exactly the encoding of what was read.
        if signed_entry_bytes(&entry_bytes, &signatures) != signed {
            return Err(Reason::EntryEncoding);
        }
        Ok(Entry {
            kind: fields.kind,
            body: fields.body,
            actor: fields.actor,
            parent: fields.parent,
            hlc: fields.hlc,
            signatures,
            entry_hash: entry_hash(&entry_bytes),
            sign_digest: sign_digest(&core_map),
            core_map,
            entry_bytes,
        })
    }

    /// The kind, when it is one v1 implements.
    pub fn known_kind(&self) -> Option<Kind> { Kind::from_text(&self.kind) }
}

/// The wrapped content: `200(201(core map))`.
fn read_subject(subject: &CBOR) -> Result<&CBOR, Reason> {
    let Some((TAG_ENVELOPE, inner)) = as_tagged(subject) else {
        return Err(match subject.as_case() {
            CBORCase::ByteString(b) if b.len() == 32 => Reason::EntryElided,
            _ => Reason::EntryEnvelope,
        });
    };
    match inner.as_case() {
        CBORCase::Tagged(tag, core) if tag.value() == TAG_LEAF => {
            if core.as_map().is_some() {
                Ok(core)
            } else {
                Err(Reason::EntryCore)
            }
        }
        CBORCase::ByteString(b) if b.len() == 32 => Err(Reason::EntryElided),
        // The content is a node: it carries assertions of its own.
        CBORCase::Array(node) => {
            let elided =
                node.iter().any(|e| matches!(e.as_byte_string(), Some(b) if b.len() == 32));
            Err(if elided { Reason::EntryElided } else { Reason::EntryAssertion })
        }
        _ => Err(Reason::EntryEnvelope),
    }
}

/// One outer assertion: `{3: 201(40020([2, h'<64 bytes>']))}`.
fn read_assertion(assertion: &CBOR) -> Result<[u8; 64], Reason> {
    let map = match assertion.as_case() {
        CBORCase::Map(map) => map,
        CBORCase::ByteString(b) if b.len() == 32 => return Err(Reason::EntryElided),
        _ => return Err(Reason::EntryEnvelope),
    };
    let mut pairs = map.iter();
    let (Some((predicate, object)), None) = (pairs.next(), pairs.next()) else {
        return Err(Reason::EntryEnvelope);
    };
    if as_unsigned(predicate) != Some(SIGNED) {
        return Err(match predicate.as_byte_string() {
            Some(b) if b.len() == 32 => Reason::EntryElided,
            _ => Reason::EntryAssertion,
        });
    }
    let leaf = match object.as_case() {
        CBORCase::Tagged(tag, leaf) if tag.value() == TAG_LEAF => leaf,
        CBORCase::ByteString(b) if b.len() == 32 => return Err(Reason::EntryElided),
        _ => return Err(Reason::EntryEnvelope),
    };
    match as_tagged(leaf) {
        Some((TAG_SIGNATURE, sig)) => {
            if let Some([variant, bytes]) = sig.as_array()
                && as_unsigned(variant) == Some(2)
                && let Some(Ok(raw)) = bytes.as_byte_string().map(<[u8; 64]>::try_from)
            {
                return Ok(raw);
            }
            Err(Reason::SignatureAlgorithm)
        }
        Some((TAG_MLDSA_SIGNATURE, _)) => Err(Reason::SignatureAlgorithm),
        _ => Err(Reason::SignatureAlgorithm),
    }
}

struct CoreFields {
    kind: String,
    body: Vec<u8>,
    actor: [u8; 32],
    parent: Option<[u8; 32]>,
    hlc: (u64, u64),
}

/// The core map of §4.1: exactly seven pairs.
fn read_core(core: &CBOR) -> Result<CoreFields, Reason> {
    let f = cbor::Fields::of(core).map_err(|_| Reason::EntryCore)?;
    const KEYS: [&str; 7] =
        ["hlc", "body", "kind", "type", "actor", "parent-hashes", "format-version"];
    if f.keys().count() != KEYS.len() || f.closed(&KEYS).is_err() {
        return Err(Reason::EntryCore);
    }
    let field = |name: &str| f.get(name).ok_or(Reason::EntryCore);
    if as_unsigned(field("format-version")?) != Some(FORMAT_VERSION) {
        return Err(Reason::EntryCore);
    }
    if field("type")?.as_text() != Some(OP_TYPE) {
        return Err(Reason::EntryCore);
    }
    let kind = field("kind")?.as_text().ok_or(Reason::EntryCore)?;
    if kind.is_empty() {
        return Err(Reason::EntryCore);
    }
    let hlc = match field("hlc")?.as_array() {
        Some([l, c]) => match (as_unsigned(l), as_unsigned(c)) {
            (Some(l), Some(c)) => (l, c),
            _ => return Err(Reason::EntryCore),
        },
        _ => return Err(Reason::EntryCore),
    };
    let actor: [u8; 32] = field("actor")?
        .as_byte_string()
        .and_then(|b| b.try_into().ok())
        .ok_or(Reason::EntryCore)?;
    let mut parents = Vec::new();
    for p in field("parent-hashes")?.as_array().ok_or(Reason::EntryCore)? {
        let hash: [u8; 32] =
            p.as_byte_string().and_then(|b| b.try_into().ok()).ok_or(Reason::EntryCore)?;
        parents.push(hash);
    }
    let body = field("body")?.as_byte_string().ok_or(Reason::EntryCore)?.to_vec();

    let parent = match (kind == KIND_FOUND, parents.as_slice()) {
        (true, []) => None,
        (false, [one]) => Some(*one),
        _ => return Err(Reason::EntryParents),
    };
    // The body is canonical dCBOR, whatever the kind (§4.1).
    if cbor::decode(&body).is_none() {
        return Err(Reason::BodyEncoding);
    }
    Ok(CoreFields { kind: kind.to_owned(), body, actor, parent, hlc })
}
