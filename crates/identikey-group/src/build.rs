//! Builders: the crate writes what it reads.
//!
//! Entries of each of the five kinds, co-signing, receipts, exit receipts,
//! heads, grant bodies and digests, and bundles. Signing takes a seed. The
//! verifier never calls into this module. A builder writes what it is given:
//! it does not sort a roster or check a rule, so it can also write the
//! malformed and unauthorized entries the tests need.

use dcbor::{Map, CBOR};
use ed25519_dalek::{Signer as _, SigningKey};

use crate::{
    body::{FoundBody, GrantBody, PolicyBody, RosterBody},
    bundle::{Bundle, Settled},
    entry::{self, FORMAT_VERSION, OP_TYPE},
    grant::{self, Grant},
    head::{self, Head},
    key::Key,
    settle::{self, By},
};

/// An Ed25519 signer from a 32-byte RFC 8032 seed. Signing is deterministic.
pub struct Signer {
    key: SigningKey,
}

impl Signer {
    pub fn from_seed(seed: &[u8; 32]) -> Signer { Signer { key: SigningKey::from_bytes(seed) } }

    pub fn public(&self) -> [u8; 32] { self.key.verifying_key().to_bytes() }

    /// The public key in the default form.
    pub fn key(&self) -> Key { Key::Ed25519(self.public()) }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] { self.key.sign(message).to_bytes() }
}

/// The content of an entry: the seven values of the core map (§4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Content {
    pub kind: String,
    pub body: Vec<u8>,
    pub actor: [u8; 32],
    pub parents: Vec<[u8; 32]>,
    pub hlc: (u64, u64),
}

impl Content {
    /// The core map bytes.
    pub fn core_map(&self) -> Vec<u8> {
        let mut core = Map::new();
        core.insert("hlc", vec![self.hlc.0, self.hlc.1]);
        core.insert("body", CBOR::to_byte_string(&self.body));
        core.insert("kind", self.kind.as_str());
        core.insert("type", OP_TYPE);
        core.insert("actor", CBOR::to_byte_string(self.actor));
        core.insert(
            "parent-hashes",
            self.parents.iter().map(CBOR::to_byte_string).collect::<Vec<_>>(),
        );
        core.insert("format-version", FORMAT_VERSION);
        CBOR::from(core).to_cbor_data()
    }

    pub fn entry_bytes(&self) -> Vec<u8> { entry::entry_bytes(&self.core_map()) }

    pub fn entry_hash(&self) -> [u8; 32] { entry::entry_hash(&self.entry_bytes()) }

    pub fn sign_digest(&self) -> [u8; 32] { entry::sign_digest(&self.core_map()) }

    /// The XID this content gives as a founding entry.
    pub fn xid(&self) -> [u8; 32] { entry::xid(&self.entry_bytes()) }
}

/// A `group.found` content. No parent.
pub fn found(body: &FoundBody, actor: [u8; 32], hlc: (u64, u64)) -> Content {
    content(entry::KIND_FOUND, body.to_cbor(), actor, None, hlc)
}

pub fn roster(body: &RosterBody, actor: [u8; 32], parent: [u8; 32], hlc: (u64, u64)) -> Content {
    content(entry::KIND_ROSTER, body.to_cbor(), actor, Some(parent), hlc)
}

pub fn policy(body: &PolicyBody, actor: [u8; 32], parent: [u8; 32], hlc: (u64, u64)) -> Content {
    content(entry::KIND_POLICY, body.to_cbor(), actor, Some(parent), hlc)
}

pub fn delegate(body: &GrantBody, actor: [u8; 32], parent: [u8; 32], hlc: (u64, u64)) -> Content {
    content(entry::KIND_DELEGATE, body.to_cbor(), actor, Some(parent), hlc)
}

pub fn revoke(body: &GrantBody, actor: [u8; 32], parent: [u8; 32], hlc: (u64, u64)) -> Content {
    content(entry::KIND_REVOKE, body.to_cbor(), actor, Some(parent), hlc)
}

fn content(
    kind: &str,
    body: CBOR,
    actor: [u8; 32],
    parent: Option<[u8; 32]>,
    hlc: (u64, u64),
) -> Content {
    Content {
        kind: kind.to_owned(),
        body: body.to_cbor_data(),
        actor,
        parents: parent.into_iter().collect(),
        hlc,
    }
}

/// A content with signatures, each paired with the key a transport supplies
/// for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedEntry {
    pub content: Content,
    signatures: Vec<([u8; 64], Key)>,
}

impl SignedEntry {
    pub fn new(content: Content) -> SignedEntry { SignedEntry { content, signatures: Vec::new() } }

    /// Co-sign over `sign_digest`. Signing twice with one key yields the same
    /// signature, which is kept once.
    pub fn sign(self, signer: &Signer) -> SignedEntry {
        let sig = signer.sign(&self.content.sign_digest());
        self.with_signature(sig, signer.key())
    }

    /// Co-sign with each signer in turn.
    pub fn sign_all<'a>(self, signers: impl IntoIterator<Item = &'a Signer>) -> SignedEntry {
        signers.into_iter().fold(self, SignedEntry::sign)
    }

    /// Attach a raw signature and the key to supply for it. An identical
    /// signature already attached is not added again.
    pub fn with_signature(mut self, signature: [u8; 64], key: Key) -> SignedEntry {
        if !self.signatures.iter().any(|(s, _)| *s == signature) {
            self.signatures.push((signature, key));
        }
        self
    }

    /// The signatures with their keys, in wire order: ascending assertion
    /// digest (§4.3).
    fn wire(&self) -> Vec<&([u8; 64], Key)> {
        let mut wire: Vec<&([u8; 64], Key)> = self.signatures.iter().collect();
        wire.sort_by_key(|(s, _)| entry::assertion_digest(s));
        wire
    }

    /// The signatures in wire order.
    pub fn signatures(&self) -> Vec<[u8; 64]> { self.wire().into_iter().map(|(s, _)| *s).collect() }

    /// One key per signature, in wire order: what a transport supplies.
    pub fn keys(&self) -> Vec<Key> { self.wire().into_iter().map(|(_, k)| k.clone()).collect() }

    /// The signed entry bytes (§4.3).
    pub fn to_bytes(&self) -> Vec<u8> {
        entry::signed_entry_bytes(&self.content.entry_bytes(), &self.signatures())
    }
}

/// A receipt (§9) or an exit receipt (§9.4): `signer` signs the transcript
/// for `by` over `xid`, `seq`, `entry_hash`, and `time`.
pub fn receipt(
    signer: &Signer,
    by: By,
    xid: &[u8; 32],
    seq: u64,
    entry_hash: &[u8; 32],
    time: u64,
) -> [u8; 64] {
    signer.sign(&settle::transcript(by, xid, seq, entry_hash, time))
}

/// A `Settled` (§13) for a signed entry at `seq`, with a receipt `signer`
/// makes under `by` at `time`.
pub fn settled(
    entry: &SignedEntry,
    signer: &Signer,
    by: By,
    xid: &[u8; 32],
    seq: u64,
    time: u64,
) -> Settled {
    let sig = receipt(signer, by, xid, seq, &entry.content.entry_hash(), time);
    Settled { op: entry.to_bytes(), keys: entry.keys(), by, time, receipt: sig }
}

/// A head (§10) that `signer` signs over `seq` and `entry_hash` at `time`,
/// answering `nonce` (all zero for none).
pub fn head(
    signer: &Signer,
    xid: &[u8; 32],
    seq: u64,
    entry_hash: &[u8; 32],
    time: u64,
    nonce: [u8; 32],
) -> Head {
    let sig = signer.sign(&head::transcript(xid, seq, entry_hash, time, &nonce));
    Head { seq, entry: *entry_hash, time, nonce, sig }
}

/// A grant body's bytes (§11).
pub fn grant_body(grant: &Grant) -> Vec<u8> { grant.encoded() }

/// The digest of a grant body's bytes (§11).
pub fn grant_digest(body: &[u8]) -> [u8; 32] { grant::digest(body) }

/// A bundle's bytes (§13).
pub fn bundle(entries: Vec<Settled>, rival: Vec<Settled>, head: Option<Head>) -> Vec<u8> {
    Bundle { entries, rival, head }.to_bytes()
}
