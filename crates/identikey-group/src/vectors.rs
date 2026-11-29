//! The published test vectors of §17, one file per slot, as full
//! [`verify`](crate::verify::verify) inputs with their expected outcomes.
//!
//! [`files`] builds every file from fixed seeds. [`render`] writes one as the
//! JSON published under `docs/standards/vectors/group-v1/`. [`run_case`]
//! runs a case through the verifier and compares with what it expects.
//!
//! Expected results are written here from the standard's text, not taken from
//! the verifier: states come from the plain model of §6 in
//! [`scenarios`](crate::scenarios), verdicts and stored records are written
//! out per case, and transcripts, receipts, heads, entry hashes, and the
//! stored record's bytes are computed in this file by hand with `sha2`,
//! `blake3`, and `dcbor`, not with the crate's own functions. The generator
//! never calls the verifier.
//!
//! A stage-1 slot case (an entry list and a replay result) becomes a vector
//! by settling every entry with a receipt by the witness the model says is
//! admissible for it ([`wrap`]): an accepted replay is `accept` with no head,
//! a rejected one is `reject` at the same sequence for the same reason, and
//! an unreadable one, now established by its receipt, is `reject` with
//! `unsupported`.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use dcbor::{Map, CBOR};
use sha2::{Digest, Sha256};

use crate::{
    body::{Member, Policy},
    build::{SignedEntry, Signer},
    bundle::{Bundle, Settled},
    grant::{GrantCheck, Refusal},
    head::Head,
    key::Key,
    reason::Reason,
    scenarios::{self as sc, *},
    settle::{By, SettleFault},
    state::State,
    stored::Stored,
    verify::{verify, Input, Outcome, Verdict},
    Grant,
};

// ---------------------------------------------------------------------------
// Fixed times
// ---------------------------------------------------------------------------

/// The verifier's clock in every case unless the case says otherwise.
pub const NOW: u64 = 1_800_000_000;
/// Ten years after [`NOW`]: a late replay.
pub const LATER: u64 = NOW + 315_360_000;
/// A fresh head's time.
pub const FRESH: u64 = NOW - 30;

/// The time of the default receipt for the entry at `seq`.
pub fn receipt_time(seq: u64) -> u64 { 1_799_000_000 + seq }

// ---------------------------------------------------------------------------
// Vector types
// ---------------------------------------------------------------------------

/// The inputs of one call of `verify` (§14), as bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VInput {
    pub xid: [u8; 32],
    pub bundle: Vec<u8>,
    /// The stored record's canonical bytes, or none on first contact.
    pub stored: Option<Vec<u8>>,
    pub now: u64,
    pub nonce: Option<[u8; 32]>,
    pub grant: Option<Vec<u8>>,
    /// The most bundle bytes the caller will read, or none.
    pub cap: Option<u64>,
}

impl VInput {
    pub fn new(xid: [u8; 32], bundle: Vec<u8>) -> VInput {
        VInput { xid, bundle, stored: None, now: NOW, nonce: None, grant: None, cap: None }
    }

    pub fn now(mut self, now: u64) -> VInput {
        self.now = now;
        self
    }

    pub fn nonce(mut self, nonce: [u8; 32]) -> VInput {
        self.nonce = Some(nonce);
        self
    }

    pub fn grant(mut self, body: &[u8]) -> VInput {
        self.grant = Some(body.to_vec());
        self
    }

    pub fn cap(mut self, cap: u64) -> VInput {
        self.cap = Some(cap);
        self
    }

    /// A stored record passed in by hand, not made by an earlier step.
    pub fn record(mut self, stored: Vec<u8>) -> VInput {
        self.stored = Some(stored);
        self
    }
}

/// A head as a verdict reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VHead {
    pub seq: u64,
    pub entry_hash: [u8; 32],
    pub time: u64,
    pub age: u64,
    pub current: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VVerdict {
    Accept {
        seq: u64,
        entry_hash: [u8; 32],
        state_digest: [u8; 32],
        head: Option<VHead>,
    },
    Pending {
        seq: u64,
        cause: SettleFault,
        state_digest: Option<[u8; 32]>,
        head: Option<VHead>,
    },
    Conflict {
        seq: u64,
        entries: [[u8; 32]; 2],
        state_digest: Option<[u8; 32]>,
    },
    /// `history` is the predecessor's state digest an unsupported verdict
    /// reports; `None` for every other rejection.
    Reject {
        seq: Option<u64>,
        reason: Reason,
        history: Option<[u8; 32]>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VGrant {
    Live([u8; 32]),
    Refused(Refusal),
}

/// What one call must return.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VExpect {
    pub verdict: VVerdict,
    pub grant: Option<VGrant>,
    /// The stored record's canonical bytes after the call.
    pub stored: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VStep {
    pub input: VInput,
    pub expect: VExpect,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VCase {
    pub name: String,
    pub note: Option<String>,
    pub steps: Vec<VStep>,
    /// Byte-level values a second implementation can compare one by one.
    pub intermediate: Vec<(String, Vec<u8>)>,
}

impl VCase {
    /// A case of one call.
    pub fn one(name: &str, input: VInput, expect: VExpect) -> VCase {
        VCase::steps(name, vec![(input, expect)])
    }

    /// A case of several calls. The stored record each step expects is the
    /// next step's input.
    pub fn steps(name: &str, steps: Vec<(VInput, VExpect)>) -> VCase {
        let mut out: Vec<VStep> = Vec::new();
        for (mut input, expect) in steps {
            if let Some(prev) = out.last() {
                input.stored = Some(prev.expect.stored.clone());
            }
            out.push(VStep { input, expect });
        }
        VCase { name: name.to_owned(), note: None, steps: out, intermediate: vec![] }
    }

    pub fn note(mut self, note: &str) -> VCase {
        self.note = Some(note.to_owned());
        self
    }

    pub fn with(mut self, name: &str, bytes: &[u8]) -> VCase {
        self.intermediate.push((name.to_owned(), bytes.to_vec()));
        self
    }
}

/// One published file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VFile {
    pub slot: &'static str,
    pub covers: &'static str,
    pub cases: Vec<VCase>,
}

// ---------------------------------------------------------------------------
// Expected values, written by hand
// ---------------------------------------------------------------------------

/// The canonical bytes of a stored record, built here with `dcbor` directly.
pub fn stored(
    head: Option<(u64, [u8; 32], u64)>,
    tip: Option<(u64, [u8; 32])>,
    conflict: Option<(u64, [u8; 32], [u8; 32])>,
    unsupported: Option<u64>,
) -> Vec<u8> {
    let mut m = Map::new();
    m.insert("v", 1u64);
    if let Some((seq, entry, time)) = head {
        let mut h = Map::new();
        h.insert("seq", seq);
        h.insert("entry", CBOR::to_byte_string(entry));
        h.insert("time", time);
        m.insert("head", CBOR::from(h));
    }
    if let Some((seq, entry)) = tip {
        let mut t = Map::new();
        t.insert("seq", seq);
        t.insert("entry", CBOR::to_byte_string(entry));
        m.insert("tip", CBOR::from(t));
    }
    if let Some((seq, a, b)) = conflict {
        let (a, b) = if a < b { (a, b) } else { (b, a) };
        let mut c = Map::new();
        c.insert("seq", seq);
        c.insert("entries", vec![CBOR::to_byte_string(a), CBOR::to_byte_string(b)]);
        m.insert("conflict", CBOR::from(c));
    }
    if let Some(u) = unsupported {
        m.insert("unsupported", u);
    }
    CBOR::from(m).to_cbor_data()
}

pub fn empty() -> Vec<u8> { stored(None, None, None, None) }

/// The tip a chain gives when it is accepted: its last entry.
pub fn tip(c: &Chain) -> Option<(u64, [u8; 32])> { Some((c.state.seq, c.last)) }

/// `accept` at the end of `c` from first contact or from a record whose tip
/// and head are not higher: the record then holds this chain's tip and, when
/// given, the head.
pub fn acc(c: &Chain, head: Option<(&Head, VHead)>) -> VExpect {
    ex(
        accept(c, head.map(|h| h.1)),
        stored(head.and_then(|h| stored_head(h.0)), tip(c), None, None),
    )
}

pub fn ex(verdict: VVerdict, stored: Vec<u8>) -> VExpect {
    VExpect { verdict, grant: None, stored }
}

impl VExpect {
    pub fn grant(mut self, g: VGrant) -> VExpect {
        self.grant = Some(g);
        self
    }
}

pub fn reject(seq: Option<u64>, reason: Reason) -> VVerdict {
    VVerdict::Reject { seq, reason, history: None }
}

/// `unsupported` at the entry after `prior`, reporting `prior`'s state as
/// history.
pub fn unsupported(prior: &Chain) -> VVerdict {
    VVerdict::Reject {
        seq: Some(prior.seq()),
        reason: Reason::Unsupported,
        history: Some(prior.state.digest()),
    }
}

/// `unsupported` at `seq` from a stored record, when this bundle's chain does
/// not reach the predecessor.
pub fn unsupported_bare(seq: u64) -> VVerdict {
    VVerdict::Reject { seq: Some(seq), reason: Reason::Unsupported, history: None }
}

/// `accept` at the end of `chain`, from the model state.
pub fn accept(chain: &Chain, head: Option<VHead>) -> VVerdict {
    VVerdict::Accept {
        seq: chain.state.seq,
        entry_hash: chain.last,
        state_digest: chain.state.digest(),
        head,
    }
}

/// `pending` at the entry after `prior`.
pub fn pending(prior: &Chain, cause: SettleFault) -> VVerdict {
    VVerdict::Pending {
        seq: prior.seq(),
        cause,
        state_digest: Some(prior.state.digest()),
        head: None,
    }
}

/// `conflict` after `prior`, between two entry hashes.
pub fn conflict(prior: &Chain, a: [u8; 32], b: [u8; 32]) -> VVerdict {
    let entries = if a < b { [a, b] } else { [b, a] };
    VVerdict::Conflict { seq: prior.seq(), entries, state_digest: Some(prior.state.digest()) }
}

pub fn vhead(seq: u64, entry_hash: [u8; 32], time: u64, now: u64, current: bool) -> VHead {
    VHead { seq, entry_hash, time, age: now.saturating_sub(time), current }
}

// ---------------------------------------------------------------------------
// Bytes computed by hand
// ---------------------------------------------------------------------------

pub fn sha256(b: &[u8]) -> [u8; 32] { Sha256::digest(b).into() }

/// The wrapped content of a signed entry, read with `dcbor` alone: the entry
/// bytes (§4.2), or `None` when the bytes are not an envelope of that shape.
pub fn entry_bytes_of(signed: &[u8]) -> Option<Vec<u8>> {
    let outer = CBOR::try_from_data(signed).ok()?;
    let (tag, inner) = outer.as_tagged_value()?;
    if tag.value() != 200 {
        return None;
    }
    Some(inner.as_array()?.first()?.to_cbor_data())
}

/// `entry_hash` (§4.2) by hand: BLAKE3 of the entry bytes. Zero bytes for
/// a signed entry that does not parse.
pub fn hash_of(signed: &[u8]) -> [u8; 32] {
    entry_bytes_of(signed).map_or([0; 32], |eb| *blake3::hash(&eb).as_bytes())
}

/// A transcript of §2: `label 0x00 || fields`.
pub fn transcript(label: &str, fields: &[&[u8]]) -> Vec<u8> {
    let mut t = label.as_bytes().to_vec();
    t.push(0);
    for f in fields {
        t.extend_from_slice(f);
    }
    t
}

pub fn receipt_transcript(by: By, xid: &[u8; 32], seq: u64, hash: &[u8; 32], time: u64) -> Vec<u8> {
    let label = match by {
        By::Witness => "identikey/group/settle/v1",
        By::Exit => "identikey/group/exit/v1",
    };
    transcript(label, &[xid, &seq.to_be_bytes(), hash, &time.to_be_bytes()])
}

pub fn head_transcript(
    xid: &[u8; 32],
    seq: u64,
    hash: &[u8; 32],
    time: u64,
    nonce: &[u8; 32],
) -> Vec<u8> {
    transcript(
        "identikey/group/head/v1",
        &[xid, &seq.to_be_bytes(), hash, &time.to_be_bytes(), nonce],
    )
}

pub fn grant_preimage(body: &[u8]) -> Vec<u8> { transcript("identikey/group/grant/v1", &[body]) }

pub fn grant_digest(body: &[u8]) -> [u8; 32] { sha256(&grant_preimage(body)) }

// ---------------------------------------------------------------------------
// Settling entries
// ---------------------------------------------------------------------------

/// A receipt as a case wants it.
#[derive(Clone, Copy, Debug)]
pub struct Rcpt {
    pub seed: u8,
    pub by: By,
    pub time: u64,
    /// The XID the transcript names; the group's own when `None`.
    pub xid: Option<[u8; 32]>,
}

impl Rcpt {
    pub fn witness(seed: u8, seq: u64) -> Rcpt {
        Rcpt { seed, by: By::Witness, time: receipt_time(seq), xid: None }
    }

    pub fn exit(seed: u8, seq: u64) -> Rcpt {
        Rcpt { seed, by: By::Exit, time: receipt_time(seq), xid: None }
    }

    pub fn at(mut self, time: u64) -> Rcpt {
        self.time = time;
        self
    }

    pub fn naming(mut self, xid: [u8; 32]) -> Rcpt {
        self.xid = Some(xid);
        self
    }
}

/// A `Settled` for a presentation at `seq`, with a receipt signed by hand.
pub fn settle(xid: &[u8; 32], p: &Presentation, seq: u64, r: Rcpt) -> Settled {
    let hash = hash_of(&p.signed);
    let named = r.xid.unwrap_or(*xid);
    let sig = signer(r.seed).sign(&receipt_transcript(r.by, &named, seq, &hash, r.time));
    Settled { op: p.signed.clone(), keys: p.keys.clone(), by: r.by, time: r.time, receipt: sig }
}

pub fn settle_entry(xid: &[u8; 32], e: &SignedEntry, seq: u64, r: Rcpt) -> Settled {
    settle(xid, &Presentation::of(e), seq, r)
}

fn witness_seed(k: &Key) -> u8 { try_seed_of(k).unwrap_or(WITNESS) }

/// Every entry of a chain or case settled by the witness the model names for
/// it, at the default time.
pub fn settle_all(xid: &[u8; 32], entries: &[Presentation], witness: &[Key]) -> Vec<Settled> {
    entries
        .iter()
        .zip(witness)
        .enumerate()
        .map(|(i, (p, w))| settle(xid, p, i as u64, Rcpt::witness(witness_seed(w), i as u64)))
        .collect()
}

pub fn settled(c: &Chain) -> Vec<Settled> { settle_all(&c.xid, &c.entries, &c.witness) }

/// A head signed by hand.
pub fn head(
    seed: u8,
    xid: &[u8; 32],
    seq: u64,
    hash: [u8; 32],
    time: u64,
    nonce: [u8; 32],
) -> Head {
    let sig = signer(seed).sign(&head_transcript(xid, seq, &hash, time, &nonce));
    Head { seq, entry: hash, time, nonce, sig }
}

/// The bundle of a chain, every entry settled by its witness.
pub fn bundle(c: &Chain, head: Option<Head>) -> Vec<u8> {
    Bundle { entries: settled(c), rival: vec![], head }.to_bytes()
}

pub fn bundle_of(entries: Vec<Settled>, rival: Vec<Settled>, head: Option<Head>) -> Vec<u8> {
    Bundle { entries, rival, head }.to_bytes()
}

/// A fresh head over the last entry of `c` by `seed`, and what the verdict
/// reports for it.
pub fn fresh_head(c: &Chain, seed: u8) -> (Head, VHead) {
    let h = head(seed, &c.xid, c.state.seq, c.last, FRESH, [0; 32]);
    (h, vhead(c.state.seq, c.last, FRESH, NOW, true))
}

pub fn stored_head(h: &Head) -> Option<(u64, [u8; 32], u64)> { Some((h.seq, h.entry, h.time)) }

// ---------------------------------------------------------------------------
// Grants
// ---------------------------------------------------------------------------

/// A grant body for `xid`: holder `{key}`, scope `{kind: "test", n}`, live
/// from an hour before [`NOW`] to a day after, `head_age` 300.
pub fn grant_body(xid: [u8; 32], n: u8) -> Grant {
    let mut holder = Map::new();
    holder.insert("key", CBOR::to_byte_string(signer(M).public()));
    let mut scope = Map::new();
    scope.insert("kind", "test");
    scope.insert("n", u64::from(n));
    Grant {
        v: 1,
        group: xid,
        holder: CBOR::from(holder),
        scope: CBOR::from(scope),
        nbf: NOW - 3_600,
        exp: NOW + 86_400,
        head_age: 300,
        salt: [n; 16],
    }
}

/// A grant body's bytes, and its digest computed by hand.
pub fn grant_bytes(g: &Grant) -> (Vec<u8>, [u8; 32]) {
    let bytes = g.to_cbor().to_cbor_data();
    let d = grant_digest(&bytes);
    (bytes, d)
}

// ---------------------------------------------------------------------------
// Running a case
// ---------------------------------------------------------------------------

/// What an outcome says, in the vector's terms.
pub fn outcome_expect(o: &Outcome) -> VExpect {
    let vh = |h: &crate::verify::HeadView| VHead {
        seq: h.seq,
        entry_hash: h.entry_hash,
        time: h.time,
        age: h.age,
        current: h.current,
    };
    let verdict = match &o.verdict {
        Verdict::Accept(a) => VVerdict::Accept {
            seq: a.seq,
            entry_hash: a.entry_hash,
            state_digest: a.state_digest,
            head: a.head.as_ref().map(vh),
        },
        Verdict::Pending(p) => VVerdict::Pending {
            seq: p.seq,
            cause: p.cause,
            state_digest: p.state_digest,
            head: p.head.as_ref().map(vh),
        },
        Verdict::Conflict(c) => {
            VVerdict::Conflict { seq: c.seq, entries: c.entries, state_digest: c.state_digest }
        }
        Verdict::Reject(r) => {
            VVerdict::Reject { seq: r.seq, reason: r.reason, history: r.history_digest }
        }
    };
    let grant = o.grant.map(|g| match g {
        GrantCheck::Live { digest } => VGrant::Live(digest),
        GrantCheck::Refused(r) => VGrant::Refused(r),
    });
    VExpect { verdict, grant, stored: o.stored.encode() }
}

/// Call `verify` with a vector input.
pub fn call(input: &VInput) -> Result<Outcome, String> {
    let stored = match &input.stored {
        None => None,
        Some(b) => Some(Stored::decode(b).map_err(|e| format!("stored record: {e}"))?),
    };
    Ok(verify(&Input {
        xid: input.xid,
        bundle: &input.bundle,
        stored: stored.as_ref(),
        now: input.now,
        nonce: input.nonce,
        grant: input.grant.as_deref(),
        cap: input.cap,
    }))
}

/// Run every step of a case and compare with what it expects.
pub fn run_case(slot: &str, case: &VCase) -> Result<(), String> {
    let mut prior: Option<Vec<u8>> = None;
    for (i, step) in case.steps.iter().enumerate() {
        let fail = |what: String| Err(format!("{slot} / {} / step {i}: {what}", case.name));
        // The first step's record is given (none, or one made by hand).
        if i > 0 && step.input.stored != prior {
            return fail("input record is not the previous step's".into());
        }
        let got = outcome_expect(&call(&step.input)?);
        if got != step.expect {
            return fail(format!("expected {:?}, got {:?}", step.expect, got));
        }
        prior = Some(got.stored);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Stage-1 cases as vectors
// ---------------------------------------------------------------------------

/// A stage-1 case as a vector case: every entry settled by its witness.
pub fn wrap(case: &Case) -> VCase {
    let settled = settle_all(&case.xid, &case.entries, &case.witness);
    let input = VInput::new(case.xid, bundle_of(settled, vec![], None));
    let expect = match &case.expect {
        Expect::Accepted { state } => {
            let last = case.entries.last().map_or([0; 32], |p| hash_of(&p.signed));
            let v = VVerdict::Accept {
                seq: state.seq,
                entry_hash: last,
                state_digest: state.digest(),
                head: None,
            };
            // An accepted log stores its last entry as the tip (§10).
            ex(v, stored(None, Some((state.seq, last)), None, None))
        }
        Expect::Rejected { seq, reason } => ex(reject(Some(*seq), *reason), empty()),
        Expect::Unreadable { seq, state, .. } => {
            let v = VVerdict::Reject {
                seq: Some(*seq),
                reason: Reason::Unsupported,
                history: Some(state.digest()),
            };
            ex(v, stored(None, None, None, Some(*seq)))
        }
    };
    VCase::one(&case.name, input, expect)
}

fn wrap_all(cases: Vec<Case>) -> Vec<VCase> { cases.iter().map(wrap).collect() }

// ---------------------------------------------------------------------------
// Slots
// ---------------------------------------------------------------------------

/// The slots of §17, in the order of its table, with their `covers` text.
pub const SLOTS: &[(&str, &str)] = &[
    ("found-xid", "Founding entry bytes, `entry_hash`, and the XID. A rival founding entry is a different XID."),
    ("sign-digest", "Core map, `sign_digest`, and a signature over it. A signature over `entry_hash` is rejected."),
    ("signed-entry-bytes", "Signed entry with three signers. Assertion digests and wire order. Two signing orders give the same bytes."),
    ("co-signers", "Proposer plus two other owners, each verified under its own key. Proposer absent is rejected."),
    ("signature-unattributable", "One extra signature by a key outside the candidate keys. Rejected as presented."),
    ("signature-same-key-twice", "Two signatures by one key. Rejected."),
    ("key-weak", "An added key that is a small-order point, and one that is not a point. Rejected."),
    ("key-non-canonical", "A witness key whose `y` is encoded as the field prime plus three. Rejected."),
    ("signature-ml-dsa", "An ML-DSA signature. Rejected."),
    ("key-tagged-form", "A member key, a witness key, an exit key, and a bundle key in the tagged form with `alg` `p256`. Each rejected under the v1 mechanisms. An Ed25519 key written as a map. Rejected. A bare key of 33 bytes. Rejected."),
    ("key-default-bytes", "A roster of default keys. Its bytes and its state digest are those of the same roster with each key read as a plain 32-byte string."),
    ("algorithm-adoption", "An established policy entry at sequence 5 that names another `auth` value and a tagged witness key. Unreadable, not malformed. Stops at 4, stored, nothing authorized. The same entry without the outgoing witness's receipt, and with a signature in a later layout attached. Neither is established, and nothing is stored."),
    ("entry-elided", "A signature assertion elided, and a content assertion elided. Rejected though signatures verify."),
    ("entry-shape", "A timestamp assertion, a second parent, a missing body, a non-canonical encoding, an entry with no signature. Each rejected."),
    ("kind-found", "A founding entry, accepted, with `State.grants` empty."),
    ("kind-roster", "Add, change, and drop."),
    ("kind-policy", "Rules, witness, and exit key replaced."),
    ("kind-delegate", "A digest becomes standing."),
    ("kind-revoke", "A digest stops standing. The last one leaves `[]`."),
    ("quorum-number", "2 of 3 accepted. One owner plus a non-owner not approved. Two keys of one member count once."),
    ("quorum-majority", "2 of 5 not approved, 3 of 5 approved."),
    ("quorum-all", "3 of 4 not approved."),
    ("quorum-rule-absent", "`group.delegate` with no `delegate` rule. Rejected."),
    ("found-quorum", "One owner, one key, `1 of owner`. Accepted. Three owners, `2 of owner`, all signed. Accepted. A listed member unsigned. Rejected. `2 of owner` with one owner. Rejected."),
    ("policy-root", "An admin under `policy: 1 of admin` rewrites a stricter `delegate` rule, then delegates alone. Accepted. Owners lower their own threshold. Accepted."),
    ("role-key-guard", "Admin mints an owner, drops an owner, re-keys an owner. Each rejected. Owners re-key an owner who lost a key. Accepted."),
    ("lockout-guard", "A role left with no holder, `k` of zero, `k` above the holders, a removal that strands a rule. Each rejected."),
    ("rule-limit-48", "`all` of 49 rejected. The 96th holder of a `majority` role rejected."),
    ("acceptance-present", "A new member and a second key, each signing its entry. Accepted."),
    ("acceptance-missing", "A new member unsigned, an added key unsigned, a promotion unsigned. Each rejected. A promotion signed for the member only by a key the same entry removes from it. Rejected, though that signature approves."),
    ("added-key-never-approves", "A new owner's signature does not count toward `roster`. Key X added to owner A's seat does not count as A. A promotion signed with an old key that the member keeps is consent and approval."),
    ("policy-makes-role-governing", "A policy change names a role in a rule with no signatures from its holders. Accepted."),
    ("expiry", "A receipt dated after `exp` is not a settlement record. One dated before stays effective on late replay."),
    ("receipt", "Transcript bytes and a valid receipt. Wrong key and wrong XID are pending. An entry that would be rejected, placed after a pending entry, is not read: pending."),
    ("receipt-invalid-entry", "A receipt on an entry without its quorum. Rejected, and it does not block a valid sibling."),
    ("receipt-times-not-compared", "A child receipt dated before its parent's. Accepted. A receipt dated after the verifier's clock. Accepted."),
    ("receipt-two-for-one-entry", "Two receipts for one entry at different times. Same chain and state from either."),
    ("receipt-one-chooses", "Two approved siblings, one receipt, both arrival orders. The settled one is effective. With the unsettled one in `entries` and the settled one in `rival`, the bundle is rejected and the verifier does not switch to the rival."),
    ("equivocation", "Two settled siblings. Conflict, state at the predecessor."),
    ("freeze-stored", "After a recorded conflict, a bundle with one sibling still reports conflict. A grant standing at the predecessor is refused. A later replacement does not clear it."),
    ("exit-receipt", "A witness-only replacement settled by the exit key. Accepted, and later heads are by the new witness."),
    ("exit-not-admissible", "An exit receipt on a roster entry, on a replacement that also changes a rule, on a replacement that drops a standing grant, and on the founding entry. Pending, and the founding entry is pending with no state. An exit receipt on a witness-only replacement whose prior policy has no `exit` key. Pending."),
    ("exit-is-witness", "A policy whose exit key is its witness key. Rejected."),
    ("exit-conflict", "The chain's entry at a sequence is an ordinary entry settled by the witness, which leaves the exit key and the roster as they were, and a witness-only replacement with an exit receipt is a rival there. Conflict. The same where a later entry of that chain names another exit key. The exit entry is retired evidence: accept, and no finding is stored. The same two entries the other way: the exit entry in the chain, and the ordinary entry, settled by the witness the exit replaced, as a rival. Retired evidence: accept, and no finding is stored. Two exits at one sequence. Conflict."),
    ("witness-is-member-key", "A policy whose witness key is a member key. Rejected."),
    ("head", "Transcript bytes and a valid head."),
    ("head-rollback", "A stored head at 9 and a stored tip at 9, a log ending at 7. Refused for the tip. A stored record with a head at 9 and no tip, a log ending at 7. Refused for the head."),
    ("head-future", "A head one hour ahead. Rejected. One 60 seconds ahead has age zero."),
    ("head-nonce", "A different nonce. Refused. A non-zero nonce to a verifier that sent none is not interpreted."),
    ("head-behind-chain", "Entries 0 to 9, a revocation at 8, the same witness, a fresh head over 7. Nothing authorized."),
    ("head-past-chain", "Entries 0 to 7 and a head over 9. Rejected. Entries 0 to 7 settled, a pending entry at 8, and a head over 8. Rejected."),
    ("head-old-still-stored", "A verified head at 9 that is too old to authorize, then a log ending at 7. Refused."),
    ("head-retired-witness", "A bundle that ends in the old prefix, with a head by a replaced witness, against a stored later head. Refused. A head by the outgoing witness over the replacement entry. Refused."),
    ("chain-longer-wins", "Two valid chains, one extending the other. The longer is used. After the longer has been verified, the shorter is refused, with a head and with none."),
    ("tip-stored", "A revocation at 2 verified with a head over 1, so the stored head is at 1 and the stored tip at 2. Then the log ending at 1 with the same head. Refused, and the grant is not live. A longer log verified with no head, then the shorter. Refused. A pending entry at 3 stores the tip at 2. A rejected bundle leaves the tip as it was. A record given by the caller that holds a tip and nothing else: the log that has that entry is accepted, and a valid chain that lacks it is refused."),
    ("grant-live", "Body, digest, window, and head age all good."),
    ("grant-refused", "Altered body, another group's XID, outside the window, head too old, shape broken, an extra top-level key, a non-canonical body."),
    ("grant-head-age-limit", "Computed age 60 passes `head_age` 60. Age 61 fails."),
    ("grant-revoked", "Refused against a head that includes the revocation."),
    ("grant-voided", "A policy change without `keep`. Refused."),
    ("grant-kept", "A policy change with `keep`. Still live."),
    ("grant-reissued", "Delegated, revoked, delegated again. Standing."),
    ("state-digest-mismatch", "A wrong `state` with valid signatures and receipt. Rejected."),
    ("reducer-rejections", "One case per rejection in §6, and one per shape rule in §5.2. Step 2 before step 3 for `group` and `seq` (§14): a `group` of 31 bytes beside a wrong `seq`, a wrong `group` beside a `seq` that is text, and a wrong `group` beside a key that is not text each report the step 2 name. The right `group` and `seq` beside a key that is not text is `shape-unknown-key`."),
    ("mechanism-unknown", "A founding policy with another `settle` value. Rejected."),
    ("threshold-form-unknown", "A `k` that is not a number, `majority`, or `all`. Rejected."),
    ("unreadable-established", "An unknown kind at sequence 3, approved under `policy` and settled. State at 2, nothing authorized, and still nothing when later given the shorter log with a fresh head. A grant standing at 2 is refused."),
    ("unreadable-not-established", "The same entry with no witness receipt, and with approvals below the `policy` rule. Rejected as evidence, nothing stored, and a later valid entry at that sequence is accepted."),
    ("unreadable-rival", "An established unreadable entry as a rival beside a readable settled entry at the same sequence. Unsupported, stored, in both delivery orders. It is not ignored as a failed rival and is not a conflict. An unreadable rival that is not established, for want of a witness receipt and for want of approvals. Ignored: accept, and nothing is stored."),
    ("unreadable-policy", "A policy entry with an unknown `settle` value and an undefined key. Unreadable, not malformed. An unknown `visibility` likewise. A `mech` with a fifth slot, with a slot left out, with a key that is not text, and one that is not a map. Each unreadable. An unknown `visibility` with `mech` absent. Unreadable. A key that is not text in the body beside an unknown `settle` value. Unreadable. `mech` absent with `visibility` `public`, `visibility` absent with the v1 `mech`, and `policy` absent. Each malformed: rejected, nothing stored."),
    ("anchor-adoption", "An established policy entry at sequence 5 with another `anchor` value. Stops at 4, stored, nothing authorized."),
    ("limits", "65 signatures by old keys, 17 added keys, a founding roster of 17 keys, of 64, of 65, an entry over 65,536 bytes. A removed key still approves. A member with 64 roles, accepted, and with 65, rejected. A delegate that makes the 1,024th standing grant, accepted, and the 1,025th, rejected. An entry of unknown kind whose body nests 16 deep is established, and one whose body nests 17 deep is rejected with nothing stored. A grant body that nests 16 deep is live, and one that nests 17 deep is not. An unreadable entry with 65 signatures by old keys is not rejected for that."),
    ("bundle-gap", "Entries 0, 1, 3. Rejected."),
    ("rival-ignored", "A rival whose receipt is by another key. The chain is reported as without it. A rival whose parent is not an entry of the chain, and a rival with no parent. Ignored."),
    ("rival-extends", "Entries 0 to 1 with a fresh head over 1, and as a rival the settled revocation at 2. Accept at 1, the head is not current, the grant is not live, and the tip is stored at 2. The same bundle again gives the same result. The bundle without the rival is then refused. An established unreadable entry at 2 as the rival. Unsupported, stored."),
    ("rival-two-settled", "The chain's entry at 1 pending, and two different settled rivals at 1. Conflict, stored. Two different settled rivals at the sequence after the last entry. Conflict, stored, state at the last entry."),
    ("grant-pending", "An entry pending at 3, a grant standing at 2, a fresh head over 2. Pending, the head is not current, and the grant is not live. The bundle that ends at 2 with the same head. Accept, and the grant is live."),
    ("replaced-keys", "The example of §9.2. Against a stored head and tip at 5, with the log to 5: a second entry at sequence 1 signed by the dropped owners' keys with a receipt by the replaced witness, as a rival. Retired evidence: accept at 5, and the record is unchanged. An unknown-kind entry made the same way. The same. A witness-only replacement at 1 signed by the dropped owners' keys with a receipt by the exit key, which is still in office. Retired evidence, for the approvals. The second entry beside the log ending at 1, against the same record. Refused for the tip, and nothing is stored. Their own chain from sequence 1 against the same record. Refused. On first contact: the log ending at 1 with the second entry as a rival. Conflict at 1, stored, and the log to 5 given afterwards is still conflict. The unknown-kind entry the same way. Unsupported at 1, stored. Their own chain with a fresh head. Accept, and the real log is then refused. The whole log to 5 with the second entry as a rival, on first contact. Retired evidence: accept at 5, and no finding is stored. The second entry with no receipt. Ignored."),
    ("tip-then-conflict", "Entries 0 to 1 with a head over 1 and a settled rival R at 2. Accept, the head is not current, and the tip is stored at 2. Then entries 0 to 2 with a different settled entry E at 2, and R as a rival. Refused for the tip, and nothing is stored. The same without R. Refused for the tip. Entries 0 to 2 with R at 2, and E as a rival. Conflict at 2, stored. Entries 0 to 1 with R and E both as rivals, against the stored tip at R. Accept at 1, the head is not current, and nothing is stored. The same bundle with no record. Conflict at 2, stored."),
    ("record-both-findings", "A stored record with a conflict at 3 and an unsupported sequence of 5. Conflict at 3. With a conflict at 5 and an unsupported sequence of 3. Unsupported at 3. With both at 4. Unsupported at 4. Each the same for a valid bundle, for bytes that are not a bundle, and for a bundle over the cap, and the record is stored unchanged. One bundle that shows a conflict at 2 and an established unreadable rival at 4. Both stored, and conflict at 2 is the verdict."),
    ("finding-replaces-lower", "A stored conflict at 4. A bundle that shows a conflict at 2. The stored pair is replaced, and conflict at 2 is the verdict. A bundle that shows a conflict at 6, and one that shows another pair at 4. The stored pair is kept. A stored unsupported sequence of 4 and an established unreadable rival at 2. Replaced by 2. One at 6. Kept at 4. Three settled entries at one sequence in one bundle. The pair stored is the two lowest entry hashes, in either order of `rival`."),
    ("finding-needs-tip", "A stored tip at 5. A log ending at 3 with a settled rival at 2 beside the chain's entry, signed by keys in office at 3. No finding: refused for the tip, and nothing is stored. The same log with an established unreadable rival at 2. Refused for the tip. A log whose entries 0 to 3 are settled and whose entry at 4 is unreadable and passes the four checks. Refused for the tip. The log to 5 with the settled rival at 2. Conflict at 2, stored. That bundle with a head whose signature is bad. Still conflict at 2, and the head is not checked. A record with a head at 5 and no tip, and the log ending at 3 with the settled rival at 2. Refused for the head, and nothing is stored. A chain with a rejected entry at 3 and a settled rival at 2. Rejected for the entry, and nothing is stored."),
    ("retired-witness", "A rival beside a settled entry of the chain, with a receipt by a witness the chain replaces later. Retired evidence: accept, and no finding is stored. The same where the chain later names that witness again. Conflict. A rival with an exit receipt where the chain later names another exit key, and where a later policy has no exit key. Retired evidence. An established unreadable rival with a receipt by a replaced witness. Retired evidence. A rival whose parent is the last entry of the chain gets no second check."),
    ("retired-approvals", "Witness unchanged, rule `2 of owner`. A rival signed by two owners, one of whom the chain re-keys later. Retired evidence: accept. Signed by three, one re-keyed later. Conflict. Signed by two, one of whom later loses the role and keeps the key. Retired evidence. A signer with two keys who signed with the one the chain later removes. Retired evidence. Who signed with both. Conflict. A signer who is dropped and later admitted again with the same key and role. Conflict. An unreadable rival whose `policy` approvals are no longer live. Retired evidence. A roster rival that had to meet a second rule under the role and key guard, where only that rule's approvals are no longer live. Retired evidence."),
    ("retired-proposer", "Witness unchanged, rule `2 of owner`, and a member who holds no role that a rule names. An unknown-kind rival proposed by that member and signed by two owners, where the chain later re-keys the proposer and leaves the owners as they were. Retired evidence: accept, and no finding is stored. The same where the chain leaves the proposer's key in place. Unsupported. A readable rival proposed by an owner the chain later re-keys, with two other owners' approvals live. Retired evidence. A roster rival that gives a member a role, where the member consents with an old key that the chain later removes from it. Retired evidence. The same where the member consents with a key the rival adds. Conflict. A rival that carries a signature it did not need, by an old key the chain later removes. Conflict."),
    ("retired-added-key", "Witness unchanged, rule `2 of owner`. The chain admits a member with key K at sequence 1 and re-keys that member at 2. A roster rival at 1, signed by two owners who keep their keys, that admits the same member with K under another role. Retired evidence: accept, and no finding is stored. The same where the chain leaves K with the member. Conflict. A roster rival that adds a key the chain names in no state. Conflict. A key that the chain removed from a member before the rival's parent, added back to that member by a rival, where the end state does not give it to the member. Retired evidence. A witness key the chain has replaced, added as a member's key by a rival. Retired evidence. An unknown-kind rival that carries a signature by a key the chain has replaced and that is not an old key at its parent. Not needed and not tested: unsupported."),
    ("replay-no-clock", "One bundle replayed at two times. Same state digests."),
];

/// The cases of one slot.
pub fn slot_cases(slot: &str) -> Vec<VCase> {
    match slot {
        "found-xid" => found_xid(),
        "sign-digest" => sign_digest(),
        "signed-entry-bytes" => signed_entry_bytes(),
        "co-signers" => co_signers(),
        "signature-unattributable" => wrap_all(sc::signature_unattributable()),
        "signature-same-key-twice" => wrap_all(sc::signature_same_key_twice()),
        "key-weak" => wrap_all(sc::key_weak()),
        "key-non-canonical" => wrap_all(sc::key_non_canonical()),
        "signature-ml-dsa" => wrap_all(sc::signature_ml_dsa()),
        "key-tagged-form" => key_tagged_form(),
        "key-default-bytes" => key_default_bytes(),
        "algorithm-adoption" => algorithm_adoption(),
        "entry-elided" => wrap_all(sc::entry_elided()),
        "entry-shape" => entry_shape(),
        "kind-found" => kind_found(),
        "kind-roster" => wrap_all(sc::kind_roster()),
        "kind-policy" => wrap_all(sc::kind_policy()),
        "kind-delegate" => wrap_all(sc::kind_delegate()),
        "kind-revoke" => wrap_all(sc::kind_revoke()),
        "quorum-number" => wrap_all(sc::quorum_number()),
        "quorum-majority" => wrap_all(sc::quorum_majority()),
        "quorum-all" => wrap_all(sc::quorum_all()),
        "quorum-rule-absent" => wrap_all(sc::quorum_rule_absent()),
        "found-quorum" => wrap_all(sc::found_quorum()),
        "policy-root" => wrap_all(sc::policy_root()),
        "role-key-guard" => wrap_all(sc::role_key_guard()),
        "lockout-guard" => wrap_all(sc::lockout_guard()),
        "rule-limit-48" => wrap_all(sc::rule_limit_48()),
        "acceptance-present" => wrap_all(sc::acceptance_present()),
        "acceptance-missing" => acceptance_missing(),
        "added-key-never-approves" => wrap_all(sc::added_key_never_approves()),
        "policy-makes-role-governing" => wrap_all(sc::policy_makes_role_governing()),
        "expiry" => expiry(),
        "receipt" => receipt(),
        "receipt-invalid-entry" => receipt_invalid_entry(),
        "receipt-times-not-compared" => receipt_times_not_compared(),
        "receipt-two-for-one-entry" => receipt_two_for_one_entry(),
        "receipt-one-chooses" => receipt_one_chooses(),
        "equivocation" => equivocation(),
        "freeze-stored" => freeze_stored(),
        "exit-receipt" => exit_receipt(),
        "exit-not-admissible" => exit_not_admissible(),
        "exit-is-witness" => exit_is_witness(),
        "exit-conflict" => exit_conflict(),
        "witness-is-member-key" => witness_is_member_key(),
        "head" => head_slot(),
        "head-rollback" => head_rollback(),
        "head-future" => head_future(),
        "head-nonce" => head_nonce(),
        "head-behind-chain" => head_behind_chain(),
        "head-past-chain" => head_past_chain(),
        "head-old-still-stored" => head_old_still_stored(),
        "head-retired-witness" => head_retired_witness(),
        "chain-longer-wins" => chain_longer_wins(),
        "grant-live" => grant_live(),
        "grant-refused" => grant_refused(),
        "grant-head-age-limit" => grant_head_age_limit(),
        "grant-revoked" => grant_revoked(),
        "grant-voided" => grant_voided(),
        "grant-kept" => grant_kept(),
        "grant-reissued" => grant_reissued(),
        "state-digest-mismatch" => wrap_all(sc::state_digest_mismatch()),
        "reducer-rejections" => reducer_rejections(),
        "mechanism-unknown" => mechanism_unknown(),
        "threshold-form-unknown" => wrap_all(sc::threshold_form_unknown()),
        "unreadable-established" => unreadable_established(),
        "unreadable-not-established" => unreadable_not_established(),
        "unreadable-rival" => unreadable_rival(),
        "unreadable-policy" => unreadable_policy(),
        "anchor-adoption" => anchor_adoption(),
        "limits" => limits(),
        "bundle-gap" => bundle_gap(),
        "rival-ignored" => rival_ignored(),
        "replay-no-clock" => replay_no_clock(),
        "tip-stored" => tip_stored(),
        "rival-extends" => rival_extends(),
        "rival-two-settled" => rival_two_settled(),
        "grant-pending" => grant_pending(),
        "replaced-keys" => replaced_keys(),
        "tip-then-conflict" => tip_then_conflict(),
        "record-both-findings" => record_both_findings(),
        "finding-replaces-lower" => finding_replaces_lower(),
        "finding-needs-tip" => finding_needs_tip(),
        "retired-witness" => retired_witness(),
        "retired-approvals" => retired_approvals(),
        "retired-proposer" => retired_proposer(),
        "retired-added-key" => retired_added_key(),
        other => panic!("no slot {other}"),
    }
}

/// Every file, in the order of the §17 table.
pub fn files() -> Vec<VFile> {
    SLOTS.iter().map(|(slot, covers)| VFile { slot, covers, cases: slot_cases(slot) }).collect()
}

// --- byte-level stage-1 slots ----------------------------------------------

/// The core map of a signed entry, by hand: the entry bytes without the
/// `D8 C8 D8 C9` prefix.
fn core_map_of(signed: &[u8]) -> Vec<u8> { entry_bytes_of(signed).unwrap()[4..].to_vec() }

fn sign_digest_of(signed: &[u8]) -> [u8; 32] { sha256(&sha256(&core_map_of(signed))) }

fn found_xid() -> Vec<VCase> {
    let mut cases = wrap_all(sc::found_xid());
    let f = &sc::found_xid()[0].entries[0].signed;
    let eb = entry_bytes_of(f).unwrap();
    let xid = sha256(&[&b"identikey/group/xid/v1\0"[..], &eb].concat());
    cases[0] = cases[0]
        .clone()
        .with("core_map", &core_map_of(f))
        .with("entry_bytes", &eb)
        .with("entry_hash", &hash_of(f))
        .with("xid", &xid)
        .with("signed_entry", f);
    let rival = &sc::found_xid()[1].entries[0].signed;
    let rival_xid =
        sha256(&[&b"identikey/group/xid/v1\0"[..], &entry_bytes_of(rival).unwrap()].concat());
    cases[1] = cases[1].clone().with("rival_xid", &rival_xid);
    cases
}

fn sign_digest() -> Vec<VCase> {
    let mut cases = wrap_all(sc::sign_digest());
    let p = &sc::sign_digest()[0].entries[1];
    let mut c = cases[0]
        .clone()
        .with("core_map", &core_map_of(&p.signed))
        .with("sign_digest", &sign_digest_of(&p.signed))
        .with("entry_hash", &hash_of(&p.signed));
    let sigs = signatures_of(&p.signed);
    for (i, (k, s)) in p.keys.iter().zip(&sigs).enumerate() {
        c = c.with(&format!("key_{i}"), &k.encoded()).with(&format!("signature_{i}"), s);
    }
    cases[0] = c;
    cases
}

/// The raw signatures of a signed entry, by hand, in wire order.
fn signatures_of(signed: &[u8]) -> Vec<[u8; 64]> {
    let outer = CBOR::try_from_data(signed).unwrap();
    let (_, inner) = outer.as_tagged_value().unwrap();
    let items = inner.as_array().unwrap();
    items[1..]
        .iter()
        .map(|a| {
            let data = a.to_cbor_data();
            data[data.len() - 64..].try_into().unwrap()
        })
        .collect()
}

fn assertion_digest(sig: &[u8; 64]) -> [u8; 32] {
    let predicate = sha256(&[0xd9, 0x9c, 0x40, 0x03]);
    let object = sha256(&[&[0xd9, 0x9c, 0x54, 0x82, 0x02, 0x58, 0x40][..], sig].concat());
    sha256(&[predicate, object].concat())
}

fn signed_entry_bytes() -> Vec<VCase> {
    let mut cases = wrap_all(sc::signed_entry_bytes());
    let p = &sc::signed_entry_bytes()[0].entries[0];
    let mut c = cases[0]
        .clone()
        .with("core_map", &core_map_of(&p.signed))
        .with("sign_digest", &sign_digest_of(&p.signed));
    for (i, (k, s)) in p.keys.iter().zip(signatures_of(&p.signed)).enumerate() {
        c = c
            .with(&format!("key_{i}"), &k.encoded())
            .with(&format!("signature_{i}"), &s)
            .with(&format!("assertion_digest_{i}"), &assertion_digest(&s));
    }
    cases[0] = c.with("signed_entry", &p.signed).note(
        "Keys and signatures are listed in wire order (ascending assertion digest). Signing in \
         the order A, B, C and in the order C, B, A gives these same bytes.",
    );
    let roster = [member(A, &[OWNER]), member(B, &[OWNER]), member(C, &[OWNER])];
    let (cba, _) = founding(&roster, &owners_policy(2), SALT, A, &[C, B, A]);
    assert_eq!(cba.to_bytes(), p.signed);
    let Expect::Accepted { state } = &sc::signed_entry_bytes()[0].expect else { panic!() };
    cases.push(
        wrap(&founding_case(
            "signed-entry-bytes",
            "signed in the order C, B, A",
            &cba,
            Expect::Accepted { state: state.clone() },
        ))
        .with("signed_entry", &cba.to_bytes())
        .note("The same entry signed in the opposite order gives the same signed entry bytes."),
    );
    cases
}

fn key_tagged_form() -> Vec<VCase> {
    let mut cases = wrap_all(sc::key_tagged_form());
    // A bundle key in the tagged form, at the bundle level: the supplied key
    // for the second signature of a valid delegate.
    let g = three_owners(2);
    let (d, s) = g.delegate(grant(1), A, &[A, B]);
    let g1 = g.clone().then((d, s));
    let mut entries = settled(&g1);
    let i = entries[1].keys.iter().position(|k| *k == key(B)).unwrap();
    entries[1].keys[i] = p256_key();
    cases.push(
        VCase::one(
            "bundle key tagged",
            VInput::new(g.xid, bundle_of(entries, vec![], None)),
            ex(reject(Some(1), Reason::KeyTaggedForm), empty()),
        )
        .note("The `keys` of a `Settled` carry a p256 key in the tagged form for one signature."),
    );
    // A bundle key that is neither a byte string nor the tagged map.
    let raw = Bundle { entries: settled(&g1), rival: vec![], head: None }.to_cbor();
    let list = raw.as_map().unwrap().get::<&str, CBOR>("entries").unwrap();
    let mut items = list.as_array().unwrap().to_vec();
    let mut keys =
        items[1].as_map().unwrap().get::<&str, CBOR>("keys").unwrap().as_array().unwrap().to_vec();
    keys[0] = CBOR::from(7u64);
    items[1] = with_field(&items[1], "keys", Some(CBOR::from(keys)));
    let bad = with_field(&raw, "entries", Some(CBOR::from(items)));
    cases.push(
        VCase::one(
            "bundle key that is an integer",
            VInput::new(g.xid, bad.to_cbor_data()),
            ex(reject(Some(1), Reason::KeyShape), empty()),
        )
        .note("A `keys` element that is not a `Key` rejects its entry at its sequence (§13)."),
    );
    cases
}

fn entry_shape() -> Vec<VCase> {
    let mut cases = wrap_all(sc::entry_shape());
    let g = three_owners(2);
    let mut entries = settled(&g);
    entries.push(Settled {
        op: CBOR::from(vec![CBOR::from(1u64)]).to_cbor_data(),
        keys: vec![key(A)],
        by: By::Witness,
        time: receipt_time(1),
        receipt: [0; 64],
    });
    cases.push(
        VCase::one(
            "canonical dCBOR that is not an envelope",
            VInput::new(g.xid, bundle_of(entries, vec![], None)),
            ex(reject(Some(1), Reason::EntryEnvelope), empty()),
        )
        .note("The op is the array [1]: one canonical dCBOR item, not the signed-entry layout."),
    );
    cases
}

fn state_bytes_case(c: VCase, state: &State) -> VCase {
    let bytes = state.encoded();
    c.with("state_bytes", &bytes).with("state_digest", &sha256(&bytes))
}

fn key_default_bytes() -> Vec<VCase> {
    let case = &sc::key_default_bytes()[0];
    let Expect::Accepted { state } = &case.expect else { panic!() };
    // The same state written with each key as a plain 32-byte string.
    let mut members = Vec::new();
    for m in &state.roster {
        let mut mm = Map::new();
        mm.insert("xid", CBOR::to_byte_string(m.xid));
        let keys: Vec<CBOR> =
            m.keys.iter().map(|k| CBOR::to_byte_string(k.ed25519_bytes().unwrap())).collect();
        mm.insert("keys", keys);
        mm.insert("roles", m.roles.iter().map(|r| CBOR::from(r.as_str())).collect::<Vec<_>>());
        members.push(CBOR::from(mm));
    }
    let mut s = Map::new();
    s.insert("seq", 0u64);
    s.insert("roster", members);
    s.insert("policy", state.policy.to_cbor());
    s.insert("grants", Vec::<CBOR>::new());
    let plain = CBOR::from(s).to_cbor_data();
    assert_eq!(plain, state.encoded());
    vec![wrap(case).with("state_bytes", &plain).with("state_digest", &sha256(&plain))]
}

fn kind_found() -> Vec<VCase> {
    let case = &sc::kind_found()[0];
    let Expect::Accepted { state } = &case.expect else { panic!() };
    vec![state_bytes_case(wrap(case), state)]
}

// --- stage-2 and stage-3 slots ------------------------------------------------

/// `pending` after `prior`, with the record a first contact then holds: the
/// tip at `prior`'s last entry (§10).
fn pend(prior: &Chain, cause: SettleFault) -> VExpect {
    ex(pending(prior, cause), stored(None, tip(prior), None, None))
}

/// Owners A, B, C under `2 of owner`, with a delegate of `grant(1)` at 1.
fn g1() -> (Chain, Chain, SignedEntry) {
    let g = three_owners(2);
    let (d, s) = g.delegate(grant(1), A, &[A, B]);
    (g.clone(), g.then((d.clone(), s)), d)
}

fn co_signers() -> Vec<VCase> {
    let mut cases = wrap_all(sc::co_signers());
    let g = three_owners(2);
    let (d, _) = g.roster(Some(vec![member(D, &[OWNER])]), None, D, &[A, B, D]);
    let (e, _) = g.delegate(grant(1), A, &[A, B]);
    let mut short = Presentation::of(&e);
    short.keys.truncate(1);
    cases.push(wrap(&g.rejected(
        "co-signers",
        "proposer is a key the entry adds",
        Presentation::of(&d),
        Reason::ActorNotMember,
    )));
    cases.push(
        wrap(&g.rejected(
            "co-signers",
            "one key short of the signatures",
            short,
            Reason::SignatureKeyCount,
        ))
        .note("Two signatures and one supplied key (§13)."),
    );
    cases
}

fn acceptance_missing() -> Vec<VCase> {
    let mut cases = wrap_all(sc::acceptance_missing());
    // Owner A holds keys A and A2. The entry removes A from A's seat and
    // gives A the role admin. Signed for A by A alone: approval, no consent.
    let roster = [member_with(A, &[A, A2], &[OWNER]), member(B, &[OWNER]), member(C, &[OWNER])];
    let g = Chain::found_all(&roster, &owners_policy(2), A);
    let (e, _) = g.roster(Some(vec![member_with(A, &[A2], &[ADMIN, OWNER])]), None, A, &[A, B]);
    cases.push(
        wrap(&g.rejected(
            "acceptance-missing",
            "a promotion signed for the member only by a key the entry removes",
            Presentation::of(&e),
            Reason::AcceptanceMemberUnsigned,
        ))
        .note(
            "Key A approves for owner A as an old key (§4.4), and the roster rule and the guard are \
             met by A and B. A gains admin and signs only with the key the entry removes, so A has \
             not consented (§8.5).",
        ),
    );
    cases
}

fn expiry() -> Vec<VCase> {
    let (g, g1, d) = g1();
    let at = |t: u64| {
        let mut e = settled(&g1);
        e[1] = settle_entry(&g.xid, &d, 1, Rcpt::witness(WITNESS, 1).at(t));
        bundle_of(e, vec![], None)
    };
    vec![
        VCase::one(
            "receipt dated after exp",
            VInput::new(g.xid, at(EXP + 1)),
            pend(&g, SettleFault::ReceiptExpired),
        ),
        VCase::one(
            "receipt dated at exp, replayed ten years later",
            VInput::new(g.xid, at(EXP)).now(EXP + 315_360_000),
            acc(&g1, None),
        ),
        VCase::one(
            "receipt dated before exp, replayed ten years later",
            VInput::new(g.xid, at(EXP - 1)).now(EXP + 315_360_000),
            acc(&g1, None),
        ),
    ]
}

fn receipt() -> Vec<VCase> {
    let (g, g1, d) = g1();
    let xid = g.xid;
    let f = &g1.entries[0];
    let h0 = hash_of(&f.signed);
    let h1 = hash_of(&d.to_bytes());
    let t0 = receipt_transcript(By::Witness, &xid, 0, &h0, receipt_time(0));
    let t1 = receipt_transcript(By::Witness, &xid, 1, &h1, receipt_time(1));
    let with = |r: Rcpt| {
        let mut e = settled(&g1);
        e[1] = settle_entry(&xid, &d, 1, r);
        bundle_of(e, vec![], None)
    };
    let mut wrong_founding = settled(&g1);
    wrong_founding[0] = settle(&xid, f, 0, Rcpt::witness(STRANGER, 0));
    // A pending entry at 1 and, after it, an entry that would be rejected.
    let (bad2, _) = g1.delegate(grant(2), A, &[A]);
    let mut after_pending = settled(&g);
    after_pending.push(settle_entry(&xid, &d, 1, Rcpt::witness(STRANGER, 1)));
    after_pending.push(settle_entry(&xid, &bad2, 2, Rcpt::witness(WITNESS, 2)));
    vec![
        VCase::one(
            "an entry that would be rejected, after a pending entry",
            VInput::new(xid, bundle_of(after_pending, vec![], None)),
            pend(&g, SettleFault::ReceiptInvalid),
        )
        .note("The walk stops at the first pending entry; the entry after it is not read (§14.1 step 2)."),
        VCase::one("valid receipts", VInput::new(xid, bundle(&g1, None)), acc(&g1, None))
            .with("witness_key", &signer(WITNESS).public())
            .with("entry_hash_0", &h0)
            .with("receipt_transcript_0", &t0)
            .with("receipt_0", &signer(WITNESS).sign(&t0))
            .with("entry_hash_1", &h1)
            .with("receipt_transcript_1", &t1)
            .with("receipt_1", &signer(WITNESS).sign(&t1)),
        VCase::one(
            "receipt by another key",
            VInput::new(xid, with(Rcpt::witness(STRANGER, 1))),
            pend(&g, SettleFault::ReceiptInvalid),
        ),
        VCase::one(
            "receipt naming another group",
            VInput::new(xid, with(Rcpt::witness(WITNESS, 1).naming([0x77; 32]))),
            pend(&g, SettleFault::ReceiptInvalid),
        ),
        VCase::one(
            "founding receipt by another key",
            VInput::new(xid, bundle_of(wrong_founding, vec![], None)),
            ex(
                VVerdict::Pending {
                    seq: 0,
                    cause: SettleFault::ReceiptInvalid,
                    state_digest: None,
                    head: None,
                },
                empty(),
            ),
        )
        .note("A founding entry with no settlement record is pending with no state (§9), and no tip is stored."),
    ]
}

fn receipt_invalid_entry() -> Vec<VCase> {
    let (g, g1, d) = g1();
    let (bad, _) = g.delegate(grant(2), A, &[A]);
    let bad_settled = settle_entry(&g.xid, &bad, 1, Rcpt::witness(WITNESS, 1));
    let mut chain_bad = settled(&g);
    chain_bad.push(bad_settled.clone());
    vec![
        VCase::one(
            "receipt on an entry without its quorum",
            VInput::new(g.xid, bundle_of(chain_bad.clone(), vec![], None)),
            ex(reject(Some(1), Reason::RuleNotMet), empty()),
        ),
        VCase::one(
            "it does not block a valid sibling",
            VInput::new(g.xid, bundle_of(settled(&g1), vec![bad_settled], None)),
            acc(&g1, None),
        ),
        VCase::one(
            "invalid entry in the chain, valid sibling as rival",
            VInput::new(
                g.xid,
                bundle_of(
                    chain_bad,
                    vec![settle_entry(&g.xid, &d, 1, Rcpt::witness(WITNESS, 1))],
                    None,
                ),
            ),
            ex(reject(Some(1), Reason::RuleNotMet), empty()),
        )
        .note("A chain entry that fails is a rejected bundle; its rivals are not read."),
    ]
}

fn receipt_times_not_compared() -> Vec<VCase> {
    let (_, g1, d) = g1();
    let (d2, s2) = g1.delegate(grant(2), A, &[A, B]);
    let g2 = g1.clone().then((d2, s2));
    let times = [1_799_000_500u64, 1_799_000_300, 1_799_000_100];
    let entries: Vec<Settled> = g2
        .entries
        .iter()
        .enumerate()
        .map(|(i, p)| settle(&g2.xid, p, i as u64, Rcpt::witness(WITNESS, i as u64).at(times[i])))
        .collect();
    let mut future = settled(&g1);
    future[1] = settle_entry(&g1.xid, &d, 1, Rcpt::witness(WITNESS, 1).at(NOW + 86_400));
    vec![
        VCase::one(
            "each receipt dated before its parent's",
            VInput::new(g2.xid, bundle_of(entries, vec![], None)),
            acc(&g2, None),
        ),
        VCase::one(
            "a receipt dated a day after the verifier's clock",
            VInput::new(g1.xid, bundle_of(future, vec![], None)),
            acc(&g1, None),
        )
        .note("A receipt time is never compared with the verifier's clock (§9)."),
    ]
}

fn receipt_two_for_one_entry() -> Vec<VCase> {
    let (g, g1, d) = g1();
    let at = |t: u64| settle_entry(&g.xid, &d, 1, Rcpt::witness(WITNESS, 1).at(t));
    let with = |s: Settled, rival: Vec<Settled>| {
        let mut e = settled(&g);
        e.push(s);
        bundle_of(e, rival, None)
    };
    let t1 = receipt_time(1);
    let t2 = receipt_time(1) + 5_000;
    vec![
        VCase::one("the first receipt", VInput::new(g.xid, with(at(t1), vec![])), acc(&g1, None)),
        VCase::one("the second receipt", VInput::new(g.xid, with(at(t2), vec![])), acc(&g1, None)),
        VCase::one(
            "the second receipt as a rival",
            VInput::new(g.xid, with(at(t1), vec![at(t2)])),
            acc(&g1, None),
        )
        .note("A rival that is the chain's own entry is ignored, whatever its receipt."),
    ]
}

/// Two approved siblings at 1 on three owners: `grant(1)` and `grant(2)`.
fn siblings() -> (Chain, SignedEntry, SignedEntry) {
    let g = three_owners(2);
    let (s1, _) = g.delegate(grant(1), A, &[A, B]);
    let (s2, _) = g.delegate(grant(2), A, &[A, B]);
    (g, s1, s2)
}

fn receipt_one_chooses() -> Vec<VCase> {
    let (g, s1, s2) = siblings();
    let (_, st1) = g.delegate(grant(1), A, &[A, B]);
    let g1 = g.clone().then((s1.clone(), st1));
    let good = settle_entry(&g.xid, &s1, 1, Rcpt::witness(WITNESS, 1));
    let bad = settle_entry(&g.xid, &s2, 1, Rcpt::witness(STRANGER, 1));
    let chain = |s: Settled, rival: Vec<Settled>, head: Option<Head>| {
        let mut e = settled(&g);
        e.push(s);
        bundle_of(e, rival, head)
    };
    let (h1, vh1) = fresh_head(&g1, WITNESS);
    let st = stored(stored_head(&h1), tip(&g1), None, None);
    vec![
        VCase::one(
            "settled sibling in entries, unsettled one as rival",
            VInput::new(g.xid, chain(good.clone(), vec![bad.clone()], None)),
            acc(&g1, None),
        ),
        VCase::one(
            "unsettled sibling in entries, settled one as rival",
            VInput::new(g.xid, chain(bad.clone(), vec![good.clone()], None)),
            ex(reject(Some(1), Reason::SiblingSettled), empty()),
        )
        .note("The rival is the effective entry, so the chain presented is rejected and the verifier does not switch to the rival (§13)."),
        VCase::steps(
            "unsettled sibling first, then the settled one",
            vec![
                (VInput::new(g.xid, chain(bad.clone(), vec![], None)), pend(&g, SettleFault::ReceiptInvalid)),
                (VInput::new(g.xid, chain(good.clone(), vec![], None)), acc(&g1, None)),
            ],
        ),
        VCase::steps(
            "settled sibling first, with a head, then the unsettled one",
            vec![
                (VInput::new(g.xid, chain(good, vec![], Some(h1))), acc(&g1, Some((&h1, vh1)))),
                (VInput::new(g.xid, chain(bad, vec![], None)), ex(reject(None, Reason::TipRollback), st)),
            ],
        ),
    ]
}

fn equivocation() -> Vec<VCase> {
    let (g, s1, s2) = siblings();
    let x1 = settle_entry(&g.xid, &s1, 1, Rcpt::witness(WITNESS, 1));
    let x2 = settle_entry(&g.xid, &s2, 1, Rcpt::witness(WITNESS, 1));
    let h1 = s1.content.entry_hash();
    let h2 = s2.content.entry_hash();
    let chain = |s: Settled, rival: Settled| {
        let mut e = settled(&g);
        e.push(s);
        bundle_of(e, vec![rival], None)
    };
    let st = stored(None, None, Some((1, h1, h2)), None);
    let (_, st1) = g.delegate(grant(1), A, &[A, B]);
    let mut long = g.clone().then((s1.clone(), st1));
    for n in 3..=4 {
        long = long.clone().then(long.delegate(grant(n), A, &[A, B]));
    }
    vec![
        VCase::one(
            "two settled siblings",
            VInput::new(g.xid, chain(x1.clone(), x2.clone())),
            ex(conflict(&g, h1, h2), st.clone()),
        ),
        VCase::one(
            "the same siblings delivered the other way",
            VInput::new(g.xid, chain(x2.clone(), x1.clone())),
            ex(conflict(&g, h1, h2), st.clone()),
        ),
        VCase::one(
            "a settled sibling at an old sequence",
            VInput::new(g.xid, bundle_of(settled(&long), vec![x2], None)),
            ex(conflict(&g, h1, h2), st),
        )
        .note("A rival that verifies at any sequence of the chain freezes the group at that predecessor (§9.3, §13)."),
    ]
}

fn freeze_stored() -> Vec<VCase> {
    let g = three_owners(2);
    let gb = grant_body(g.xid, 1);
    let (gbytes, gd) = grant_bytes(&gb);
    let gd_chain = g.clone().then(g.delegate(gd, A, &[A, B]));
    let (s1, st1) = gd_chain.delegate(grant(1), A, &[A, B]);
    let (s2, _) = gd_chain.delegate(grant(2), A, &[A, B]);
    let g2 = gd_chain.clone().then((s1.clone(), st1));
    let x2 = settle_entry(&g.xid, &s2, 2, Rcpt::witness(WITNESS, 2));
    let h1 = s1.content.entry_hash();
    let h2 = s2.content.entry_hash();
    let st = stored(None, None, Some((2, h1, h2)), None);
    let cf = conflict(&gd_chain, h1, h2);
    let refused = VGrant::Refused(Refusal::GroupConflict);
    let mut p = owners_policy(2);
    p.witness = key(WITNESS2);
    let g3 = g2.clone().then(g2.set_policy(&p, Some(g2.state.grants.clone()), A, &[A, B]));
    let (fh2, _) = fresh_head(&g2, WITNESS);
    let (fh3, _) = fresh_head(&g3, WITNESS2);
    // At 1, an unknown-kind entry approved and settled, and a second delegate.
    let u1 = unknown_kind(&g, &[A, B]);
    let xu1 = settle_entry(&g.xid, &u1, 1, Rcpt::witness(WITNESS, 1));
    let (s9, _) = g.delegate(grant(9), A, &[A, B]);
    let x9 = settle_entry(&g.xid, &s9, 1, Rcpt::witness(WITNESS, 1));
    let hd = gd_chain.last;
    let h9 = s9.content.entry_hash();
    let first = (
        VInput::new(g.xid, bundle_of(settled(&g2), vec![x2], None)).grant(&gbytes),
        ex(cf.clone(), st.clone()).grant(refused),
    );
    vec![
        VCase::steps(
            "a recorded conflict governs later bundles",
            vec![
                first.clone(),
                (
                    VInput::new(g.xid, bundle(&g2, Some(fh2))).grant(&gbytes),
                    ex(cf.clone(), st.clone()).grant(refused),
                ),
                (
                    VInput::new(g.xid, bundle(&g3, Some(fh3))).grant(&gbytes),
                    ex(cf.clone(), st.clone()).grant(refused),
                ),
                (
                    VInput::new(g.xid, vec![0xff]),
                    ex(VVerdict::Conflict { seq: 2, entries: sorted(h1, h2), state_digest: None }, st.clone()),
                ),
            ],
        )
        .note(
            "Step 1 finds the conflict and stores it. Step 2 gives one sibling with a fresh head, \
             step 3 a later witness replacement, step 4 bytes that are not a bundle. Each still \
             reports the conflict, the grant standing at the predecessor is refused, and the head \
             and tip are not stored (gap 21).",
        ),
        VCase::steps(
            "a stored conflict and a lower unsupported finding",
            vec![
                first.clone(),
                (
                    VInput::new(g.xid, bundle_of(settled(&g2), vec![xu1], None)),
                    ex(unsupported(&g), stored(None, None, Some((2, h1, h2)), Some(1))),
                ),
            ],
        )
        .note("The record holds both. The lower sequence governs: unsupported at 1 (gap 20)."),
        VCase::steps(
            "a lower conflict replaces the stored one",
            vec![
                first,
                (
                    VInput::new(g.xid, bundle_of(settled(&g2), vec![x9], None)),
                    ex(conflict(&g, hd, h9), stored(None, None, Some((1, hd, h9)), None)),
                ),
            ],
        )
        .note("A conflict at 1 is found beside the stored one at 2. The record keeps the lower (gap 21)."),
    ]
}

fn sorted(a: [u8; 32], b: [u8; 32]) -> [[u8; 32]; 2] {
    if a < b {
        [a, b]
    } else {
        [b, a]
    }
}

/// A witness replacement to `witness`, keeping every standing grant.
fn replacement(c: &Chain, witness: u8) -> (SignedEntry, State) {
    let mut p = c.state.policy.clone();
    p.witness = key(witness);
    let keep = if c.state.grants.is_empty() { None } else { Some(c.state.grants.clone()) };
    c.set_policy(&p, keep, A, &[A, B])
}

fn exit_receipt() -> Vec<VCase> {
    let g = three_owners(2);
    let (w, ws) = replacement(&g, WITNESS2);
    let gw = g.clone().then((w.clone(), ws));
    let mut e = settled(&g);
    e.push(settle_entry(&g.xid, &w, 1, Rcpt::exit(EXIT, 1)));
    let (h1, vh1) = fresh_head(&gw, WITNESS2);
    let (d, ds) = gw.delegate(grant(1), A, &[A, B]);
    let gd = gw.clone().then((d.clone(), ds));
    let mut e2 = e.clone();
    e2.push(settle_entry(&g.xid, &d, 2, Rcpt::witness(WITNESS2, 2)));
    let (h2, vh2) = fresh_head(&gd, WITNESS2);
    let k = g.clone().then(g.delegate(grant(1), A, &[A, B]));
    let (kw, kws) = replacement(&k, WITNESS2);
    let kg = k.clone().then((kw.clone(), kws));
    let mut ke = settled(&k);
    ke.push(settle_entry(&g.xid, &kw, 2, Rcpt::exit(EXIT, 2)));
    let hw = w.content.entry_hash();
    let tx = receipt_transcript(By::Exit, &g.xid, 1, &hw, receipt_time(1));
    vec![
        VCase::one(
            "witness-only replacement settled by the exit key",
            VInput::new(g.xid, bundle_of(e, vec![], Some(h1))),
            acc(&gw, Some((&h1, vh1))),
        )
        .with("exit_key", &signer(EXIT).public())
        .with("entry_hash_1", &hw)
        .with("exit_transcript_1", &tx)
        .with("exit_receipt_1", &signer(EXIT).sign(&tx)),
        VCase::one(
            "a later entry settled and headed by the new witness",
            VInput::new(g.xid, bundle_of(e2, vec![], Some(h2))),
            acc(&gd, Some((&h2, vh2))),
        ),
        VCase::one(
            "a replacement that keeps every standing grant",
            VInput::new(g.xid, bundle_of(ke, vec![], None)),
            acc(&kg, None),
        ),
    ]
}

fn exit_not_admissible() -> Vec<VCase> {
    let g = three_owners(2);
    let by_exit = |c: &Chain, e: &SignedEntry| {
        let mut s = settled(c);
        s.push(settle_entry(&c.xid, e, c.seq(), Rcpt::exit(EXIT, c.seq())));
        bundle_of(s, vec![], None)
    };
    let (roster, _) = g.roster(Some(vec![member(D, &[OWNER])]), None, A, &[A, B, D]);
    let mut p = owners_policy(2);
    p.witness = key(WITNESS2);
    p.rules.delegate = Some(num(1, OWNER));
    let (rule, _) = g.set_policy(&p, None, A, &[A, B]);
    let k = g.clone().then(g.delegate(grant(1), A, &[A, B]));
    let mut p2 = owners_policy(2);
    p2.witness = key(WITNESS2);
    let (drops, _) = k.set_policy(&p2, None, A, &[A, B]);
    let roster3 = [member(A, &[OWNER]), member(B, &[OWNER]), member(C, &[OWNER])];
    let mut nx = owners_policy(2);
    nx.exit = None;
    let n = Chain::found(&roster3, &nx, A, &[A, B, C]);
    let mut nw_p = nx.clone();
    nw_p.witness = key(WITNESS2);
    let (nw, _) = n.set_policy(&nw_p, None, A, &[A, B]);
    let (nroster, _) = n.roster(Some(vec![member(D, &[OWNER])]), None, A, &[A, B, D]);
    let mut founding_exit = settled(&g);
    founding_exit[0] = settle(&g.xid, &g.entries[0], 0, Rcpt::exit(EXIT, 0));
    let na = SettleFault::ExitNotAdmissible;
    vec![
        VCase::one("on a roster entry", VInput::new(g.xid, by_exit(&g, &roster)), pend(&g, na)),
        VCase::one(
            "on a replacement that also changes a rule",
            VInput::new(g.xid, by_exit(&g, &rule)),
            pend(&g, na),
        ),
        VCase::one(
            "on a replacement that drops a standing grant",
            VInput::new(k.xid, by_exit(&k, &drops)),
            pend(&k, na),
        ),
        VCase::one(
            "where the prior policy has no exit key",
            VInput::new(n.xid, by_exit(&n, &nw)),
            pend(&n, SettleFault::ExitAbsent),
        ),
        VCase::one(
            "on a roster entry where the prior policy has no exit key",
            VInput::new(n.xid, by_exit(&n, &nroster)),
            pend(&n, na),
        )
        .note("`exit-absent` is only for a witness-only replacement (§17.1). Any other entry is `exit-not-admissible`."),
        VCase::one(
            "on the founding entry",
            VInput::new(g.xid, bundle_of(founding_exit, vec![], None)),
            ex(VVerdict::Pending { seq: 0, cause: na, state_digest: None, head: None }, empty()),
        ),
    ]
}

fn exit_is_witness() -> Vec<VCase> {
    let g = three_owners(2);
    let p = Policy::v1(owners_policy(2).rules, key(WITNESS), Some(key(WITNESS)));
    let (e, _) = g.set_policy(&p, None, A, &[A, B]);
    let fp = Policy::v1(owners_policy(1).rules, key(WITNESS), Some(key(WITNESS)));
    let (f, _) = founding(&[member(A, &[OWNER])], &fp, SALT, A, &[A]);
    let s = "exit-is-witness";
    vec![
        wrap(&g.rejected(
            s,
            "a policy change whose exit key is its witness key",
            Presentation::of(&e),
            Reason::ExitIsWitness,
        )),
        wrap(&founding_case(
            s,
            "a founding policy whose exit key is its witness key",
            &f,
            Expect::Rejected { seq: 0, reason: Reason::ExitIsWitness },
        )),
    ]
}

fn exit_conflict() -> Vec<VCase> {
    let g = three_owners(2);
    let (d, ds) = g.delegate(grant(1), A, &[A, B]);
    let (w, ws) = replacement(&g, WITNESS2);
    let gw = g.clone().then((w.clone(), ws));
    let (w2, _) = replacement(&g, WITNESS3);
    // The ordinary entry at 1, then a policy entry at 2 that names another
    // exit key.
    let gd = g.clone().then((d.clone(), ds));
    let mut p2 = gd.state.policy.clone();
    p2.exit = Some(key(EXIT2));
    let gx = gd.clone().then(gd.set_policy(&p2, Some(gd.state.grants.clone()), A, &[A, B]));
    let xd = settle_entry(&g.xid, &d, 1, Rcpt::witness(WITNESS, 1));
    let xw = settle_entry(&g.xid, &w, 1, Rcpt::exit(EXIT, 1));
    let xw2 = settle_entry(&g.xid, &w2, 1, Rcpt::exit(EXIT, 1));
    let chain = |s: &Settled, r: &Settled| {
        let mut e = settled(&g);
        e.push(s.clone());
        bundle_of(e, vec![r.clone()], None)
    };
    let hd = d.content.entry_hash();
    let hw = w.content.entry_hash();
    let hw2 = w2.content.entry_hash();
    vec![
        VCase::one(
            "an exit races a settled ordinary entry",
            VInput::new(g.xid, chain(&xd, &xw)),
            ex(conflict(&g, hd, hw), stored(None, None, Some((1, hd, hw)), None)),
        )
        .note("The chain ends at the delegate at 1, which leaves the exit key and the roster as they were. In the end state X is the exit key, A and B are owners with the keys that signed, and A, the proposer, still holds its key: the exit entry passes the second check (§9.2, §9.4). Conflict at 1."),
        VCase::one(
            "the race where a later entry of the chain names another exit key",
            VInput::new(g.xid, bundle_of(settled(&gx), vec![xw.clone()], None)),
            acc(&gx, None),
        )
        .note("The policy entry at 2 names another exit key. X is not in office in the end state at 2, so the exit entry at 1 is retired evidence (§9.2, §9.4). Accept, and no finding is stored; the record holds the accepted chain's tip."),
        VCase::one(
            "the same race delivered the other way",
            VInput::new(g.xid, chain(&xw, &xd)),
            acc(&gw, None),
        )
        .note("The exit entry is in the chain and replaces W. The ordinary entry beside it was settled by W, which is not the witness in the end state: retired evidence (§9.2). Accept, and no conflict is stored; the record holds the accepted chain's tip."),
        VCase::one(
            "two exits",
            VInput::new(g.xid, chain(&xw, &xw2)),
            ex(conflict(&g, hw, hw2), stored(None, None, Some((1, hw, hw2)), None)),
        ),
    ]
}

fn witness_is_member_key() -> Vec<VCase> {
    let s = "witness-is-member-key";
    let g = three_owners(2);
    let (e, _) = g.set_policy(
        &Policy::v1(owners_policy(2).rules, key(A), Some(key(EXIT))),
        None,
        A,
        &[A, B],
    );
    let (f, _) = founding(
        &[member(A, &[OWNER])],
        &Policy::v1(owners_policy(1).rules, key(A), None),
        SALT,
        A,
        &[A],
    );
    let (r, _) =
        g.roster(Some(vec![member_with(D, &[WITNESS], &[OWNER])]), None, A, &[A, B, WITNESS]);
    vec![
        wrap(&g.rejected(
            s,
            "a policy change whose witness key is a member key",
            Presentation::of(&e),
            Reason::WitnessIsMemberKey,
        )),
        wrap(&founding_case(
            s,
            "a founding policy whose witness key is a member key",
            &f,
            Expect::Rejected { seq: 0, reason: Reason::WitnessIsMemberKey },
        )),
        wrap(&g.rejected(
            s,
            "a roster entry that adds the witness key to a member",
            Presentation::of(&r),
            Reason::WitnessIsMemberKey,
        )),
    ]
}

/// Owners A, B, C and delegates of `grant(1..=n)`: entries 0 to n.
fn delegates(n: u8) -> Vec<Chain> {
    let mut out = vec![three_owners(2)];
    for k in 1..=n {
        let c = out.last().unwrap().clone();
        out.push(c.clone().then(c.delegate(grant(k), A, &[A, B])));
    }
    out
}

fn head_slot() -> Vec<VCase> {
    let c = delegates(2);
    let g2 = &c[2];
    let (h, vh) = fresh_head(g2, WITNESS);
    let t = head_transcript(&g2.xid, 2, &g2.last, FRESH, &[0; 32]);
    let early = head(WITNESS, &g2.xid, 1, c[1].last, FRESH, [0; 32]);
    vec![
        VCase::one(
            "a valid head over the last entry",
            VInput::new(g2.xid, bundle(g2, Some(h))),
            acc(g2, Some((&h, vh))),
        )
        .with("witness_key", &signer(WITNESS).public())
        .with("head_transcript", &t)
        .with("head_sig", &signer(WITNESS).sign(&t)),
        VCase::one(
            "a valid head over an earlier entry",
            VInput::new(g2.xid, bundle(g2, Some(early))),
            ex(
                accept(g2, Some(vhead(1, c[1].last, FRESH, NOW, false))),
                stored(stored_head(&early), tip(g2), None, None),
            ),
        )
        .note("A head over an earlier entry verifies and is stored, and authorizes nothing (§10)."),
    ]
}

fn head_rollback() -> Vec<VCase> {
    let c = delegates(9);
    let (h9, vh9) = fresh_head(&c[9], WITNESS);
    let st = stored(stored_head(&h9), tip(&c[9]), None, None);
    let hand = stored(stored_head(&h9), None, None, None);
    vec![
        VCase::steps(
            "a stored head and tip at 9, then a log ending at 7",
            vec![
                (VInput::new(c[9].xid, bundle(&c[9], Some(h9))), acc(&c[9], Some((&h9, vh9)))),
                (VInput::new(c[7].xid, bundle(&c[7], None)), ex(reject(None, Reason::TipRollback), st)),
            ],
        )
        .note("A record the verifier made holds the tip at or past the head, and the tip is checked first (§10)."),
        VCase::one(
            "a stored head at 9 and no tip, then a log ending at 7",
            VInput::new(c[7].xid, bundle(&c[7], None)).record(hand.clone()),
            ex(reject(None, Reason::HeadRollback), hand),
        )
        .note("The stored record is made by hand: a head at 9 and no tip. Only such a record is refused for the head (§10)."),
    ]
}

fn head_future() -> Vec<VCase> {
    let c = delegates(1);
    let g = &c[1];
    let at = |t: u64| head(WITNESS, &g.xid, 1, g.last, t, [0; 32]);
    let h60 = at(NOW + 60);
    vec![
        VCase::one(
            "a head one hour ahead",
            VInput::new(g.xid, bundle(g, Some(at(NOW + 3_600)))),
            ex(reject(None, Reason::HeadFuture), empty()),
        ),
        VCase::one(
            "a head 60 seconds ahead has age zero",
            VInput::new(g.xid, bundle(g, Some(h60))),
            acc(g, Some((&h60, vhead(1, g.last, NOW + 60, NOW, true)))),
        ),
        VCase::one(
            "a head 61 seconds ahead",
            VInput::new(g.xid, bundle(g, Some(at(NOW + 61)))),
            ex(reject(None, Reason::HeadFuture), empty()),
        ),
    ]
}

fn head_nonce() -> Vec<VCase> {
    let c = delegates(1);
    let g = &c[1];
    let n1 = [0x4e; 32];
    let n2 = [0x4f; 32];
    let with = |n: [u8; 32]| head(WITNESS, &g.xid, 1, g.last, FRESH, n);
    let ok = |h: &Head| acc(g, Some((h, vhead(1, g.last, FRESH, NOW, true))));
    vec![
        VCase::one(
            "a different nonce",
            VInput::new(g.xid, bundle(g, Some(with(n2)))).nonce(n1),
            ex(reject(None, Reason::HeadNonce), empty()),
        ),
        VCase::one(
            "the nonce sent",
            VInput::new(g.xid, bundle(g, Some(with(n1)))).nonce(n1),
            ok(&with(n1)),
        ),
        VCase::one(
            "a non-zero nonce to a verifier that sent none",
            VInput::new(g.xid, bundle(g, Some(with(n2)))),
            ok(&with(n2)),
        ),
        VCase::one(
            "a nonce sent and a head that answers none",
            VInput::new(g.xid, bundle(g, Some(with([0; 32])))).nonce(n1),
            ex(reject(None, Reason::HeadNonce), empty()),
        ),
    ]
}

/// Owners A, B, C; a real grant body delegated at 1; delegates of
/// `grant(2..)` after it. Returns the chain at each sequence and the grant.
fn with_grant(len: u8) -> (Vec<Chain>, Vec<u8>, [u8; 32], Grant) {
    let g = three_owners(2);
    let body = grant_body(g.xid, 1);
    let (bytes, d) = grant_bytes(&body);
    let mut out = vec![g.clone(), g.clone().then(g.delegate(d, A, &[A, B]))];
    for k in 2..=len {
        let c = out.last().unwrap().clone();
        out.push(c.clone().then(c.delegate(grant(k), A, &[A, B])));
    }
    (out, bytes, d, body)
}

fn head_behind_chain() -> Vec<VCase> {
    let (c, bytes, d, _) = with_grant(7);
    let g7 = c[7].clone();
    let g8 = g7.clone().then(g7.revoke(d, A, &[A, B]));
    let g9 = g8.clone().then(g8.delegate(grant(9), A, &[A, B]));
    let h7 = head(WITNESS, &g9.xid, 7, g7.last, FRESH, [0; 32]);
    vec![VCase::one(
        "a fresh head over 7 of a chain ending at 9",
        VInput::new(g9.xid, bundle(&g9, Some(h7))).grant(&bytes),
        ex(accept(&g9, Some(vhead(7, g7.last, FRESH, NOW, false))), stored(stored_head(&h7), tip(&g9), None, None))
            .grant(VGrant::Refused(Refusal::GrantHeadBehind)),
    )
    .note("The grant was standing at 7 and revoked at 8. A head over 7 is not current, so nothing is authorized.")]
}

fn head_past_chain() -> Vec<VCase> {
    let c = delegates(7);
    let g = &c[7];
    vec![
        VCase::one(
            "a head over 9 on entries 0 to 7",
            VInput::new(
                g.xid,
                bundle(g, Some(head(WITNESS, &g.xid, 9, [0x99; 32], FRESH, [0; 32]))),
            ),
            ex(reject(None, Reason::HeadPastChain), empty()),
        ),
        {
            let (p8, _) = g.delegate(grant(8), A, &[A, B]);
            let mut entries = settled(g);
            entries.push(settle_entry(&g.xid, &p8, 8, Rcpt::witness(STRANGER, 8)));
            let h8 = head(WITNESS, &g.xid, 8, p8.content.entry_hash(), FRESH, [0; 32]);
            VCase::one(
                "entries 0 to 7 settled, a pending entry at 8, and a head over 8",
                VInput::new(g.xid, bundle_of(entries, vec![], Some(h8))),
                ex(reject(None, Reason::HeadPastChain), empty()),
            )
            .note("The pending entry is not part of the settled chain, so a head over it is past the chain (§10).")
        },
        VCase::one(
            "a head over 5 naming another entry",
            VInput::new(
                g.xid,
                bundle(g, Some(head(WITNESS, &g.xid, 5, [0x55; 32], FRESH, [0; 32]))),
            ),
            ex(reject(None, Reason::HeadEntryMismatch), empty()),
        ),
    ]
}

fn head_old_still_stored() -> Vec<VCase> {
    let (c, bytes, _, _) = with_grant(9);
    let old = NOW - 100_000;
    let h9 = head(WITNESS, &c[9].xid, 9, c[9].last, old, [0; 32]);
    let st = stored(stored_head(&h9), tip(&c[9]), None, None);
    let (h7, _) = fresh_head(&c[7], WITNESS);
    vec![VCase::steps(
        "a head at 9 too old to authorize, then a log ending at 7",
        vec![
            (
                VInput::new(c[9].xid, bundle(&c[9], Some(h9))).grant(&bytes),
                ex(accept(&c[9], Some(vhead(9, c[9].last, old, NOW, true))), st.clone())
                    .grant(VGrant::Refused(Refusal::GrantHeadTooOld)),
            ),
            (
                VInput::new(c[7].xid, bundle(&c[7], Some(h7))),
                ex(reject(None, Reason::TipRollback), st),
            ),
        ],
    )]
}

fn head_retired_witness() -> Vec<VCase> {
    let c = delegates(1);
    let g1 = c[1].clone();
    let (w, ws) = replacement(&g1, WITNESS2);
    let g2 = g1.clone().then((w, ws));
    let g3 = g2.clone().then(g2.delegate(grant(3), A, &[A, B]));
    let (h3, vh3) = fresh_head(&g3, WITNESS2);
    let st = stored(stored_head(&h3), tip(&g3), None, None);
    let (old1, vold1) = fresh_head(&g1, WITNESS);
    let old2 = head(WITNESS, &g2.xid, 2, g2.last, FRESH, [0; 32]);
    vec![
        VCase::steps(
            "a stored later head and tip refuse the old prefix",
            vec![
                (VInput::new(g3.xid, bundle(&g3, Some(h3))), acc(&g3, Some((&h3, vh3)))),
                (VInput::new(g1.xid, bundle(&g1, Some(old1))), ex(reject(None, Reason::TipRollback), st)),
            ],
        ),
        VCase::one(
            "the outgoing witness over the replacement entry",
            VInput::new(g2.xid, bundle(&g2, Some(old2))),
            ex(reject(None, Reason::HeadSignature), empty()),
        ),
        VCase::one(
            "first contact with the old prefix",
            VInput::new(g1.xid, bundle(&g1, Some(old1))),
            acc(&g1, Some((&old1, vold1))),
        )
        .note("§9.2: a verifier with no stored record, shown a valid prefix that ends before the replacement and a fresh head by the witness named there, accepts it."),
    ]
}

fn chain_longer_wins() -> Vec<VCase> {
    let c = delegates(5);
    let (h3, vh3) = fresh_head(&c[3], WITNESS);
    let (h5, vh5) = fresh_head(&c[5], WITNESS);
    let s5 = stored(stored_head(&h5), tip(&c[5]), None, None);
    let t5 = stored(None, tip(&c[5]), None, None);
    vec![
        VCase::steps(
            "the shorter chain, the longer, then the shorter with a head and with none",
            vec![
                (VInput::new(c[3].xid, bundle(&c[3], Some(h3))), acc(&c[3], Some((&h3, vh3)))),
                (VInput::new(c[5].xid, bundle(&c[5], Some(h5))), acc(&c[5], Some((&h5, vh5)))),
                (
                    VInput::new(c[3].xid, bundle(&c[3], Some(h3))),
                    ex(reject(None, Reason::TipRollback), s5.clone()),
                ),
                (
                    VInput::new(c[3].xid, bundle(&c[3], None)),
                    ex(reject(None, Reason::TipRollback), s5),
                ),
            ],
        ),
        VCase::steps(
            "the longer chain with no head, then the shorter",
            vec![
                (VInput::new(c[5].xid, bundle(&c[5], None)), acc(&c[5], None)),
                (
                    VInput::new(c[3].xid, bundle(&c[3], Some(h3))),
                    ex(reject(None, Reason::TipRollback), t5),
                ),
            ],
        )
        .note("The longer chain is remembered through its tip, with or without a head (§10)."),
    ]
}

fn tip_stored() -> Vec<VCase> {
    let (c, bytes, d, _) = with_grant(2);
    let c1 = c[1].clone();
    let r2 = c1.clone().then(c1.revoke(d, A, &[A, B]));
    let h1 = head(WITNESS, &c1.xid, 1, c1.last, FRESH, [0; 32]);
    let st = stored(stored_head(&h1), tip(&r2), None, None);
    let d5 = delegates(5);
    let t5 = stored(None, tip(&d5[5]), None, None);
    // A pending entry at 3 after `c[2]`.
    let g2 = c[2].clone();
    let (p3, _) = g2.delegate(grant(3), A, &[A, B]);
    let mut pending3 = settled(&g2);
    pending3.push(settle_entry(&g2.xid, &p3, 3, Rcpt::witness(STRANGER, 3)));
    // A rejected entry at 3 after `c[2]`.
    let (bad3, _) = g2.delegate(grant(3), A, &[A]);
    let mut rejected3 = settled(&g2);
    rejected3.push(settle_entry(&g2.xid, &bad3, 3, Rcpt::witness(WITNESS, 3)));
    let g3 = g2.clone().then(g2.delegate(grant(3), A, &[A, B]));
    let t2 = stored(None, tip(&g2), None, None);
    // A record the caller gives that holds the tip at 3 and nothing else, and
    // a valid chain that has another entry at 3.
    let given = stored(None, tip(&d5[3]), None, None);
    let other = d5[2].clone().then(d5[2].delegate(grant(9), A, &[A, B]));
    let other = other.clone().then(other.delegate(grant(10), A, &[A, B]));
    vec![
        VCase::steps(
            "a revocation at 2 verified with a head over 1, then the log ending at 1",
            vec![
                (
                    VInput::new(r2.xid, bundle(&r2, Some(h1))).grant(&bytes),
                    ex(accept(&r2, Some(vhead(1, c1.last, FRESH, NOW, false))), st.clone())
                        .grant(VGrant::Refused(Refusal::GrantHeadBehind)),
                ),
                (
                    VInput::new(c1.xid, bundle(&c1, Some(h1))).grant(&bytes),
                    ex(reject(None, Reason::TipRollback), st).grant(VGrant::Refused(Refusal::LogRejected)),
                ),
            ],
        )
        .note("The stored head is at 1 and the stored tip at 2. The shorter log with the same head is refused for the tip, so the revoked grant is not live (§10, §11)."),
        VCase::steps(
            "a longer log verified with no head, then the shorter",
            vec![
                (VInput::new(d5[5].xid, bundle(&d5[5], None)), acc(&d5[5], None)),
                (VInput::new(d5[3].xid, bundle(&d5[3], None)), ex(reject(None, Reason::TipRollback), t5)),
            ],
        ),
        VCase::steps(
            "a pending entry at 3 stores the tip at 2",
            vec![
                (VInput::new(g2.xid, bundle_of(pending3, vec![], None)), pend(&g2, SettleFault::ReceiptInvalid)),
                (VInput::new(c1.xid, bundle(&c1, None)), ex(reject(None, Reason::TipRollback), t2.clone())),
            ],
        ),
        VCase::steps(
            "a rejected bundle leaves the tip as it was",
            vec![
                (VInput::new(g2.xid, bundle(&g2, None)), acc(&g2, None)),
                (VInput::new(g2.xid, bundle_of(rejected3, vec![], None)), ex(reject(Some(3), Reason::RuleNotMet), t2)),
                (VInput::new(g3.xid, bundle(&g3, None)), acc(&g3, None)),
            ],
        ),
        VCase::one(
            "a record given by the caller with only a tip, then the log that has that entry",
            VInput::new(d5[5].xid, bundle(&d5[5], None)).record(given.clone()),
            acc(&d5[5], None),
        )
        .note("The record is made by hand: a tip at 3 that the caller learned from a source it trusts, and nothing else (§9.2). The log to 5 has that entry and is accepted; the tip moves to 5."),
        VCase::one(
            "a record given by the caller with only a tip, then a valid chain that lacks it",
            VInput::new(other.xid, bundle(&other, None)).record(given.clone()),
            ex(reject(None, Reason::TipRollback), given),
        )
        .note("A valid chain to 4 with another entry at 3. Refused for the tip, and the record is unchanged."),
    ]
}

/// The verdict for a bundle of `c` with a fresh head, with a grant result.
fn granted(name: &str, c: &Chain, body: &[u8], g: VGrant) -> VCase {
    let (h, vh) = fresh_head(c, WITNESS);
    VCase::one(
        name,
        VInput::new(c.xid, bundle(c, Some(h))).grant(body),
        acc(c, Some((&h, vh))).grant(g),
    )
}

fn grant_live() -> Vec<VCase> {
    let (c, bytes, d, _) = with_grant(1);
    vec![granted("body, digest, window, and head age all good", &c[1], &bytes, VGrant::Live(d))
        .with("grant_body", &bytes)
        .with("grant_preimage", &grant_preimage(&bytes))
        .with("grant_digest", &d)]
}

fn grant_refused() -> Vec<VCase> {
    let g = three_owners(2);
    let base = grant_body(g.xid, 1);
    let mut other_group = base.clone();
    other_group.group = [0x77; 32];
    let mut early = base.clone();
    early.nbf = NOW + 100;
    let mut late = base.clone();
    late.exp = NOW - 100;
    let mut inverted = base.clone();
    inverted.nbf = NOW + 10;
    inverted.exp = NOW - 10;
    let standing = [&base, &other_group, &early, &late, &inverted];
    let mut chain = g.clone();
    for body in standing {
        chain = chain.clone().then(chain.delegate(grant_bytes(body).1, A, &[A, B]));
    }
    let (bytes, _) = grant_bytes(&base);
    let mut altered = base.clone();
    altered.salt = [0x22; 16];
    let raw = |f: &dyn Fn(&mut Map)| {
        let mut m = base.to_cbor().as_map().unwrap().clone();
        f(&mut m);
        CBOR::from(m).to_cbor_data()
    };
    let shape = raw(&|m| m.insert("holder", "someone"));
    let mut scope = Map::new();
    scope.insert("n", 1u64);
    let no_kind = raw(&|m| m.insert("scope", CBOR::from(scope.clone())));
    let extra = raw(&|m| m.insert("note", "extra"));
    let v2 = raw(&|m| m.insert("v", 2u64));
    let salt15 = raw(&|m| m.insert("salt", CBOR::to_byte_string([1u8; 15])));
    let age0 = raw(&|m| m.insert("head_age", 0u64));
    let canonical = bytes.clone();
    let pos = canonical.windows(3).position(|w| w == [0x61, 0x76, 0x01]).unwrap();
    let mut non_canonical = canonical[..pos + 2].to_vec();
    non_canonical.extend_from_slice(&[0x18, 0x01]);
    non_canonical.extend_from_slice(&canonical[pos + 3..]);
    let r =
        |name: &str, body: &[u8], why: Refusal| granted(name, &chain, body, VGrant::Refused(why));
    let old = NOW - 1_000;
    let h_old = head(WITNESS, &chain.xid, chain.state.seq, chain.last, old, [0; 32]);
    let (bad, _) = chain.delegate(grant(9), A, &[A]);
    let mut rejected = settled(&chain);
    rejected.push(settle_entry(&chain.xid, &bad, chain.seq(), Rcpt::witness(WITNESS, chain.seq())));
    vec![
        r("altered body", &grant_bytes(&altered).0, Refusal::GrantNotStanding),
        r("another group's XID", &grant_bytes(&other_group).0, Refusal::GrantGroup),
        r("before nbf", &grant_bytes(&early).0, Refusal::GrantWindow),
        r("after exp", &grant_bytes(&late).0, Refusal::GrantWindow),
        r("nbf after exp", &grant_bytes(&inverted).0, Refusal::GrantWindow),
        VCase::one(
            "head too old",
            VInput::new(chain.xid, bundle(&chain, Some(h_old))).grant(&bytes),
            acc(&chain, Some((&h_old, vhead(chain.state.seq, chain.last, old, NOW, true))))
                .grant(VGrant::Refused(Refusal::GrantHeadTooOld)),
        ),
        VCase::one(
            "no head",
            VInput::new(chain.xid, bundle(&chain, None)).grant(&bytes),
            acc(&chain, None).grant(VGrant::Refused(Refusal::GrantNoHead)),
        ),
        r("holder not a map", &shape, Refusal::GrantShape),
        r("scope without kind", &no_kind, Refusal::GrantShape),
        r("an extra top-level key", &extra, Refusal::GrantUnknownKey),
        r("a non-canonical body", &non_canonical, Refusal::GrantEncoding),
        r("v of 2", &v2, Refusal::GrantVersion),
        r("salt of 15 bytes", &salt15, Refusal::GrantLength),
        r("head_age of zero", &age0, Refusal::GrantHeadAgeZero),
        VCase::one(
            "a rejected log",
            VInput::new(chain.xid, bundle_of(rejected, vec![], None)).grant(&bytes),
            ex(reject(Some(chain.seq()), Reason::RuleNotMet), empty())
                .grant(VGrant::Refused(Refusal::LogRejected)),
        ),
    ]
}

fn grant_head_age_limit() -> Vec<VCase> {
    let g = three_owners(2);
    let mut body = grant_body(g.xid, 1);
    body.head_age = 60;
    let (bytes, d) = grant_bytes(&body);
    let c = g.clone().then(g.delegate(d, A, &[A, B]));
    let at = |age: u64, want: VGrant| {
        let h = head(WITNESS, &c.xid, 1, c.last, NOW - age, [0; 32]);
        VCase::one(
            &format!("computed age {age}"),
            VInput::new(c.xid, bundle(&c, Some(h))).grant(&bytes),
            acc(&c, Some((&h, vhead(1, c.last, NOW - age, NOW, true)))).grant(want),
        )
    };
    vec![at(60, VGrant::Live(d)), at(61, VGrant::Refused(Refusal::GrantHeadTooOld))]
}

fn grant_revoked() -> Vec<VCase> {
    let (c, bytes, d, _) = with_grant(1);
    let r = c[1].clone().then(c[1].revoke(d, A, &[A, B]));
    let (h1, vh1) = fresh_head(&c[1], WITNESS);
    let (h2, vh2) = fresh_head(&r, WITNESS);
    vec![VCase::steps(
        "live before the revocation, refused against a head that includes it",
        vec![
            (
                VInput::new(r.xid, bundle(&c[1], Some(h1))).grant(&bytes),
                acc(&c[1], Some((&h1, vh1))).grant(VGrant::Live(d)),
            ),
            (
                VInput::new(r.xid, bundle(&r, Some(h2))).grant(&bytes),
                acc(&r, Some((&h2, vh2))).grant(VGrant::Refused(Refusal::GrantNotStanding)),
            ),
        ],
    )]
}

fn grant_voided() -> Vec<VCase> {
    let (c, bytes, _, _) = with_grant(1);
    let mut p = owners_policy(2);
    p.rules.delegate = Some(num(1, OWNER));
    let v = c[1].clone().then(c[1].set_policy(&p, None, A, &[A, B]));
    vec![granted(
        "a policy change without keep",
        &v,
        &bytes,
        VGrant::Refused(Refusal::GrantNotStanding),
    )]
}

fn grant_kept() -> Vec<VCase> {
    let (c, bytes, d, _) = with_grant(1);
    let mut p = owners_policy(2);
    p.rules.delegate = Some(num(1, OWNER));
    let k = c[1].clone().then(c[1].set_policy(&p, Some(vec![d]), A, &[A, B]));
    vec![granted("a policy change with keep", &k, &bytes, VGrant::Live(d))]
}

fn grant_reissued() -> Vec<VCase> {
    let (c, bytes, d, _) = with_grant(1);
    let r = c[1].clone().then(c[1].revoke(d, A, &[A, B]));
    let again = r.clone().then(r.delegate(d, A, &[A, B]));
    vec![granted("delegated, revoked, delegated again", &again, &bytes, VGrant::Live(d))]
}

fn grant_pending() -> Vec<VCase> {
    let (c, bytes, d, _) = with_grant(2);
    let g2 = c[2].clone();
    let (p3, _) = g2.delegate(grant(3), A, &[A, B]);
    let mut entries = settled(&g2);
    entries.push(settle_entry(&g2.xid, &p3, 3, Rcpt::witness(STRANGER, 3)));
    let (h2, vh2) = fresh_head(&g2, WITNESS);
    let st = stored(stored_head(&h2), tip(&g2), None, None);
    let mut not_current = vh2;
    not_current.current = false;
    vec![VCase::steps(
        "pending at 3 with a fresh head over 2, then the bundle that ends at 2",
        vec![
            (
                VInput::new(g2.xid, bundle_of(entries, vec![], Some(h2))).grant(&bytes),
                ex(
                    VVerdict::Pending {
                        seq: 3,
                        cause: SettleFault::ReceiptInvalid,
                        state_digest: Some(g2.state.digest()),
                        head: Some(not_current),
                    },
                    st.clone(),
                )
                .grant(VGrant::Refused(Refusal::LogPending)),
            ),
            (VInput::new(g2.xid, bundle(&g2, Some(h2))).grant(&bytes), ex(accept(&g2, Some(vh2)), st).grant(VGrant::Live(d))),
        ],
    )
    .note("Under pending no grant is live and no head is current (§10, §11). The head and the tip at 2 are stored. The bundle that ends at 2 is accepted and the grant is live.")]
}

/// Owners A, B, C; a real grant delegated at 1; `grant(2)` at 2.
fn unreadable_base() -> (Chain, Vec<u8>) {
    let (c, bytes, _, _) = with_grant(2);
    (c[2].clone(), bytes)
}

fn with_unreadable(g: &Chain, u: &SignedEntry, r: Rcpt) -> Vec<Settled> {
    let mut e = settled(g);
    e.push(settle_entry(&g.xid, u, g.seq(), r));
    e
}

fn unreadable_established() -> Vec<VCase> {
    let (g, bytes) = unreadable_base();
    let u = unknown_kind(&g, &[A, B]);
    let st = stored(None, None, None, Some(3));
    let (h2, _) = fresh_head(&g, WITNESS);
    let refused = VGrant::Refused(Refusal::GroupUnsupported);
    vec![VCase::steps(
        "unknown kind at 3, approved and settled, then the shorter log with a fresh head",
        vec![
            (
                VInput::new(g.xid, bundle_of(with_unreadable(&g, &u, Rcpt::witness(WITNESS, 3)), vec![], None))
                    .grant(&bytes),
                ex(unsupported(&g), st.clone()).grant(refused),
            ),
            (VInput::new(g.xid, bundle(&g, Some(h2))).grant(&bytes), ex(unsupported(&g), st.clone()).grant(refused)),
            (VInput::new(g.xid, vec![0xff]), ex(unsupported_bare(3), st)),
        ],
    )
    .note("Step 3 gives bytes that are not a bundle. The stored finding still governs; with no chain, no earlier state is reported as history.")]
}

fn unreadable_not_established() -> Vec<VCase> {
    let mut cases = wrap_all(sc::unreadable_not_established());
    let (g, _) = unreadable_base();
    let u = unknown_kind(&g, &[A, B]);
    let low = unknown_kind(&g, &[A]);
    let valid = g.clone().then(g.delegate(grant(3), A, &[A, B]));
    let then_valid = (VInput::new(g.xid, bundle(&valid, None)), acc(&valid, None));
    let step = |e: Vec<Settled>, why: Reason| {
        (VInput::new(g.xid, bundle_of(e, vec![], None)), ex(reject(Some(3), why), empty()))
    };
    cases.extend([
        VCase::steps(
            "no witness receipt, then a valid entry at 3",
            vec![
                step(
                    with_unreadable(&g, &u, Rcpt::witness(STRANGER, 3)),
                    Reason::UnreadableUnsettled,
                ),
                then_valid.clone(),
            ],
        ),
        VCase::steps(
            "approvals below the policy rule and settled, then a valid entry at 3",
            vec![
                step(
                    with_unreadable(&g, &low, Rcpt::witness(WITNESS, 3)),
                    Reason::UnreadableNotApproved,
                ),
                then_valid.clone(),
            ],
        ),
        VCase::steps(
            "an exit receipt does not establish it",
            vec![
                step(with_unreadable(&g, &u, Rcpt::exit(EXIT, 3)), Reason::UnreadableUnsettled),
                then_valid,
            ],
        ),
    ]);
    cases
}

fn unreadable_rival() -> Vec<VCase> {
    let (g, _) = unreadable_base();
    let u = unknown_kind(&g, &[A, B]);
    let xu = settle_entry(&g.xid, &u, 3, Rcpt::witness(WITNESS, 3));
    let xu_bad = settle_entry(&g.xid, &u, 3, Rcpt::witness(STRANGER, 3));
    let (r, rs) = g.delegate(grant(3), A, &[A, B]);
    let g3 = g.clone().then((r.clone(), rs));
    let xr = settle_entry(&g.xid, &r, 3, Rcpt::witness(WITNESS, 3));
    let g4 = g3.clone().then(g3.delegate(grant(4), A, &[A, B]));
    let st = stored(None, None, None, Some(3));
    let (h3, vh3) = fresh_head(&g3, WITNESS);
    let mut u_chain = settled(&g);
    u_chain.push(xu.clone());
    vec![
        VCase::one(
            "readable entry in the chain, unreadable rival",
            VInput::new(g.xid, bundle_of(settled(&g3), vec![xu.clone()], None)),
            ex(unsupported(&g), st.clone()),
        ),
        VCase::one(
            "unreadable entry in the chain, readable rival",
            VInput::new(g.xid, bundle_of(u_chain.clone(), vec![xr.clone()], None)),
            ex(unsupported(&g), st.clone()),
        ),
        VCase::one(
            "a readable chain past it, unreadable rival",
            VInput::new(g.xid, bundle_of(settled(&g4), vec![xu.clone()], None)),
            ex(unsupported(&g), st.clone()),
        ),
        VCase::steps(
            "the readable chain first, then the unreadable rival",
            vec![
                (VInput::new(g.xid, bundle(&g3, Some(h3))), acc(&g3, Some((&h3, vh3)))),
                (
                    VInput::new(g.xid, bundle_of(settled(&g3), vec![xu], None)),
                    ex(unsupported(&g), stored(stored_head(&h3), tip(&g3), None, Some(3))),
                ),
            ],
        ),
        VCase::steps(
            "the unreadable entry first, then the readable chain",
            vec![
                (VInput::new(g.xid, bundle_of(u_chain, vec![], None)), ex(unsupported(&g), st.clone())),
                (VInput::new(g.xid, bundle(&g3, Some(h3))), ex(unsupported(&g), st)),
            ],
        ),
        VCase::one(
            "an unreadable rival that is not established is ignored",
            VInput::new(g.xid, bundle_of(settled(&g3), vec![xu_bad], None)),
            acc(&g3, None),
        )
        .note("No witness receipt: not established, so ignored like any rival that fails a check (§13, §15)."),
        VCase::one(
            "an unreadable rival below the policy rule is ignored",
            VInput::new(
                g.xid,
                bundle_of(
                    settled(&g3),
                    vec![settle_entry(&g.xid, &unknown_kind(&g, &[A]), 3, Rcpt::witness(WITNESS, 3))],
                    None,
                ),
            ),
            acc(&g3, None),
        ),
    ]
}

/// A policy entry at 1 on three owners from a raw policy map, signed by A and
/// B, as a single-step case after first contact. `unreadable` says whether it
/// should stop the verifier (unsupported) or be rejected as malformed.
fn raw_policy_case(name: &str, body: CBOR, expect_malformed: Option<Reason>) -> VCase {
    let g = three_owners(2);
    let e = sign(g.content(crate::entry::KIND_POLICY, body.to_cbor_data(), A), &[A, B]);
    let mut entries = settled(&g);
    entries.push(settle_entry(&g.xid, &e, 1, Rcpt::witness(WITNESS, 1)));
    let expect = match expect_malformed {
        None => ex(unsupported(&g), stored(None, None, None, Some(1))),
        Some(r) => ex(reject(Some(1), r), empty()),
    };
    VCase::one(name, VInput::new(g.xid, bundle_of(entries, vec![], None)), expect)
}

fn unreadable_policy() -> Vec<VCase> {
    let mut cases = wrap_all(sc::unreadable_policy());
    let g = three_owners(2);
    let (pb, _) = g.policy_body(&owners_policy(2), None);
    let body = pb.to_cbor();
    let policy = owners_policy(2).to_cbor();
    let mech = owners_policy(2).mech.to_cbor();
    let with_policy = |p: CBOR| with_field(&body, "policy", Some(p));
    let with_mech = |m: Option<CBOR>| with_policy(with_field(&policy, "mech", m));
    let mut fifth = mech.as_map().unwrap().clone();
    fifth.insert("extra", "x");
    let left_out = with_field(&mech, "release", None);
    let mut non_text = mech.as_map().unwrap().clone();
    non_text.insert(1u64, "x");
    let mut settle_unknown = owners_policy(2).mech;
    settle_unknown.settle = "registry-v1".into();
    let mut body_non_text = with_mech(Some(settle_unknown.to_cbor())).as_map().unwrap().clone();
    body_non_text.insert(7u64, "x");
    let vis_no_mech = with_policy(with_field(
        &with_field(&policy, "mech", None),
        "visibility",
        Some(CBOR::from("members")),
    ));
    let mm = Reason::ShapeMissingKey;
    cases.extend([
        raw_policy_case("a mech with a fifth slot", with_mech(Some(CBOR::from(fifth))), None),
        raw_policy_case("a mech with a slot left out", with_mech(Some(left_out)), None),
        raw_policy_case(
            "a mech with a key that is not text",
            with_mech(Some(CBOR::from(non_text))),
            None,
        ),
        raw_policy_case("a mech that is not a map", with_mech(Some(CBOR::from("quorum-v1"))), None),
        raw_policy_case("an unknown visibility with mech absent", vis_no_mech, None),
        raw_policy_case(
            "a key that is not text in the body beside an unknown settle value",
            CBOR::from(body_non_text),
            None,
        ),
        raw_policy_case("mech absent with visibility public", with_mech(None), Some(mm)),
        raw_policy_case(
            "visibility absent with the v1 mech",
            with_policy(with_field(&policy, "visibility", None)),
            Some(mm),
        ),
        raw_policy_case("policy absent", with_field(&body, "policy", None), Some(mm))
            .note("Malformed: rejected as evidence and nothing stored (§15)."),
    ]);
    cases
}

/// The adoption cases of `algorithm-adoption` and `anchor-adoption`: a
/// policy entry at 5 naming `mech`, on a chain with a real grant at 1.
fn adoption(p: &Policy, later_layout: bool) -> Vec<VCase> {
    let (c, bytes, _, _) = with_grant(4);
    let g = c[4].clone();
    let (e, _) = g.set_policy(p, None, A, &[A, B]);
    let st = stored(None, None, None, Some(5));
    let refused = VGrant::Refused(Refusal::GroupUnsupported);
    let (h4, _) = fresh_head(&g, WITNESS);
    let valid = g.clone().then(g.delegate(grant(5), A, &[A, B]));
    let mut cases = vec![VCase::steps(
        "established at 5, then the shorter log with a fresh head",
        vec![
            (
                VInput::new(
                    g.xid,
                    bundle_of(with_unreadable(&g, &e, Rcpt::witness(WITNESS, 5)), vec![], None),
                )
                .grant(&bytes),
                ex(unsupported(&g), st.clone()).grant(refused),
            ),
            (
                VInput::new(g.xid, bundle(&g, Some(h4))).grant(&bytes),
                ex(unsupported(&g), st).grant(refused),
            ),
        ],
    )];
    cases.push(VCase::steps(
        "without the outgoing witness's receipt, then a valid entry at 5",
        vec![
            (
                VInput::new(
                    g.xid,
                    bundle_of(with_unreadable(&g, &e, Rcpt::witness(WITNESS2, 5)), vec![], None),
                ),
                ex(reject(Some(5), Reason::UnreadableUnsettled), empty()),
            ),
            (VInput::new(g.xid, bundle(&valid, None)), acc(&valid, None)),
        ],
    ));
    if later_layout {
        let mut assertions = e.signatures().iter().map(signature_assertion).collect::<Vec<_>>();
        assertions.push(ml_dsa_assertion());
        let mut keys = e.keys();
        keys.push(p256_key());
        let p = Presentation { signed: envelope(wrapped_content(&e), assertions), keys };
        let mut entries = settled(&g);
        entries.push(settle(&g.xid, &p, 5, Rcpt::witness(WITNESS, 5)));
        cases.push(VCase::one(
            "with a signature in a later layout attached",
            VInput::new(g.xid, bundle_of(entries, vec![], None)),
            ex(reject(Some(5), Reason::SignatureAlgorithm), empty()),
        ));
    }
    cases
}

fn wrapped_content(e: &SignedEntry) -> CBOR { sc::wrapped(&e.content) }

fn algorithm_adoption() -> Vec<VCase> {
    let mut p = owners_policy(2);
    p.mech.auth = "quorum-v2".into();
    p.witness = p256_key();
    adoption(&p, true)
}

fn anchor_adoption() -> Vec<VCase> {
    let mut p = owners_policy(2);
    p.mech.anchor = "log-v1".into();
    adoption(&p, false)
}

fn bundle_gap() -> Vec<VCase> {
    let c = delegates(3);
    let all = settled(&c[3]);
    let pick = |ix: &[usize]| bundle_of(ix.iter().map(|i| all[*i].clone()).collect(), vec![], None);
    let xid = c[3].xid;
    let mut empty_entries = Map::new();
    empty_entries.insert("v", 1u64);
    empty_entries.insert("entries", Vec::<CBOR>::new());
    // `v: 1` written as `18 01`: not canonical.
    let good = bundle(&c[3], None);
    let pos = good.windows(3).position(|w| w == [0x61, 0x76, 0x01]).unwrap();
    let mut non_canonical = good[..pos + 2].to_vec();
    non_canonical.extend_from_slice(&[0x18, 0x01]);
    non_canonical.extend_from_slice(&good[pos + 3..]);
    // A delegate at 3 naming another group, and one naming sequence 5.
    let g2 = c[2].clone();
    let raw = |f: &dyn Fn(&mut crate::body::GrantBody)| {
        let (mut b, _) = g2.grant_body(grant(3), true);
        f(&mut b);
        let e = sign(crate::build::delegate(&b, signer(A).public(), g2.last, g2.hlc()), &[A, B]);
        let mut entries = settled(&g2);
        entries.push(settle_entry(&g2.xid, &e, 3, Rcpt::witness(WITNESS, 3)));
        bundle_of(entries, vec![], None)
    };
    vec![
        VCase::one("entries 0, 1, 3", VInput::new(xid, pick(&[0, 1, 3])), ex(reject(Some(2), Reason::ParentMismatch), empty()))
            .note("The entry at position 2 names the entry hash of sequence 2 as its parent, which the bundle does not hold."),
        VCase::one("entries 1, 2, 3", VInput::new(xid, pick(&[1, 2, 3])), ex(reject(Some(0), Reason::KindPosition), empty())),
        VCase::one("entries 0, 1, 1", VInput::new(xid, pick(&[0, 1, 1])), ex(reject(Some(2), Reason::ParentMismatch), empty())),
        VCase::one(
            "no entries",
            VInput::new(xid, CBOR::from(empty_entries).to_cbor_data()),
            ex(reject(None, Reason::BundleShape), empty()),
        ),
        VCase::one(
            "a bundle that is not canonical dCBOR",
            VInput::new(xid, non_canonical),
            ex(reject(None, Reason::BundleEncoding), empty()),
        ),
        VCase::one(
            "an entry naming another group",
            VInput::new(xid, raw(&|b| b.group = [0x77; 32])),
            ex(reject(Some(3), Reason::GroupMismatch), empty()),
        ),
        VCase::one(
            "an entry naming another sequence",
            VInput::new(xid, raw(&|b| b.seq = 5)),
            ex(reject(Some(3), Reason::SeqMismatch), empty()),
        ),
    ]
}

fn rival_ignored() -> Vec<VCase> {
    let (g, s1, s2) = siblings();
    let (_, st1) = g.delegate(grant(1), A, &[A, B]);
    let g1 = g.clone().then((s1.clone(), st1));
    let chain = |rival: Settled| bundle_of(settled(&g1), vec![rival], None);
    let other = three_owners(1);
    let (stranger_parent, _) = other.delegate(grant(1), A, &[A]);
    vec![
        VCase::one(
            "a rival whose receipt is by another key",
            VInput::new(g.xid, chain(settle_entry(&g.xid, &s2, 1, Rcpt::witness(STRANGER, 1)))),
            acc(&g1, None),
        ),
        VCase::one(
            "a rival whose parent is not in the chain",
            VInput::new(
                g.xid,
                chain(settle_entry(&g.xid, &stranger_parent, 1, Rcpt::witness(WITNESS, 1))),
            ),
            acc(&g1, None),
        ),
        VCase::one(
            "a rival with no parent",
            VInput::new(
                g.xid,
                chain(settle(&g.xid, &other.entries[0], 0, Rcpt::witness(WITNESS, 0))),
            ),
            acc(&g1, None),
        )
        .note("Another group's founding entry: no parent, so ignored (§13)."),
        VCase::one(
            "a rival that is not a signed entry",
            VInput::new(
                g.xid,
                chain(Settled {
                    op: vec![0x01],
                    keys: vec![key(A)],
                    by: By::Witness,
                    time: 1,
                    receipt: [0; 64],
                }),
            ),
            acc(&g1, None),
        ),
    ]
}

fn rival_extends() -> Vec<VCase> {
    let (c, bytes, d, _) = with_grant(1);
    let c1 = c[1].clone();
    let (r, _) = c1.revoke(d, A, &[A, B]);
    let xr = settle_entry(&c1.xid, &r, 2, Rcpt::witness(WITNESS, 2));
    let hr = r.content.entry_hash();
    let (h1, vh1) = fresh_head(&c1, WITNESS);
    let mut not_current = vh1;
    not_current.current = false;
    let st = stored(stored_head(&h1), Some((2, hr)), None, None);
    let with_rival = bundle_of(settled(&c1), vec![xr], Some(h1));
    let behind = VGrant::Refused(Refusal::GrantHeadBehind);
    let step = (
        VInput::new(c1.xid, with_rival.clone()).grant(&bytes),
        ex(accept(&c1, Some(not_current)), st.clone()).grant(behind),
    );
    let u = unknown_kind(&c1, &[A, B]);
    let xu = settle_entry(&c1.xid, &u, 2, Rcpt::witness(WITNESS, 2));
    let s1 = siblings().1;
    let g = three_owners(2);
    let (_, st1) = g.delegate(grant(1), A, &[A, B]);
    let g1 = g.clone().then((s1, st1));
    let (past, _) = g1.delegate(grant(2), A, &[A, B]);
    let xp = settle_entry(&g1.xid, &past, 2, Rcpt::witness(WITNESS, 2));
    vec![
        VCase::steps(
            "the settled revocation at 2 as a rival past a head over 1",
            vec![
                step.clone(),
                step,
                (
                    VInput::new(c1.xid, bundle(&c1, Some(h1))).grant(&bytes),
                    ex(reject(None, Reason::TipRollback), st).grant(VGrant::Refused(Refusal::LogRejected)),
                ),
            ],
        )
        .note(
            "The rival extends the chain: accept at 1 with the state at 1, the head not current, \
             the grant not live, and the tip stored at 2 (§13). The same bundle again gives the same \
             result. The bundle without the rival lacks the stored tip and is refused.",
        ),
        VCase::one(
            "an established unreadable entry at 2 as the rival",
            VInput::new(c1.xid, bundle_of(settled(&c1), vec![xu], Some(h1))),
            ex(unsupported(&c1), stored(None, None, None, Some(2))),
        ),
        VCase::one(
            "a settled rival past the end of the chain with no head",
            VInput::new(g1.xid, bundle_of(settled(&g1), vec![xp], None)),
            ex(accept(&g1, None), stored(None, Some((2, past.content.entry_hash())), None, None)),
        )
        .note("Moved from `rival-ignored`: the tip is the rival, and the verdict is accept at 1."),
    ]
}

fn rival_two_settled() -> Vec<VCase> {
    let (g, s1, s2) = siblings();
    let (s0, _) = g.delegate(grant(3), A, &[A, B]);
    let x0 = settle_entry(&g.xid, &s0, 1, Rcpt::witness(STRANGER, 1));
    let x1 = settle_entry(&g.xid, &s1, 1, Rcpt::witness(WITNESS, 1));
    let x2 = settle_entry(&g.xid, &s2, 1, Rcpt::witness(WITNESS, 1));
    let (h1, h2) = (s1.content.entry_hash(), s2.content.entry_hash());
    let mut pending = settled(&g);
    pending.push(x0);
    let (_, st1) = g.delegate(grant(1), A, &[A, B]);
    let g1 = g.clone().then((s1.clone(), st1));
    let (e5, _) = g1.delegate(grant(5), A, &[A, B]);
    let (e6, _) = g1.delegate(grant(6), A, &[A, B]);
    let x5 = settle_entry(&g1.xid, &e5, 2, Rcpt::witness(WITNESS, 2));
    let x6 = settle_entry(&g1.xid, &e6, 2, Rcpt::witness(WITNESS, 2));
    let (h5, h6) = (e5.content.entry_hash(), e6.content.entry_hash());
    vec![
        VCase::one(
            "the chain pending at 1 and two settled rivals there",
            VInput::new(g.xid, bundle_of(pending, vec![x1, x2], None)),
            ex(conflict(&g, h1, h2), stored(None, None, Some((1, h1, h2)), None)),
        ),
        VCase::one(
            "two settled rivals after the last entry",
            VInput::new(g1.xid, bundle_of(settled(&g1), vec![x5, x6], None)),
            ex(conflict(&g1, h5, h6), stored(None, None, Some((2, h5, h6)), None)),
        )
        .note(
            "The conflict is at 2, after the last entry, with the state at the last entry (§13).",
        ),
    ]
}

fn replaced_keys() -> Vec<VCase> {
    // The example of §9.2.
    let g0 = three_owners(2);
    let g1 = g0.clone().then(g0.delegate(grant(1), A, &[A, B]));
    let g2 = g1.clone().then(replacement(&g1, WITNESS2));
    let g3 = g2.clone().then(g2.roster(
        Some(vec![member(D, &[OWNER]), member(E, &[OWNER])]),
        None,
        A,
        &[A, B, D, E],
    ));
    let g4 = g3.clone().then(g3.roster(None, Some(vec![xid(A), xid(B)]), C, &[C, D]));
    let g5 = g4.clone().then(g4.delegate(grant(5), C, &[C, D]));
    let (h5, vh5) = fresh_head(&g5, WITNESS2);
    let real = || VInput::new(g5.xid, bundle(&g5, Some(h5)));
    let st5 = stored(stored_head(&h5), tip(&g5), None, None);
    let first = (real(), acc(&g5, Some((&h5, vh5))));
    let real1 = g1.last;
    let with = |r: Settled| VInput::new(g5.xid, bundle_of(settled(&g5), vec![r], Some(h5)));
    // Old keys with the replaced witness, at 1.
    let (sib, _) = g0.delegate(grant(9), A, &[A, B]);
    let xsib = settle_entry(&g0.xid, &sib, 1, Rcpt::witness(WITNESS, 1));
    let xsib_none = settle_entry(&g0.xid, &sib, 1, Rcpt::witness(STRANGER, 1));
    let unk = unknown_kind(&g0, &[A, B]);
    let xunk = settle_entry(&g0.xid, &unk, 1, Rcpt::witness(WITNESS, 1));
    let (wex, _) = replacement(&g0, WITNESS3);
    let xwex = settle_entry(&g0.xid, &wex, 1, Rcpt::exit(EXIT, 1));
    // Their own chain from 1: a replacement to WITNESS3 settled by W, then a
    // delegate settled by WITNESS3, with a fresh head by WITNESS3.
    let f1 = g0.clone().then(replacement(&g0, WITNESS3));
    let f2 = f1.clone().then(f1.delegate(grant(7), A, &[A, B]));
    let (fh, vfh) = fresh_head(&f2, WITNESS3);
    let fork = || VInput::new(f2.xid, bundle(&f2, Some(fh)));
    let fst = stored(stored_head(&fh), tip(&f2), None, None);
    let hs = sib.content.entry_hash();
    // The log ending at 1, with a rival beside its entry at 1.
    let short = |r: Settled| VInput::new(g1.xid, bundle_of(settled(&g1), vec![r], None));
    let retired = |r: Settled| (with(r), ex(accept(&g5, Some(vh5)), st5.clone()));
    let c1 = stored(None, None, Some((1, real1, hs)), None);
    vec![
        VCase::steps(
            "a second entry at 1 by the dropped owners and the replaced witness",
            vec![first.clone(), retired(xsib.clone())],
        )
        .note("A's and B's old keys met 2 of owner at 1, and W was the witness there. Against the log to 5 the rival is below the end and gets the second check: W is not the witness at 5, and A and B are not members. Retired evidence: accept at 5, and the record is unchanged (§9.2)."),
        VCase::steps(
            "an unknown-kind entry at 1 made the same way",
            vec![first.clone(), retired(xunk.clone())],
        )
        .note("Retired evidence like the readable one: not established, nothing stored (§9.2, §15)."),
        VCase::steps(
            "a witness-only replacement at 1 with a receipt by the exit key, still in office",
            vec![first.clone(), retired(xwex)],
        )
        .note("X is still the exit key at 5, so the settling key is in office. The policy rule 2 of owner needs two live approvals, and neither A nor B is a member at 5: retired evidence, for the approvals (§9.2)."),
        VCase::steps(
            "the second entry beside the log ending at 1, against a stored tip at 5",
            vec![first.clone(), (short(xsib.clone()), ex(reject(None, Reason::TipRollback), st5.clone()))],
        )
        .note("In the log ending at 1, W, A, and B are all in office. Its chain lacks the stored tip, so it shows no finding and is refused for the tip (§9.2, §14.1)."),
        VCase::steps(
            "their own chain against a stored tip at 5",
            vec![first.clone(), (fork(), ex(reject(None, Reason::TipRollback), st5.clone()))],
        ),
        VCase::steps(
            "on first contact, the log ending at 1 with the second entry, then the log to 5",
            vec![
                (short(xsib.clone()), ex(conflict(&g0, real1, hs), c1.clone())),
                (real(), ex(conflict(&g0, real1, hs), c1)),
            ],
        )
        .note("A verifier with no record has verified no replacement: the conflict is stored. The log to 5 given afterwards does not lift it; a stored finding stays (§9.2, §9.3)."),
        VCase::one(
            "on first contact, the log ending at 1 with the unknown-kind entry",
            short(xunk),
            ex(unsupported(&g0), stored(None, None, None, Some(1))),
        ),
        VCase::steps(
            "their own chain from 1 on first contact, then the real log",
            vec![(fork(), acc(&f2, Some((&fh, vfh)))), (real(), ex(reject(None, Reason::TipRollback), fst))],
        ),
        VCase::one(
            "on first contact, the whole log to 5 with the second entry as a rival",
            with(xsib.clone()),
            ex(accept(&g5, Some(vh5)), st5.clone()),
        )
        .note("The second check reads the end state of the chain in hand. A verifier with no record that is given the whole log ignores the rival: W is not the witness at 5, and A and B are not members there. It stores the head and the tip, and no finding (§9.2)."),
        VCase::steps(
            "the second entry with no settlement record",
            vec![first.clone(), (with(xsib_none), ex(accept(&g5, Some(vh5)), st5))],
        )
        .note("A past quorum's keys alone settle nothing: a rival with no settlement record is ignored."),
    ]
}

fn replay_no_clock() -> Vec<VCase> {
    let g = three_owners(2);
    let (mut b1, s1) = g.grant_body(grant(1), true);
    b1.exp = 1;
    let e1 = sign(crate::build::delegate(&b1, signer(A).public(), g.last, g.hlc()), &[A, B]);
    let g1 = g.clone().then((e1, s1.clone()));
    let (mut b2, s2) = g1.grant_body(grant(1), false);
    b2.exp = 1;
    let e2 = sign(crate::build::revoke(&b2, signer(A).public(), g1.last, g1.hlc()), &[A, B]);
    let g2 = g1.clone().then((e2, s2.clone()));
    let entries: Vec<Settled> = g2
        .entries
        .iter()
        .enumerate()
        .map(|(i, p)| settle(&g2.xid, p, i as u64, Rcpt::witness(WITNESS, i as u64).at(1)))
        .collect();
    let b = bundle_of(entries, vec![], None);
    let digests = [g.state.digest(), s1.digest(), s2.digest()];
    let at = |name: &str, now: u64| {
        let mut c = VCase::one(name, VInput::new(g2.xid, b.clone()).now(now), acc(&g2, None));
        for (i, d) in digests.iter().enumerate() {
            c = c.with(&format!("state_digest_{i}"), d);
        }
        c
    };
    vec![
        at("at time 0", 0).note(
            "Every exp is 1 and every receipt is dated 1. The same bundle at three clock values gives \
             the same verdict and the same state digest at every sequence: replay reads no clock.",
        ),
        at("at NOW", NOW),
        at("ten years later", LATER),
    ]
}

/// A roster entry from a raw body after `g`, signed by A and B.
fn raw_entry(g: &Chain, kind: &str, body: CBOR, seeds: &[u8]) -> Presentation {
    Presentation::of(&sign(g.content(kind, body.to_cbor_data(), A), seeds))
}

fn reducer_rejections() -> Vec<VCase> {
    let mut cases = wrap_all(sc::reducer_rejections());
    let s = "reducer-rejections";
    let g = three_owners(2);
    let g2 = delegates(2)[2].clone();
    let bs = |d: [u8; 32]| CBOR::to_byte_string(d);
    let (pb, _) = g2.policy_body(&owners_policy(1), Some(vec![grant(1), grant(2)]));
    let keep = |items: Vec<CBOR>| with_field(&pb.to_cbor(), "keep", Some(CBOR::from(items)));
    let (rb, _) = g.roster_body(None, Some(vec![xid(B)]));
    let (sb, _) = g.roster_body(Some(vec![member(D, &[OWNER])]), None);
    let set = |m: CBOR| with_field(&sb.to_cbor(), "set", Some(CBOR::from(vec![m])));
    let short_xid = with_field(
        &member_raw(D, vec![key(D).to_cbor()], &[OWNER]),
        "xid",
        Some(bs([4; 32]).clone()),
    );
    let short_xid = with_field(&short_xid, "xid", Some(CBOR::to_byte_string([4u8; 31])));
    let (unsorted_founding, _) =
        founding(&[member(B, &[OWNER]), member(A, &[OWNER])], &owners_policy(1), SALT, A, &[A, B]);
    let roster = crate::entry::KIND_ROSTER;
    let policy = crate::entry::KIND_POLICY;
    cases.extend([
        wrap(&g2.rejected(
            s,
            "keep unsorted",
            raw_entry(&g2, policy, keep(vec![bs(grant(2)), bs(grant(1))]), &[A, B]),
            Reason::ShapeUnsorted,
        )),
        wrap(&g2.rejected(
            s,
            "keep duplicate",
            raw_entry(&g2, policy, keep(vec![bs(grant(1)), bs(grant(1))]), &[A, B]),
            Reason::ShapeDuplicate,
        )),
        wrap(&g.rejected(
            s,
            "drop duplicate",
            raw_entry(
                &g,
                roster,
                with_field(&rb.to_cbor(), "drop", Some(CBOR::from(vec![bs(xid(B)), bs(xid(B))]))),
                &[A, B],
            ),
            Reason::ShapeDuplicate,
        )),
        wrap(&g.rejected(
            s,
            "roles duplicate",
            raw_entry(
                &g,
                roster,
                set(member_raw(D, vec![key(D).to_cbor()], &[OWNER, OWNER])),
                &[A, B, D],
            ),
            Reason::ShapeDuplicate,
        )),
        wrap(&g.rejected(
            s,
            "member xid of 31 bytes",
            raw_entry(&g, roster, set(short_xid), &[A, B, D]),
            Reason::ShapeLength,
        )),
        wrap(&founding_case(
            s,
            "founding roster unsorted",
            &unsorted_founding,
            Expect::Rejected { seq: 0, reason: Reason::ShapeUnsorted },
        )),
    ]);
    cases
}

fn mechanism_unknown() -> Vec<VCase> {
    let s = "mechanism-unknown";
    let mut cases = wrap_all(sc::mechanism_unknown());
    let mut p = owners_policy(1);
    p.visibility = "members".into();
    let (f, _) = founding(&[member(A, &[OWNER])], &p, SALT, A, &[A]);
    let (ok, _) = founding(&[member(A, &[OWNER])], &owners_policy(1), SALT, A, &[A]);
    let mut c = ok.content.clone();
    c.kind = "group.genesis".into();
    c.parents = vec![[0x10; 32]];
    let unknown = sign(c, &[A]);
    cases.extend([
        wrap(&founding_case(
            s,
            "founding visibility unknown",
            &f,
            Expect::Rejected { seq: 0, reason: Reason::MechanismUnknown },
        )),
        wrap(&founding_case(
            s,
            "a first entry of a kind v1 does not implement",
            &unknown,
            Expect::Rejected { seq: 0, reason: Reason::FoundingUnreadable },
        ))
        .note(
            "The entry has one parent, as §4.1 requires of every kind but `group.found`; with no \
             parent it would be `entry-parents` in step 1. The kind is read first (§15), so it is \
             `founding-unreadable`.",
        ),
    ]);
    cases
}

/// A signer and member XID from a two-byte number, for groups larger than
/// the one-byte seeds allow.
fn wide(n: u16) -> (Signer, [u8; 32]) {
    let mut seed = [0x5c; 32];
    seed[..2].copy_from_slice(&n.to_be_bytes());
    (Signer::from_seed(&seed), seed)
}

fn wide_member(n: u16, role: &str) -> Member {
    let (s, x) = wide(n);
    Member { xid: x, keys: vec![s.key()], roles: vec![role.to_owned()] }
}

/// 64 founding members and then 16 per roster entry: a roster of `n`
/// members, plus the entry that would add one more.
fn many_members(n: u16) -> (Chain, Presentation) {
    let roster: Vec<Member> =
        (0..64u16).map(|i| wide_member(i, if i == 0 { OWNER } else { MEMBER })).collect();
    let p = policy(rules(num(1, OWNER), num(1, OWNER), None, None));
    let state = model_found(&roster, &p);
    let body = crate::body::FoundBody {
        v: 1,
        salt: SALT,
        roster: roster.clone(),
        policy: p,
        state: state.digest(),
    };
    let actor = wide(0).0;
    let mut signed =
        SignedEntry::new(crate::build::found(&body, actor.public(), (1_700_000_000_000, 0)));
    for i in 0..64u16 {
        signed = signed.sign(&wide(i).0);
    }
    let mut c = Chain::start(&signed, state);
    let add = |c: &Chain, from: u16, to: u16| {
        let set: Vec<Member> = (from..to).map(|i| wide_member(i, MEMBER)).collect();
        let (body, next) = c.roster_body(Some(set), None);
        let mut e = SignedEntry::new(crate::build::roster(&body, actor.public(), c.last, c.hlc()))
            .sign(&actor);
        for i in from..to {
            e = e.sign(&wide(i).0);
        }
        (e, next)
    };
    let mut have = 64u16;
    while have < n {
        let to = (have + 16).min(n);
        c = c.clone().then(add(&c, have, to));
        have = to;
    }
    let extra = Presentation::of(&add(&c, n, n + 1).0);
    (c, extra)
}

fn limits() -> Vec<VCase> {
    let s = "limits";
    let mut cases = wrap_all(sc::limits());
    // Roles.
    let g = three_owners(2);
    let with_roles = |n: usize| Member {
        xid: xid(D),
        keys: vec![key(D)],
        roles: (1..=n).map(|i| format!("r{i:02}")).collect(),
    };
    let (e65, _) = g.roster(Some(vec![with_roles(65)]), None, A, &[A, B, D]);
    cases.push(wrap(
        &g.clone()
            .then(g.roster(Some(vec![with_roles(64)]), None, A, &[A, B, D]))
            .accepted(s, "a member with 64 roles"),
    ));
    cases.push(wrap(&g.rejected(
        s,
        "a member with 65 roles",
        Presentation::of(&e65),
        Reason::LimitMemberRoles,
    )));
    // Standing grants.
    let digest = |i: u32| {
        let mut d = [0x6b; 32];
        d[..4].copy_from_slice(&i.to_be_bytes());
        d
    };
    let mut one = Chain::found(&[member(A, &[OWNER])], &owners_policy(1), A, &[A]);
    for i in 0..1024u32 {
        let e = one.delegate(digest(i), A, &[A]);
        one = one.then(e);
    }
    let (over, _) = one.delegate(digest(1024), A, &[A]);
    cases.push(wrap(&one.accepted(s, "a delegate that makes the 1,024th standing grant")));
    cases.push(wrap(&one.rejected(
        s,
        "a delegate that would make the 1,025th",
        Presentation::of(&over),
        Reason::LimitGrants,
    )));
    // Nesting of a body.
    let nested = |n: usize| [vec![0x81u8; n], vec![0x00]].concat();
    let deep = |n: usize| {
        let e = sign(g.content("group.release", nested(n), A), &[A, B]);
        let mut entries = settled(&g);
        entries.push(settle_entry(&g.xid, &e, 1, Rcpt::witness(WITNESS, 1)));
        bundle_of(entries, vec![], None)
    };
    cases.push(
        VCase::one(
            "an unknown kind whose body nests 16 deep",
            VInput::new(g.xid, deep(16)),
            ex(unsupported(&g), stored(None, None, None, Some(1))),
        )
        .note("The body is an integer inside 16 arrays: depth 16 (§5.4). It is established."),
    );
    cases.push(
        VCase::one(
            "an unknown kind whose body nests 17 deep",
            VInput::new(g.xid, deep(17)),
            ex(reject(Some(1), Reason::BodyEncoding), empty()),
        )
        .note("An integer inside 17 arrays: depth 17. Rejected in step 1, nothing stored."),
    );
    // Nesting of a grant body: the grant map, `holder`, and the arrays.
    let grant_at = |arrays: usize| {
        let mut body = grant_body(g.xid, 3);
        let mut holder = Map::new();
        holder.insert("k", CBOR::try_from_data(nested(arrays)).unwrap());
        body.holder = CBOR::from(holder);
        grant_bytes(&body)
    };
    let (b16, d16) = grant_at(14);
    let (b17, _) = grant_at(15);
    let gd = g.clone().then(g.delegate(d16, A, &[A, B]));
    cases.push(
        granted("a grant body that nests 16 deep", &gd, &b16, VGrant::Live(d16))
            .note("The grant map is 1, `holder` 2, then 14 arrays: depth 16."),
    );
    cases.push(granted(
        "a grant body that nests 17 deep",
        &gd,
        &b17,
        VGrant::Refused(Refusal::GrantEncoding),
    ));
    // An unreadable entry with 65 signatures by old keys.
    let keys_of = |i: u8| (20 + 8 * i..28 + 8 * i).collect::<Vec<u8>>();
    let roster: Vec<Member> =
        (0..8u8).map(|i| member_with(30 + i, &keys_of(i), &[OWNER])).collect();
    let p = policy(rules(num(1, OWNER), num(1, OWNER), Some(num(1, OWNER)), None));
    let g64 = Chain::found_all(&roster, &p, 20);
    let g65 = g64.clone().then(g64.roster(
        Some(vec![member_with(90, &[90], &[OWNER])]),
        None,
        20,
        &[20, 90],
    ));
    let all65: Vec<u8> = (20..84).chain([90]).collect();
    let mut body = Map::new();
    body.insert("anything", "at all");
    let u = sign(g65.content("group.release", CBOR::from(body).to_cbor_data(), 20), &all65);
    let mut entries = settled(&g65);
    entries.push(settle_entry(&g65.xid, &u, 2, Rcpt::witness(WITNESS, 2)));
    cases.push(
        VCase::one(
            "an unreadable entry with 65 signatures by old keys",
            VInput::new(g65.xid, bundle_of(entries, vec![], None)),
            ex(unsupported(&g65), stored(None, None, None, Some(2))),
        )
        .note("The signature limits of §5.4 are not applied to an unreadable entry (§15)."),
    );
    // 257 members.
    let (m256, extra) = many_members(256);
    cases.push(wrap(&m256.rejected(s, "a roster of 257 members", extra, Reason::LimitMembers)));
    // The cap.
    let c = delegates(1)[1].clone();
    let b = bundle(&c, None);
    let n = b.len() as u64;
    let (gs, s1, s2) = siblings();
    let mut eq = settled(&gs);
    eq.push(settle_entry(&gs.xid, &s1, 1, Rcpt::witness(WITNESS, 1)));
    let eqb = bundle_of(eq, vec![settle_entry(&gs.xid, &s2, 1, Rcpt::witness(WITNESS, 1))], None);
    let (h1, h2) = (s1.content.entry_hash(), s2.content.entry_hash());
    let cst = stored(None, None, Some((1, h1, h2)), None);
    let en = eqb.len() as u64;
    cases.push(
        VCase::steps(
            "a bundle with no cap, at the cap, and one byte over",
            vec![
                (VInput::new(c.xid, b.clone()), acc(&c, None)),
                (VInput::new(c.xid, b.clone()).cap(n), acc(&c, None)),
                (
                    VInput::new(c.xid, b).cap(n - 1),
                    ex(reject(None, Reason::BundleTooLarge), stored(None, tip(&c), None, None)),
                ),
            ],
        )
        .note("Over the cap is a rejection of the evidence: the stored record is unchanged (§13)."),
    );
    cases.push(VCase::steps(
        "a stored conflict governs a bundle over the cap",
        vec![
            (VInput::new(gs.xid, eqb.clone()), ex(conflict(&gs, h1, h2), cst.clone())),
            (
                VInput::new(gs.xid, eqb).cap(en - 1),
                ex(VVerdict::Conflict { seq: 1, entries: sorted(h1, h2), state_digest: None }, cst),
            ),
        ],
    ));
    cases
}

/// A delegate of `grant(n)` after `c`, settled by its witness: a sibling of
/// the chain's entry at `c.seq()`, or an extension.
fn side(c: &Chain, n: u8) -> (Settled, [u8; 32]) {
    let (e, _) = c.delegate(grant(n), A, &[A, B]);
    (settle_entry(&c.xid, &e, c.seq(), Rcpt::witness(WITNESS, c.seq())), e.content.entry_hash())
}

/// An established unknown-kind entry after `c`, settled by its witness.
fn side_unreadable(c: &Chain) -> Settled {
    settle_entry(&c.xid, &unknown_kind(c, &[A, B]), c.seq(), Rcpt::witness(WITNESS, c.seq()))
}

fn conflict_bare(seq: u64, a: [u8; 32], b: [u8; 32]) -> VVerdict {
    VVerdict::Conflict { seq, entries: sorted(a, b), state_digest: None }
}

fn tip_then_conflict() -> Vec<VCase> {
    let c = delegates(1);
    let c1 = c[1].clone();
    let (r, hr) = side(&c1, 20);
    let (e, he) = side(&c1, 21);
    // The chain with E at 2, and the chain with R at 2.
    let ce = c1.clone().then(c1.delegate(grant(21), A, &[A, B]));
    let cr = c1.clone().then(c1.delegate(grant(20), A, &[A, B]));
    let (h1, vh1) = fresh_head(&c1, WITNESS);
    let mut not_current = vh1;
    not_current.current = false;
    let t_r = stored(stored_head(&h1), Some((2, hr)), None, None);
    let first = (
        VInput::new(c1.xid, bundle_of(settled(&c1), vec![r.clone()], Some(h1))),
        ex(accept(&c1, Some(not_current)), t_r.clone()),
    );
    let both = || bundle_of(settled(&c1), vec![r.clone(), e.clone()], Some(h1));
    let cf = (2, he, hr);
    vec![
        VCase::steps(
            "a stored tip from a rival, then a different entry there with the rival",
            vec![
                first.clone(),
                (
                    VInput::new(c1.xid, bundle_of(settled(&ce), vec![r.clone()], None)),
                    ex(reject(None, Reason::TipRollback), t_r.clone()),
                ),
            ],
        )
        .note("The chain does not reach the record: its entry at 2 is E and the tip is R. A tip carried only as a rival is not reached, so the bundle shows no finding and is refused for the tip; nothing is stored (§14.1)."),
        VCase::steps(
            "a stored tip from a rival, then a different entry there without the rival",
            vec![first.clone(), (VInput::new(c1.xid, bundle(&ce, None)), ex(reject(None, Reason::TipRollback), t_r.clone()))],
        )
        .note("The stored tip is a hash, never one of the two records of a conflict (§14.1). Refused for the tip, nothing stored."),
        VCase::steps(
            "a stored tip from a rival, then the rival in the chain and the other entry as a rival",
            vec![
                first.clone(),
                (
                    VInput::new(c1.xid, bundle_of(settled(&cr), vec![e.clone()], None)),
                    ex(conflict(&c1, he, hr), stored(stored_head(&h1), Some((2, hr)), Some(cf), None)),
                ),
            ],
        )
        .note("The chain reaches the record. E is below the end and passes the second check against the state after R: conflict at 2, stored (§9.2, §14.1)."),
        VCase::steps(
            "a stored tip from a rival, then both entries at 2 as rivals",
            vec![first, (VInput::new(c1.xid, both()), ex(accept(&c1, Some(not_current)), t_r))],
        )
        .note("The tip is carried only as a rival, so the chain does not reach the record and the bundle shows no finding. At step 7 it has the tip as the rival that extends the chain: accept at 1, the head not current, nothing stored (§14.1)."),
        VCase::one(
            "both entries at 2 as rivals with no record",
            VInput::new(c1.xid, both()),
            ex(conflict(&c1, he, hr), stored(None, None, Some(cf), None)),
        )
        .note("A record with no tip and no head is reached by every chain: conflict at 2, stored."),
    ]
}

fn record_both_findings() -> Vec<VCase> {
    let c = delegates(4);
    let c1 = c[1].clone();
    let (a, b) = ([0x31; 32], [0x32; 32]);
    let good = bundle(&c1, None);
    let over = good.len() as u64 - 1;
    let three = |name: &str, rec: Vec<u8>, v: VVerdict| {
        VCase::steps(
            name,
            vec![
                (VInput::new(c1.xid, good.clone()).record(rec.clone()), ex(v.clone(), rec.clone())),
                (VInput::new(c1.xid, vec![0xff]), ex(v.clone(), rec.clone())),
                (VInput::new(c1.xid, good.clone()).cap(over), ex(v, rec)),
            ],
        )
        .note("The record is made by hand. Steps: a valid bundle that ends at 1, bytes that are not a bundle, and the valid bundle over the cap. The record is unchanged and the chain does not reach the finding's predecessor, so no state is reported.")
    };
    let (s2, h2) = side(&c1, 30);
    let u4 = side_unreadable(&c[3]);
    vec![
        three(
            "conflict at 3 and unsupported at 5",
            stored(None, None, Some((3, a, b)), Some(5)),
            conflict_bare(3, a, b),
        ),
        three(
            "conflict at 5 and unsupported at 3",
            stored(None, None, Some((5, a, b)), Some(3)),
            unsupported_bare(3),
        ),
        three("both at 4", stored(None, None, Some((4, a, b)), Some(4)), unsupported_bare(4)),
        VCase::one(
            "one bundle with a conflict at 2 and an established unreadable rival at 4",
            VInput::new(c1.xid, bundle_of(settled(&c[4]), vec![s2, u4], None)),
            ex(conflict(&c1, c[2].last, h2), stored(None, None, Some((2, c[2].last, h2)), Some(4))),
        )
        .note("Both are stored; the lower, conflict at 2, is the verdict."),
        {
            let u2 = side_unreadable(&c1);
            let (s4, h4) = side(&c[3], 31);
            VCase::one(
                "one bundle with an established unreadable rival at 2 and a conflict at 4",
                VInput::new(c1.xid, bundle_of(settled(&c[4]), vec![u2, s4], None)),
                ex(unsupported(&c1), stored(None, None, Some((4, c[4].last, h4)), Some(2))),
            )
            .note("Added beyond the row: the conflict above the unsupported sequence is still stored (§14.1 step 4).")
        },
        {
            let mut uchain = settled(&c[2]);
            uchain.push(side_unreadable(&c[2]));
            let (x1, hx1) = side(&c[2], 32);
            let (x2, hx2) = side(&c[2], 33);
            VCase::one(
                "two settled rivals beside an established unreadable entry",
                VInput::new(c1.xid, bundle_of(uchain, vec![x1, x2], None)),
                ex(unsupported(&c[2]), stored(None, None, Some((3, hx1, hx2)), Some(3))),
            )
            .note("Added beyond the row: the two settled entries at 3 are a conflict with each other; the unreadable entry beside them is not. Unsupported at 3 governs at the tie.")
        },
    ]
}

fn finding_replaces_lower() -> Vec<VCase> {
    let c = delegates(6);
    let (a, b) = ([0x41; 32], [0x42; 32]);
    let rc4 = stored(None, None, Some((4, a, b)), None);
    let ru4 = stored(None, None, None, Some(4));
    let full = |rival: Vec<Settled>| VInput::new(c[6].xid, bundle_of(settled(&c[6]), rival, None));
    let (s2, h2) = side(&c[1], 40);
    let (s6, _) = side(&c[5], 41);
    let (s4, _) = side(&c[3], 42);
    // Three settled entries at 1: the chain's and two rivals.
    let (x1, hx1) = side(&c[0], 43);
    let (x2, hx2) = side(&c[0], 44);
    let mut three = [c[1].last, hx1, hx2];
    three.sort_unstable();
    let three_expect = ex(
        conflict(&c[0], three[0], three[1]),
        stored(None, None, Some((1, three[0], three[1])), None),
    );
    let st4 = Some(c[3].state.digest());
    vec![
        VCase::one(
            "a stored conflict at 4 and a conflict at 2",
            full(vec![s2]).record(rc4.clone()),
            ex(conflict(&c[1], c[2].last, h2), stored(None, None, Some((2, c[2].last, h2)), None)),
        ),
        VCase::one(
            "a stored conflict at 4 and a conflict at 6",
            full(vec![s6]).record(rc4.clone()),
            ex(VVerdict::Conflict { seq: 4, entries: [a, b], state_digest: st4 }, rc4.clone()),
        ),
        VCase::one(
            "a stored conflict at 4 and another pair at 4",
            full(vec![s4]).record(rc4.clone()),
            ex(VVerdict::Conflict { seq: 4, entries: [a, b], state_digest: st4 }, rc4),
        ),
        VCase::one(
            "a stored unsupported 4 and an unreadable rival at 2",
            full(vec![side_unreadable(&c[1])]).record(ru4.clone()),
            ex(unsupported(&c[1]), stored(None, None, None, Some(2))),
        ),
        VCase::one(
            "a stored unsupported 4 and an unreadable rival at 6",
            full(vec![side_unreadable(&c[5])]).record(ru4.clone()),
            ex(VVerdict::Reject { seq: Some(4), reason: Reason::Unsupported, history: st4 }, ru4),
        ),
        VCase::one(
            "three settled entries at 1",
            VInput::new(c[1].xid, bundle_of(settled(&c[1]), vec![x1.clone(), x2.clone()], None)),
            three_expect.clone(),
        )
        .note("The pair stored is the two lowest entry hashes (§14.1)."),
        VCase::one(
            "three settled entries at 1, rivals the other way",
            VInput::new(c[1].xid, bundle_of(settled(&c[1]), vec![x2, x1], None)),
            three_expect,
        ),
    ]
}

fn finding_needs_tip() -> Vec<VCase> {
    let c = delegates(5);
    let (h5, vh5) = fresh_head(&c[5], WITNESS);
    let first = (VInput::new(c[5].xid, bundle(&c[5], Some(h5))), acc(&c[5], Some((&h5, vh5))));
    let st5 = stored(stored_head(&h5), tip(&c[5]), None, None);
    let (s2, h2) = side(&c[1], 50);
    let log3 = |rival: Vec<Settled>, head: Option<Head>| {
        VInput::new(c[3].xid, bundle_of(settled(&c[3]), rival, head))
    };
    let log5 = |head: Option<Head>| {
        VInput::new(c[5].xid, bundle_of(settled(&c[5]), vec![s2.clone()], head))
    };
    let cf = stored(stored_head(&h5), tip(&c[5]), Some((2, c[2].last, h2)), None);
    let bad_head = head(STRANGER, &c[5].xid, 5, c[5].last, FRESH, [0; 32]);
    let (bad3, _) = c[2].delegate(grant(3), A, &[A]);
    let mut rejected = settled(&c[2]);
    rejected.push(settle_entry(&c[2].xid, &bad3, 3, Rcpt::witness(WITNESS, 3)));
    let mut u4 = settled(&c[3]);
    u4.push(side_unreadable(&c[3]));
    let hand = stored(stored_head(&h5), None, None, None);
    vec![
        VCase::steps(
            "a stored tip at 5, then a log ending at 3 with a settled rival at 2",
            vec![first.clone(), (log3(vec![s2.clone()], None), ex(reject(None, Reason::TipRollback), st5.clone()))],
        )
        .note("The rival is signed by A and B and settled by W, all in office at 3 and at 5. The chain lacks the stored tip, so the bundle shows no finding: refused for the tip, nothing stored (§9.2, §14.1)."),
        VCase::steps(
            "a stored tip at 5, then the same log with an established unreadable rival at 2",
            vec![
                first.clone(),
                (log3(vec![side_unreadable(&c[1])], None), ex(reject(None, Reason::TipRollback), st5.clone())),
            ],
        ),
        VCase::steps(
            "a stored tip at 5, then entries 0 to 3 and an established unreadable entry at 4",
            vec![
                first.clone(),
                (VInput::new(c[3].xid, bundle_of(u4, vec![], None)), ex(reject(None, Reason::TipRollback), st5.clone())),
            ],
        )
        .note("The walk stops at the unreadable entry, and the chain does not reach the tip: no unsupported sequence, and the bundle is refused at step 7 (§14.1)."),
        VCase::steps(
            "a stored tip at 5, then the log to 5 with the settled rival at 2",
            vec![first.clone(), (log5(None), ex(conflict(&c[1], c[2].last, h2), cf.clone()))],
        )
        .note("The chain reaches the record, and the rival passes the second check against the state at 5: conflict at 2, stored."),
        VCase::steps(
            "a stored tip at 5, then that bundle with a head whose signature is bad",
            vec![first.clone(), (log5(Some(bad_head)), ex(conflict(&c[1], c[2].last, h2), cf))],
        )
        .note("The head is not checked under a finding."),
        VCase::one(
            "a stored head at 5 and no tip, then a log ending at 3 with the settled rival at 2",
            log3(vec![s2.clone()], None).record(hand.clone()),
            ex(reject(None, Reason::HeadRollback), hand),
        )
        .note("The record is made by hand. The stored head's entry is not in the chain, so the bundle shows no finding and is refused for the head (§14.1)."),
        VCase::steps(
            "a stored tip at 5, then a rejected entry at 3 and a settled rival at 2",
            vec![
                first,
                (
                    VInput::new(c[2].xid, bundle_of(rejected, vec![s2], None)),
                    ex(reject(Some(3), Reason::RuleNotMet), st5),
                ),
            ],
        )
        .note(
            "A chain rejected at an entry shows nothing: its rivals are not merged (§14.1 step 2).",
        ),
    ]
}

/// A second key seed for member B, for re-keying.
const B2: u8 = 102;

/// Two steps: `c` alone, then `c` with `r` as a rival. `found` is the
/// conflict the second step shows, as the state before it and the two entry
/// hashes, or `None` for retired evidence: accept, and the record unchanged.
fn beside(name: &str, c: &Chain, r: Settled, found: Option<(&Chain, [u8; 32], [u8; 32])>) -> VCase {
    let second = match found {
        None => acc(c, None),
        Some((prior, a, b)) => {
            ex(conflict(prior, a, b), stored(None, tip(c), Some((prior.seq(), a, b)), None))
        }
    };
    VCase::steps(
        name,
        vec![
            (VInput::new(c.xid, bundle(c, None)), acc(c, None)),
            (VInput::new(c.xid, bundle_of(settled(c), vec![r], None)), second),
        ],
    )
}

/// A settled delegate of `grant(9)` at 1 after `g0`, by `actor` and `seeds`,
/// and its entry hash.
fn rival_at_1(g0: &Chain, actor: u8, seeds: &[u8], r: Rcpt) -> (Settled, [u8; 32]) {
    let (e, _) = g0.delegate(grant(9), actor, seeds);
    (settle_entry(&g0.xid, &e, 1, r), e.content.entry_hash())
}

fn retired_witness() -> Vec<VCase> {
    let g0 = three_owners(2);
    let g1 = g0.clone().then(g0.delegate(grant(1), A, &[A, B]));
    let keep = Some(g1.state.grants.clone());
    // W is replaced at 2, and named again at 3.
    let g2 = g1.clone().then(replacement(&g1, WITNESS2));
    let back = g2.clone().then(replacement(&g2, WITNESS));
    let (xsib, hs) = rival_at_1(&g0, A, &[A, B], Rcpt::witness(WITNESS, 1));
    // A witness-only replacement at 1 settled by the exit key of that time.
    let (wex, _) = replacement(&g0, WITNESS3);
    let xwex = settle_entry(&g0.xid, &wex, 1, Rcpt::exit(EXIT, 1));
    let mut p2 = g1.state.policy.clone();
    p2.exit = Some(key(EXIT2));
    let exit2 = g1.clone().then(g1.set_policy(&p2, keep.clone(), A, &[A, B]));
    let mut p0 = g1.state.policy.clone();
    p0.exit = None;
    let no_exit = g1.clone().then(g1.set_policy(&p0, keep, A, &[A, B]));
    let xunk = settle_entry(&g0.xid, &unknown_kind(&g0, &[A, B]), 1, Rcpt::witness(WITNESS, 1));
    // A rival at 3, whose parent is the last entry of `g2`: it replaces W2,
    // the key that settles it.
    let (next, _) = replacement(&g2, WITNESS3);
    let hn = next.content.entry_hash();
    let xnext = settle_entry(&g2.xid, &next, 3, Rcpt::witness(WITNESS2, 3));
    vec![
        beside("a rival settled by a witness the chain replaces later", &g2, xsib.clone(), None)
            .note("The rival at 1 is below the end. W settled it and is not the witness in the end state at 2: retired evidence (§9.2). The first step verifies the replacement; the second leaves the record as it was."),
        beside(
            "a rival settled by a witness the chain replaces and later names again",
            &back,
            xsib,
            Some((&g0, g1.last, hs)),
        )
        .note("The second check reads the end state and nothing between: W is the witness at 3 again, and A and B are still owners. Conflict at 1 (§9.2)."),
        beside("an exit receipt where the chain later names another exit key", &exit2, xwex.clone(), None)
            .note("The policy entry at 2 names another exit key. X is not in office in the end state: retired evidence."),
        beside("an exit receipt where a later policy has no exit key", &no_exit, xwex, None)
            .note("An end state with no exit has no exit key in office."),
        beside("an established unreadable rival settled by a replaced witness", &g2, xunk, None)
            .note("An unreadable rival below the end gets the second check too, and is not established (§9.2, §15)."),
        VCase::one(
            "a rival whose parent is the last entry gets no second check",
            VInput::new(g2.xid, bundle_of(settled(&g2), vec![xnext], None)),
            ex(accept(&g2, None), stored(None, Some((3, hn)), None, None)),
        )
        .note("The rival at 3 follows the last entry, so the end state is the state at its parent, and it is not checked a second time, though it replaces the witness that settled it. It extends the chain: accept at 2 and the tip stored at 3 (§9.2, §13)."),
    ]
}

fn retired_approvals() -> Vec<VCase> {
    let w1 = Rcpt::witness(WITNESS, 1);
    let g0 = three_owners(2);
    let g1 = g0.clone().then(g0.delegate(grant(1), A, &[A, B]));
    let h1 = g1.last;
    // B re-keyed at 2.
    let rekeyed = g1.clone().then(g1.roster(
        Some(vec![member_with(B, &[B2], &[OWNER])]),
        None,
        A,
        &[A, C, B2],
    ));
    // B loses the owner role at 2 and keeps its key.
    let demoted = g1.clone().then(g1.roster(Some(vec![member(B, &[MEMBER])]), None, A, &[A, B]));
    // B dropped at 2 and admitted again at 3 with the same key and role.
    let dropped = g1.clone().then(g1.roster(None, Some(vec![xid(B)]), A, &[A, C]));
    let again =
        dropped.clone().then(dropped.roster(Some(vec![member(B, &[OWNER])]), None, A, &[A, C, B]));
    let (by_ab, hab) = rival_at_1(&g0, A, &[A, B], w1);
    let (by_abc, habc) = rival_at_1(&g0, A, &[A, B, C], w1);
    // A holds two keys; the chain removes A2 at 2.
    let two_keys = [member_with(A, &[A, A2], &[OWNER]), member(B, &[OWNER]), member(C, &[OWNER])];
    let k0 = Chain::found_all(&two_keys, &owners_policy(2), A);
    let k1 = k0.clone().then(k0.delegate(grant(1), A, &[A, B]));
    let k2 =
        k1.clone().then(k1.roster(Some(vec![member_with(A, &[A], &[OWNER])]), None, A, &[A, B]));
    let (by_a2, _) = rival_at_1(&k0, B, &[A2, B], w1);
    let (by_both, hboth) = rival_at_1(&k0, B, &[A, A2, B], w1);
    let xunk = settle_entry(&g0.xid, &unknown_kind(&g0, &[A, B]), 1, w1);
    // Roster under `1 of admin`, owners under the guard.
    let a0 = admin_and_owners();
    let a1 = a0.clone().then(a0.delegate(grant(1), A, &[A, B]));
    let a2 = a1.clone().then(a1.roster(
        Some(vec![member_with(B, &[B2], &[OWNER])]),
        None,
        A,
        &[X, A, C, B2],
    ));
    let (add_d, _) = a0.roster(Some(vec![member(D, &[OWNER])]), None, A, &[X, A, B, D]);
    let xadd = settle_entry(&a0.xid, &add_d, 1, w1);
    vec![
        beside("two owners sign, one of whom the chain re-keys later", &rekeyed, by_ab.clone(), None)
            .note("B no longer holds the key that signed, so only A's approval is live, and 2 of owner needs two: retired evidence (§9.2)."),
        beside(
            "three owners sign, one of whom the chain re-keys later",
            &rekeyed,
            by_abc,
            Some((&g0, h1, habc)),
        )
        .note("A's and C's approvals are live: the rule is met again. Conflict at 1."),
        beside("two owners sign, one of whom later loses the role and keeps the key", &demoted, by_ab.clone(), None)
            .note("An approval is live only while its member holds the rule's role in the end state."),
        beside("a signer with two keys signs with the one the chain later removes", &k2, by_a2, None)
            .note("A signed with A2 only, which A no longer holds at 2: A's approval is not live."),
        beside(
            "a signer with two keys signs with both, and the chain later removes one",
            &k2,
            by_both,
            Some((&k0, k1.last, hboth)),
        )
        .note("A member counts once per rule when at least one of its approvals is live. Conflict at 1."),
        beside(
            "a signer dropped and later admitted again with the same key and role",
            &again,
            by_ab,
            Some((&g0, h1, hab)),
        )
        .note("The second check reads the end state and nothing between: at 3 B is an owner with the key that signed. Conflict at 1."),
        beside("an unreadable rival whose policy approvals are no longer live", &rekeyed, xunk, None)
            .note("For an unreadable rival the rule is the policy rule before it (§15)."),
        beside(
            "a roster rival whose guard rule's approvals are no longer live",
            &a2,
            xadd,
            None,
        )
        .note("The rival at 1 adds D as an owner. It met the roster rule 1 of admin with X, and under the role and key guard the policy and delegate rules 2 of owner with A and B. X's approval is still live; B has since been re-keyed, so the guard rules are not met again: retired evidence (§8.3, §9.2)."),
    ]
}

/// A second and a third key seed for member M.
const M2: u8 = 112;
const M3: u8 = 113;

fn retired_proposer() -> Vec<VCase> {
    let w1 = Rcpt::witness(WITNESS, 1);
    // Owners A, B, C under `2 of owner`, and M, who holds `member`, which no
    // rule names, with two keys.
    let roster = [
        member(A, &[OWNER]),
        member(B, &[OWNER]),
        member(C, &[OWNER]),
        member_with(M, &[M, M2], &[MEMBER]),
    ];
    let g0 = Chain::found_all(&roster, &owners_policy(2), A);
    let g1 = g0.clone().then(g0.delegate(grant(1), A, &[A, B]));
    let h1 = g1.last;
    // M re-keyed at 2: both its keys replaced by M3.
    let m_rekeyed = g1.clone().then(g1.roster(
        Some(vec![member_with(M, &[M3], &[MEMBER])]),
        None,
        A,
        &[A, B, M3],
    ));
    // A delegate at 2, which leaves every key in place.
    let m_kept = g1.clone().then(g1.delegate(grant(2), A, &[A, B]));
    // A re-keyed at 2, by B and C.
    let a_rekeyed = g1.clone().then(g1.roster(
        Some(vec![member_with(A, &[A2], &[OWNER])]),
        None,
        B,
        &[B, C, A2],
    ));
    // M's key M removed from it at 2; M keeps M2.
    let m_trimmed =
        g1.clone().then(g1.roster(Some(vec![member_with(M, &[M2], &[MEMBER])]), None, A, &[A, B]));
    let xunk = settle_entry(&g0.xid, &unknown_kind_by(&g0, M, &[A, B, M]), 1, w1);
    let hunk = |c: &Chain| {
        let st = stored(None, tip(c), None, Some(1));
        VCase::steps(
            "an unknown-kind rival proposed by the member, where the chain leaves its key in place",
            vec![
                (VInput::new(c.xid, bundle(c, None)), acc(c, None)),
                (
                    VInput::new(c.xid, bundle_of(settled(c), vec![xunk.clone()], None)),
                    ex(unsupported(&g0), st),
                ),
            ],
        )
    };
    let (by_a, _) = rival_at_1(&g0, A, &[A, B, C], w1);
    // M made an owner at 1, signed for M by its old key M, which it keeps.
    let (owner_old, _) =
        g0.roster(Some(vec![member_with(M, &[M, M2], &[MEMBER, OWNER])]), None, A, &[A, B, M]);
    let xowner_old = settle_entry(&g0.xid, &owner_old, 1, w1);
    // M made an owner at 1 and given key M3, signed for M by M3 alone.
    let (owner_new, _) =
        g0.roster(Some(vec![member_with(M, &[M, M2, M3], &[MEMBER, OWNER])]), None, A, &[A, B, M3]);
    let howner_new = owner_new.content.entry_hash();
    let xowner_new = settle_entry(&g0.xid, &owner_new, 1, w1);
    // A delegate at 1 that M signs too, though M holds no role a rule names.
    let (extra, hextra) = rival_at_1(&g0, A, &[A, B, M], w1);
    vec![
        beside(
            "an unknown-kind rival proposed by the member, where the chain later re-keys it",
            &m_rekeyed,
            xunk.clone(),
            None,
        )
        .note("M proposed the rival and A and B approved it under the policy rule. At 2 the owners are as they were, so the approvals are live, but M no longer holds the key that proposed: retired evidence, for the proposer (§9.2, §15). Accept, and the record is unchanged."),
        hunk(&m_kept)
            .note("M still holds the key that proposed, the approvals are live, and W is still the witness: the rival is established. Unsupported at 1, stored (§9.2, §15)."),
        beside("a readable rival proposed by an owner the chain later re-keys", &a_rekeyed, by_a, None)
            .note("A proposed the delegate at 1 and A, B, and C approved it. B's and C's approvals are live at 2 and meet 2 of owner, but A no longer holds the key that proposed: retired evidence, for the proposer (§9.2)."),
        beside(
            "a roster rival where the member consents with an old key the chain later removes from it",
            &m_trimmed,
            xowner_old,
            None,
        )
        .note("The rival at 1 makes M an owner. M consented with M, an old key the rival leaves with it. At 2 M no longer holds M, so the consent is not given again, though the approvals and the proposer are: retired evidence (§8.5, §9.2)."),
        beside(
            "a roster rival where the member consents with a key the rival adds",
            &m_trimmed,
            xowner_new,
            Some((&g0, h1, howner_new)),
        )
        .note("M consented with M3, which the rival adds. A signature by an added key is not looked at again, and A's and B's approvals and A as proposer still hold at 2. Conflict at 1 (§9.2)."),
        beside(
            "a rival with a signature it did not need, by an old key the chain later removes",
            &m_trimmed,
            extra,
            Some((&g0, h1, hextra)),
        )
        .note("M signed the delegate at 1 with M, but holds no role a rule names, so its signature counted toward no rule and was not its consent to anything. At 2 M no longer holds M, and that does not retire the rival. Conflict at 1 (§9.2)."),
    ]
}

/// Key seeds for member D: K, the key the chain names first, and L, the key
/// that replaces it.
const K: u8 = 120;
const L: u8 = 121;
/// Roles no rule names.
const OBSERVER: &str = "observer";
const AUDITOR: &str = "auditor";

fn retired_added_key() -> Vec<VCase> {
    let w1 = Rcpt::witness(WITNESS, 1);
    let w2 = Rcpt::witness(WITNESS, 2);
    let g0 = three_owners(2);
    // D admitted with K at 1, and re-keyed from K to L at 2.
    let g1 = g0.clone().then(g0.roster(
        Some(vec![member_with(D, &[K], &[OBSERVER])]),
        None,
        A,
        &[A, B, K],
    ));
    let h1 = g1.last;
    let rekeyed = g1.clone().then(g1.roster(
        Some(vec![member_with(D, &[L], &[OBSERVER])]),
        None,
        A,
        &[A, B, L],
    ));
    // A delegate at 2, which leaves K with D.
    let kept = g1.clone().then(g1.delegate(grant(2), A, &[A, B]));
    // A roster rival at 1 that admits D with K as an auditor.
    let (with_k, _) = g0.roster(Some(vec![member_with(D, &[K], &[AUDITOR])]), None, A, &[A, B, K]);
    let hwith_k = with_k.content.entry_hash();
    let xwith_k = settle_entry(&g0.xid, &with_k, 1, w1);
    // The same with a key the chain never names.
    let (stranger, _) =
        g0.roster(Some(vec![member_with(D, &[STRANGER], &[AUDITOR])]), None, A, &[A, B, STRANGER]);
    let hstranger = stranger.content.entry_hash();
    let xstranger = settle_entry(&g0.xid, &stranger, 1, w1);
    // D founded with K, re-keyed from K to L at 1, and a delegate at 2.
    let roster = [
        member(A, &[OWNER]),
        member(B, &[OWNER]),
        member(C, &[OWNER]),
        member_with(D, &[K], &[OBSERVER]),
    ];
    let f0 = Chain::found_all(&roster, &owners_policy(2), A);
    let f1 = f0.clone().then(f0.roster(
        Some(vec![member_with(D, &[L], &[OBSERVER])]),
        None,
        A,
        &[A, B, L],
    ));
    let f2 = f1.clone().then(f1.delegate(grant(1), A, &[A, B]));
    // A roster rival at 2 that gives K back to D beside L.
    let (back, _) =
        f1.roster(Some(vec![member_with(D, &[K, L], &[OBSERVER])]), None, A, &[A, B, K]);
    let xback = settle_entry(&f0.xid, &back, 2, w2);
    // An unknown-kind rival at 2 that K signs too.
    let xunk = settle_entry(&f0.xid, &unknown_kind(&f1, &[A, B, K]), 2, w2);
    let unk = VCase::steps(
        "an unknown-kind rival with a signature by a replaced key that is not an old key at its parent",
        vec![
            (VInput::new(f2.xid, bundle(&f2, None)), acc(&f2, None)),
            (
                VInput::new(f2.xid, bundle_of(settled(&f2), vec![xunk], None)),
                ex(unsupported(&f1), stored(None, tip(&f2), None, Some(2))),
            ),
        ],
    );
    // W replaced by W2 at 1, a delegate at 2, and a roster rival at 2,
    // settled by W2, that gives W to D.
    let r1 = g0.clone().then(replacement(&g0, WITNESS2));
    let r2 = r1.clone().then(r1.delegate(grant(1), A, &[A, B]));
    let (with_w, _) =
        r1.roster(Some(vec![member_with(D, &[WITNESS], &[OBSERVER])]), None, A, &[A, B, WITNESS]);
    let xwith_w = settle_entry(&r1.xid, &with_w, 2, Rcpt::witness(WITNESS2, 2));
    vec![
        beside("a roster rival that adds a key the chain names and then replaces", &rekeyed, xwith_k.clone(), None)
            .note("The rival at 1 admits D with K as an auditor. W is still the witness, A and B are owners with their keys and approve, A proposed, and K, a key the rival adds, gives D's consent: parts 1 to 3 hold. But the chain names K at 1, and at 2 D holds L and not K: retired evidence, for the added key (§9.2, part 4). Accept, and the record is unchanged."),
        beside("the same where the chain leaves K with the member", &kept, xwith_k, Some((&g0, h1, hwith_k)))
            .note("At 2 D still holds K, so the key the rival adds is a key of the member it gives it to. Conflict at 1 (§9.2)."),
        beside("a roster rival that adds a key the chain names in no state", &rekeyed, xstranger, Some((&g0, h1, hstranger)))
            .note("The chain names STRANGER in no state, so the fourth part does not test it, though D does not hold it at 2. Conflict at 1 (§9.2)."),
        beside(
            "a key removed from a member before the rival's parent, added back by a rival",
            &f2,
            xback,
            None,
        )
        .note("The chain names K at 0 and removes it from D at 1. The rival at 2 adds K to D again; K is not an old key at its parent. At 2 D holds L and not K: retired evidence (§9.2, part 4)."),
        beside("a replaced witness key added as a member's key by a rival", &r2, xwith_w, None)
            .note("The chain names W as the witness at 0 and replaces it at 1. The rival at 2, settled by W2, admits D with key W. In the end state D is not a member, so W is not a key of the member the rival gives it to: retired evidence (§9.2, part 4)."),
        unk.note("K signed the unknown-kind rival at 2, and the chain names K at 0 and replaces it at 1. K is not an old key at the rival's parent, so its signature counts toward no rule and is not the proposer's, and the fourth part does not apply to an unreadable rival. A and B's policy approvals and A as proposer are live, and W is the witness: unsupported at 2, stored (§9.2, §15)."),
    ]
}

// ---------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------

/// A JSON value, written deterministically: object keys in the order given,
/// two-space indent, `\n` line ends, a final newline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

pub fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    s
}

fn h(b: &[u8]) -> Json { Json::Str(hex(b)) }

fn s(t: &str) -> Json { Json::Str(t.to_owned()) }

fn obj(pairs: Vec<(&str, Json)>) -> Json {
    Json::Obj(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn opt<T>(v: Option<T>, f: impl FnOnce(T) -> Json) -> Json { v.map_or(Json::Null, f) }

impl Json {
    pub fn write(&self, out: &mut String, indent: usize) {
        let pad = |out: &mut String, n: usize| out.extend(std::iter::repeat_n(' ', n));
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::Num(n) => out.push_str(&n.to_string()),
            Json::Str(t) => {
                out.push('"');
                for c in t.chars() {
                    match c {
                        '"' => out.push_str("\\\""),
                        '\\' => out.push_str("\\\\"),
                        '\n' => out.push_str("\\n"),
                        c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                        c => out.push(c),
                    }
                }
                out.push('"');
            }
            Json::Arr(items) if items.is_empty() => out.push_str("[]"),
            Json::Arr(items) => {
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    pad(out, indent + 2);
                    item.write(out, indent + 2);
                    out.push_str(if i + 1 < items.len() { ",\n" } else { "\n" });
                }
                pad(out, indent);
                out.push(']');
            }
            Json::Obj(pairs) if pairs.is_empty() => out.push_str("{}"),
            Json::Obj(pairs) => {
                out.push_str("{\n");
                for (i, (k, v)) in pairs.iter().enumerate() {
                    pad(out, indent + 2);
                    Json::Str(k.clone()).write(out, indent + 2);
                    out.push_str(": ");
                    v.write(out, indent + 2);
                    out.push_str(if i + 1 < pairs.len() { ",\n" } else { "\n" });
                }
                pad(out, indent);
                out.push('}');
            }
        }
    }
}

pub fn input_json(i: &VInput) -> Json {
    obj(vec![
        ("xid", h(&i.xid)),
        ("bundle", h(&i.bundle)),
        ("stored", opt(i.stored.as_deref(), h)),
        ("now", Json::Num(i.now)),
        ("nonce", opt(i.nonce.as_ref(), |n| h(n))),
        ("grant", opt(i.grant.as_deref(), h)),
        ("cap", opt(i.cap, Json::Num)),
    ])
}

fn head_json(v: &Option<VHead>) -> Json {
    opt(v.as_ref(), |v| {
        obj(vec![
            ("seq", Json::Num(v.seq)),
            ("entry_hash", h(&v.entry_hash)),
            ("time", Json::Num(v.time)),
            ("age", Json::Num(v.age)),
            ("current", Json::Bool(v.current)),
        ])
    })
}

/// The `expect` object of a step.
pub fn expect_json(e: &VExpect) -> Json {
    let mut pairs: Vec<(&str, Json)> = match &e.verdict {
        VVerdict::Accept { seq, entry_hash, state_digest, head } => vec![
            ("verdict", s("accept")),
            ("seq", Json::Num(*seq)),
            ("entry_hash", h(entry_hash)),
            ("state_digest", h(state_digest)),
            ("head", head_json(head)),
        ],
        VVerdict::Pending { seq, cause, state_digest, head } => vec![
            ("verdict", s("pending")),
            ("seq", Json::Num(*seq)),
            ("cause", s(cause.name())),
            ("state_digest", opt(state_digest.as_ref(), |d| h(d))),
            ("head", head_json(head)),
        ],
        VVerdict::Conflict { seq, entries, state_digest } => vec![
            ("verdict", s("conflict")),
            ("seq", Json::Num(*seq)),
            ("entries", Json::Arr(entries.iter().map(|x| h(x)).collect())),
            ("state_digest", opt(state_digest.as_ref(), |d| h(d))),
        ],
        VVerdict::Reject { seq, reason, history } => vec![
            ("verdict", s("reject")),
            ("seq", opt(*seq, Json::Num)),
            ("reason", s(reason.name())),
            ("state_digest", opt(history.as_ref(), |d| h(d))),
        ],
    };
    pairs.push((
        "grant",
        opt(e.grant, |g| match g {
            VGrant::Live(d) => obj(vec![("live", Json::Bool(true)), ("digest", h(&d))]),
            VGrant::Refused(r) => obj(vec![("live", Json::Bool(false)), ("reason", s(r.name()))]),
        }),
    ));
    pairs.push(("stored", h(&e.stored)));
    obj(pairs)
}

fn case_json(c: &VCase) -> Json {
    let mut pairs = vec![("name", s(&c.name))];
    if let Some(n) = &c.note {
        pairs.push(("note", s(n)));
    }
    pairs.push((
        "steps",
        Json::Arr(
            c.steps
                .iter()
                .map(|st| {
                    obj(vec![("input", input_json(&st.input)), ("expect", expect_json(&st.expect))])
                })
                .collect(),
        ),
    ));
    if !c.intermediate.is_empty() {
        pairs.push((
            "intermediate",
            Json::Obj(c.intermediate.iter().map(|(k, v)| (k.clone(), h(v))).collect()),
        ));
    }
    obj(pairs)
}

/// The named seeds every file lists. A key with seed `n` is the Ed25519 key
/// whose RFC 8032 seed is 32 bytes each equal to `n`.
pub fn seeds_json() -> Json {
    let named = [
        ("A", A),
        ("B", B),
        ("C", C),
        ("D", D),
        ("E", E),
        ("X", X),
        ("M", M),
        ("STRANGER", STRANGER),
        ("A2", A2),
        ("X2", X2),
        ("WITNESS", WITNESS),
        ("EXIT", EXIT),
        ("WITNESS2", WITNESS2),
        ("EXIT2", EXIT2),
        ("WITNESS3", WITNESS3),
    ];
    Json::Obj(
        named
            .iter()
            .map(|(n, seed)| {
                let sg = Signer::from_seed(&[*seed; 32]);
                (
                    (*n).to_owned(),
                    obj(vec![("seed", Json::Num(u64::from(*seed))), ("public", h(&sg.public()))]),
                )
            })
            .collect(),
    )
}

/// The file format's name, written into every file.
pub const FORMAT: &str = "identikey-group-v1-vectors/1";

/// A file as published.
pub fn render(f: &VFile) -> String {
    let j = obj(vec![
        ("format", s(FORMAT)),
        ("slot", s(f.slot)),
        ("covers", s(f.covers)),
        (
            "seeds",
            obj(vec![
                ("rule", s("A key with seed n is the Ed25519 key whose RFC 8032 seed is 32 bytes, each equal to n. Member n has XID of 32 bytes each equal to n, and one key with seed n unless the case says otherwise. Seeds not named here are numbered members.")),
                ("named", seeds_json()),
            ]),
        ),
        ("cases", Json::Arr(f.cases.iter().map(case_json).collect())),
    ]);
    let mut out = String::new();
    j.write(&mut out, 0);
    out.push('\n');
    out
}

/// The file name of a slot.
pub fn file_name(slot: &str) -> String { format!("{slot}.json") }
