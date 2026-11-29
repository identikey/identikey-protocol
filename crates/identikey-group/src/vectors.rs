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
    body::Policy,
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
}

impl VInput {
    pub fn new(xid: [u8; 32], bundle: Vec<u8>) -> VInput {
        VInput { xid, bundle, stored: None, now: NOW, nonce: None, grant: None }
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
            input.stored = out.last().map(|s| s.expect.stored.clone());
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

pub fn empty() -> Vec<u8> { stored(None, None, None) }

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
    }))
}

/// Run every step of a case and compare with what it expects.
pub fn run_case(slot: &str, case: &VCase) -> Result<(), String> {
    let mut prior: Option<Vec<u8>> = None;
    for (i, step) in case.steps.iter().enumerate() {
        let fail = |what: String| Err(format!("{slot} / {} / step {i}: {what}", case.name));
        if step.input.stored != prior {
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
            ex(v, empty())
        }
        Expect::Rejected { seq, reason } => ex(reject(Some(*seq), *reason), empty()),
        Expect::Unreadable { seq, state, .. } => {
            let v = VVerdict::Reject {
                seq: Some(*seq),
                reason: Reason::Unsupported,
                history: Some(state.digest()),
            };
            ex(v, stored(None, None, Some(*seq)))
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
    ("entry-shape", "A timestamp assertion, a second parent, a missing body, a non-canonical encoding. Each rejected."),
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
    ("acceptance-missing", "A new member unsigned, an added key unsigned, a promotion unsigned. Each rejected."),
    ("added-key-never-approves", "A new owner's signature does not count toward `roster`. Key X added to owner A's seat does not count as A. A promotion signed with an old key is consent and approval."),
    ("policy-makes-role-governing", "A policy change names a role in a rule with no signatures from its holders. Accepted."),
    ("expiry", "A receipt dated after `exp` is not a settlement record. One dated before stays effective on late replay."),
    ("receipt", "Transcript bytes and a valid receipt. Wrong key and wrong XID are pending."),
    ("receipt-invalid-entry", "A receipt on an entry without its quorum. Rejected, and it does not block a valid sibling."),
    ("receipt-times-not-compared", "A child receipt dated before its parent's. Accepted."),
    ("receipt-two-for-one-entry", "Two receipts for one entry at different times. Same chain and state from either."),
    ("receipt-one-chooses", "Two approved siblings, one receipt, both arrival orders."),
    ("equivocation", "Two settled siblings. Conflict, state at the predecessor."),
    ("freeze-stored", "After a recorded conflict, a bundle with one sibling still reports conflict. A grant standing at the predecessor is refused. A later replacement does not clear it."),
    ("exit-receipt", "A witness-only replacement settled by the exit key. Accepted, and later heads are by the new witness."),
    ("exit-not-admissible", "An exit receipt on a roster entry, on a replacement that also changes a rule, and on a replacement that drops a standing grant. Pending."),
    ("exit-is-witness", "A policy whose exit key is its witness key. Rejected."),
    ("exit-conflict", "An exit races a settled ordinary entry. Two exits. Conflict."),
    ("witness-is-member-key", "A policy whose witness key is a member key. Rejected."),
    ("head", "Transcript bytes and a valid head."),
    ("head-rollback", "A stored head at 9, a log ending at 7. Refused."),
    ("head-future", "A head one hour ahead. Rejected. One 60 seconds ahead has age zero."),
    ("head-nonce", "A different nonce. Refused. A non-zero nonce to a verifier that sent none is not interpreted."),
    ("head-behind-chain", "Entries 0 to 9, a revocation at 8, the same witness, a fresh head over 7. Nothing authorized."),
    ("head-past-chain", "Entries 0 to 7 and a head over 9. Rejected."),
    ("head-old-still-stored", "A verified head at 9 that is too old to authorize, then a log ending at 7. Refused."),
    ("head-retired-witness", "A head by a replaced witness over the old prefix, against a stored later head. Refused. A head by the outgoing witness over the replacement entry. Refused."),
    ("chain-longer-wins", "Two valid chains, one extending the other. The longer is used."),
    ("grant-live", "Body, digest, window, and head age all good."),
    ("grant-refused", "Altered body, another group's XID, outside the window, head too old, shape broken, an extra top-level key, a non-canonical body."),
    ("grant-head-age-limit", "Computed age 60 passes `head_age` 60. Age 61 fails."),
    ("grant-revoked", "Refused against a head that includes the revocation."),
    ("grant-voided", "A policy change without `keep`. Refused."),
    ("grant-kept", "A policy change with `keep`. Still live."),
    ("grant-reissued", "Delegated, revoked, delegated again. Standing."),
    ("state-digest-mismatch", "A wrong `state` with valid signatures and receipt. Rejected."),
    ("reducer-rejections", "One case per rejection in §6, and one per shape rule in §5.2."),
    ("mechanism-unknown", "A founding policy with another `settle` value. Rejected."),
    ("threshold-form-unknown", "A `k` that is not a number, `majority`, or `all`. Rejected."),
    ("unreadable-established", "An unknown kind at sequence 3, approved under `policy` and settled. State at 2, nothing authorized, and still nothing when later given the shorter log with a fresh head. A grant standing at 2 is refused."),
    ("unreadable-not-established", "The same entry with no witness receipt, and with approvals below the `policy` rule. Rejected as evidence, nothing stored, and a later valid entry at that sequence is accepted."),
    ("unreadable-rival", "An established unreadable entry as a rival beside a readable settled entry at the same sequence. Unsupported, stored, in both delivery orders. It is not ignored as a failed rival and is not a conflict."),
    ("unreadable-policy", "A policy entry with an unknown `settle` value and an undefined key. Unreadable, not malformed. An unknown `visibility` likewise."),
    ("anchor-adoption", "An established policy entry at sequence 5 with another `anchor` value. Stops at 4, stored, nothing authorized."),
    ("limits", "65 signatures by old keys, 17 added keys, a founding roster of 17 keys, of 64, of 65, an entry over 65,536 bytes. A removed key still approves."),
    ("bundle-gap", "Entries 0, 1, 3. Rejected."),
    ("rival-ignored", "A rival whose receipt is by another key. The chain is reported as without it."),
    ("replay-no-clock", "One bundle replayed at two times. Same state digests."),
];

/// The cases of one slot.
pub fn slot_cases(slot: &str) -> Vec<VCase> {
    match slot {
        "found-xid" => found_xid(),
        "sign-digest" => sign_digest(),
        "signed-entry-bytes" => signed_entry_bytes(),
        "co-signers" => wrap_all(sc::co_signers()),
        "signature-unattributable" => wrap_all(sc::signature_unattributable()),
        "signature-same-key-twice" => wrap_all(sc::signature_same_key_twice()),
        "key-weak" => wrap_all(sc::key_weak()),
        "key-non-canonical" => wrap_all(sc::key_non_canonical()),
        "signature-ml-dsa" => wrap_all(sc::signature_ml_dsa()),
        "key-tagged-form" => key_tagged_form(),
        "key-default-bytes" => key_default_bytes(),
        "algorithm-adoption" => algorithm_adoption(),
        "entry-elided" => wrap_all(sc::entry_elided()),
        "entry-shape" => wrap_all(sc::entry_shape()),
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
        "acceptance-missing" => wrap_all(sc::acceptance_missing()),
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
        "reducer-rejections" => wrap_all(sc::reducer_rejections()),
        "mechanism-unknown" => wrap_all(sc::mechanism_unknown()),
        "threshold-form-unknown" => wrap_all(sc::threshold_form_unknown()),
        "unreadable-established" => unreadable_established(),
        "unreadable-not-established" => unreadable_not_established(),
        "unreadable-rival" => unreadable_rival(),
        "unreadable-policy" => wrap_all(sc::unreadable_policy()),
        "anchor-adoption" => anchor_adoption(),
        "limits" => wrap_all(sc::limits()),
        "bundle-gap" => bundle_gap(),
        "rival-ignored" => rival_ignored(),
        "replay-no-clock" => replay_no_clock(),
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

// --- stage-2 slots -----------------------------------------------------------

/// Owners A, B, C under `2 of owner`, with a delegate of `grant(1)` at 1.
fn g1() -> (Chain, Chain, SignedEntry) {
    let g = three_owners(2);
    let (d, s) = g.delegate(grant(1), A, &[A, B]);
    (g.clone(), g.then((d.clone(), s)), d)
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
            ex(pending(&g, SettleFault::ReceiptExpired), empty()),
        ),
        VCase::one(
            "receipt dated at exp, replayed ten years later",
            VInput::new(g.xid, at(EXP)).now(EXP + 315_360_000),
            ex(accept(&g1, None), empty()),
        ),
        VCase::one(
            "receipt dated before exp, replayed ten years later",
            VInput::new(g.xid, at(EXP - 1)).now(EXP + 315_360_000),
            ex(accept(&g1, None), empty()),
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
    vec![
        VCase::one("valid receipts", VInput::new(xid, bundle(&g1, None)), ex(accept(&g1, None), empty()))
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
            ex(pending(&g, SettleFault::ReceiptInvalid), empty()),
        ),
        VCase::one(
            "receipt naming another group",
            VInput::new(xid, with(Rcpt::witness(WITNESS, 1).naming([0x77; 32]))),
            ex(pending(&g, SettleFault::ReceiptInvalid), empty()),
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
        .note("The founding entry has no predecessor, so a pending founding reports no state (gap 15)."),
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
            ex(accept(&g1, None), empty()),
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
    let (_, g1, _) = g1();
    let (d2, s2) = g1.delegate(grant(2), A, &[A, B]);
    let g2 = g1.clone().then((d2, s2));
    let times = [1_799_000_500u64, 1_799_000_300, 1_799_000_100];
    let entries: Vec<Settled> = g2
        .entries
        .iter()
        .enumerate()
        .map(|(i, p)| settle(&g2.xid, p, i as u64, Rcpt::witness(WITNESS, i as u64).at(times[i])))
        .collect();
    vec![VCase::one(
        "each receipt dated before its parent's",
        VInput::new(g2.xid, bundle_of(entries, vec![], None)),
        ex(accept(&g2, None), empty()),
    )]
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
        VCase::one(
            "the first receipt",
            VInput::new(g.xid, with(at(t1), vec![])),
            ex(accept(&g1, None), empty()),
        ),
        VCase::one(
            "the second receipt",
            VInput::new(g.xid, with(at(t2), vec![])),
            ex(accept(&g1, None), empty()),
        ),
        VCase::one(
            "the second receipt as a rival",
            VInput::new(g.xid, with(at(t1), vec![at(t2)])),
            ex(accept(&g1, None), empty()),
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
    vec![
        VCase::one(
            "settled sibling in entries, unsettled one as rival",
            VInput::new(g.xid, chain(good.clone(), vec![bad.clone()], None)),
            ex(accept(&g1, None), empty()),
        ),
        VCase::one(
            "unsettled sibling in entries, settled one as rival",
            VInput::new(g.xid, chain(bad.clone(), vec![good.clone()], None)),
            ex(reject(Some(1), Reason::SiblingSettled), empty()),
        )
        .note("The rival is the effective entry, so the chain presented is rejected (gap 17)."),
        VCase::steps(
            "unsettled sibling first, then the settled one",
            vec![
                (
                    VInput::new(g.xid, chain(bad.clone(), vec![], None)),
                    ex(pending(&g, SettleFault::ReceiptInvalid), empty()),
                ),
                (
                    VInput::new(g.xid, chain(good.clone(), vec![], None)),
                    ex(accept(&g1, None), empty()),
                ),
            ],
        ),
        VCase::steps(
            "settled sibling first, with a head, then the unsettled one",
            vec![
                (
                    VInput::new(g.xid, chain(good, vec![], Some(h1))),
                    ex(accept(&g1, Some(vh1)), stored(stored_head(&h1), None, None)),
                ),
                (
                    VInput::new(g.xid, chain(bad, vec![], None)),
                    ex(reject(None, Reason::HeadRollback), stored(stored_head(&h1), None, None)),
                ),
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
    let st = stored(None, Some((1, h1, h2)), None);
    // A rival at an old sequence of a longer chain.
    let (_, st1) = g.delegate(grant(1), A, &[A, B]);
    let mut long = g.clone().then((s1.clone(), st1));
    for n in 3..=4 {
        long = long.clone().then(long.delegate(grant(n), A, &[A, B]));
    }
    vec![
        VCase::one("two settled siblings", VInput::new(g.xid, chain(x1.clone(), x2.clone())), ex(conflict(&g, h1, h2), st.clone())),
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
    let st = stored(None, Some((2, h1, h2)), None);
    let cf = conflict(&gd_chain, h1, h2);
    let refused = VGrant::Refused(Refusal::GroupConflict);
    // A witness replacement after the sibling, keeping every grant.
    let mut p = owners_policy(2);
    p.witness = key(WITNESS2);
    let g3 = g2.clone().then(g2.set_policy(&p, Some(g2.state.grants.clone()), A, &[A, B]));
    let (fh2, _) = fresh_head(&g2, WITNESS);
    let (fh3, _) = fresh_head(&g3, WITNESS2);
    vec![VCase::steps(
        "a recorded conflict governs later bundles",
        vec![
            (
                VInput::new(g.xid, bundle_of(settled(&g2), vec![x2], None)).grant(&gbytes),
                ex(cf.clone(), st.clone()).grant(refused),
            ),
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
                ex(VVerdict::Conflict { seq: 2, entries: sorted(h1, h2), state_digest: None }, st),
            ),
        ],
    )
    .note(
        "Step 1 finds the conflict and stores it. Step 2 gives one sibling with a fresh head, \
         step 3 a later witness replacement, step 4 bytes that are not a bundle. Each still \
         reports the conflict, and the grant standing at the predecessor is refused (gap 22).",
    )]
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
    // A replacement that keeps a standing grant.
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
            ex(accept(&gw, Some(vh1)), stored(stored_head(&h1), None, None)),
        )
        .with("exit_key", &signer(EXIT).public())
        .with("entry_hash_1", &hw)
        .with("exit_transcript_1", &tx)
        .with("exit_receipt_1", &signer(EXIT).sign(&tx)),
        VCase::one(
            "a later entry settled and headed by the new witness",
            VInput::new(g.xid, bundle_of(e2, vec![], Some(h2))),
            ex(accept(&gd, Some(vh2)), stored(stored_head(&h2), None, None)),
        ),
        VCase::one(
            "a replacement that keeps every standing grant",
            VInput::new(g.xid, bundle_of(ke, vec![], None)),
            ex(accept(&kg, None), empty()),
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
    // A group with no exit key.
    let roster3 = [member(A, &[OWNER]), member(B, &[OWNER]), member(C, &[OWNER])];
    let mut nx = owners_policy(2);
    nx.exit = None;
    let n = Chain::found(&roster3, &nx, A, &[A, B, C]);
    let mut nw_p = nx.clone();
    nw_p.witness = key(WITNESS2);
    let (nw, _) = n.set_policy(&nw_p, None, A, &[A, B]);
    let mut founding_exit = settled(&g);
    founding_exit[0] = settle(&g.xid, &g.entries[0], 0, Rcpt::exit(EXIT, 0));
    let na = SettleFault::ExitNotAdmissible;
    vec![
        VCase::one(
            "on a roster entry",
            VInput::new(g.xid, by_exit(&g, &roster)),
            ex(pending(&g, na), empty()),
        ),
        VCase::one(
            "on a replacement that also changes a rule",
            VInput::new(g.xid, by_exit(&g, &rule)),
            ex(pending(&g, na), empty()),
        ),
        VCase::one(
            "on a replacement that drops a standing grant",
            VInput::new(k.xid, by_exit(&k, &drops)),
            ex(pending(&k, na), empty()),
        ),
        VCase::one(
            "where the prior policy has no exit key",
            VInput::new(n.xid, by_exit(&n, &nw)),
            ex(pending(&n, SettleFault::ExitAbsent), empty()),
        ),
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
    let (f, _) = founding(
        &[member(A, &[OWNER])],
        &Policy::v1(owners_policy(1).rules, key(WITNESS), Some(key(WITNESS))),
        SALT,
        A,
        &[A],
    );
    vec![
        wrap(&g.rejected(
            "exit-is-witness",
            "a policy change whose exit key is its witness key",
            Presentation::of(&e),
            Reason::ExitIsWitness,
        )),
        wrap(&founding_case(
            "exit-is-witness",
            "a founding policy whose exit key is its witness key",
            &f,
            Expect::Rejected { seq: 0, reason: Reason::ExitIsWitness },
        )),
    ]
}

fn exit_conflict() -> Vec<VCase> {
    let g = three_owners(2);
    let (d, _) = g.delegate(grant(1), A, &[A, B]);
    let (w, _) = replacement(&g, WITNESS2);
    let (w2, _) = replacement(&g, WITNESS3);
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
            ex(conflict(&g, hd, hw), stored(None, Some((1, hd, hw)), None)),
        ),
        VCase::one(
            "the same race delivered the other way",
            VInput::new(g.xid, chain(&xw, &xd)),
            ex(conflict(&g, hd, hw), stored(None, Some((1, hd, hw)), None)),
        ),
        VCase::one(
            "two exits",
            VInput::new(g.xid, chain(&xw, &xw2)),
            ex(conflict(&g, hw, hw2), stored(None, Some((1, hw, hw2)), None)),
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
            ex(accept(g2, Some(vh)), stored(stored_head(&h), None, None)),
        )
        .with("witness_key", &signer(WITNESS).public())
        .with("head_transcript", &t)
        .with("head_sig", &signer(WITNESS).sign(&t)),
        VCase::one(
            "a valid head over an earlier entry",
            VInput::new(g2.xid, bundle(g2, Some(early))),
            ex(
                accept(g2, Some(vhead(1, c[1].last, FRESH, NOW, false))),
                stored(stored_head(&early), None, None),
            ),
        )
        .note("A head over an earlier entry verifies and is stored, and authorizes nothing (§10)."),
    ]
}

fn head_rollback() -> Vec<VCase> {
    let c = delegates(9);
    let (h9, vh9) = fresh_head(&c[9], WITNESS);
    let st = stored(stored_head(&h9), None, None);
    vec![VCase::steps(
        "a stored head at 9, then a log ending at 7",
        vec![
            (
                VInput::new(c[9].xid, bundle(&c[9], Some(h9))),
                ex(accept(&c[9], Some(vh9)), st.clone()),
            ),
            (
                VInput::new(c[7].xid, bundle(&c[7], None)),
                ex(reject(None, Reason::HeadRollback), st),
            ),
        ],
    )]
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
            ex(
                accept(g, Some(vhead(1, g.last, NOW + 60, NOW, true))),
                stored(stored_head(&h60), None, None),
            ),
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
    let ok = |h: &Head| {
        ex(accept(g, Some(vhead(1, g.last, FRESH, NOW, true))), stored(stored_head(h), None, None))
    };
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
        ex(accept(&g9, Some(vhead(7, g7.last, FRESH, NOW, false))), stored(stored_head(&h7), None, None))
            .grant(VGrant::Refused(Refusal::GrantHeadBehind)),
    )
    .note("The grant was standing at 7 and revoked at 8. A head over 7 is not over the last entry, so nothing is authorized.")]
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
    let st = stored(stored_head(&h9), None, None);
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
                ex(reject(None, Reason::HeadRollback), st),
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
    let st = stored(stored_head(&h3), None, None);
    let (old1, vold1) = fresh_head(&g1, WITNESS);
    let old2 = head(WITNESS, &g2.xid, 2, g2.last, FRESH, [0; 32]);
    vec![
        VCase::steps(
            "a stored later head refuses the old prefix",
            vec![
                (VInput::new(g3.xid, bundle(&g3, Some(h3))), ex(accept(&g3, Some(vh3)), st.clone())),
                (VInput::new(g1.xid, bundle(&g1, Some(old1))), ex(reject(None, Reason::HeadRollback), st)),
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
            ex(accept(&g1, Some(vold1)), stored(stored_head(&old1), None, None)),
        )
        .note("§9.2: a verifier with no stored head, shown a valid prefix that ends before the replacement and a fresh head by the witness named there, accepts it."),
    ]
}

fn chain_longer_wins() -> Vec<VCase> {
    let c = delegates(5);
    let (h3, vh3) = fresh_head(&c[3], WITNESS);
    let (h5, vh5) = fresh_head(&c[5], WITNESS);
    let s3 = stored(stored_head(&h3), None, None);
    let s5 = stored(stored_head(&h5), None, None);
    vec![VCase::steps(
        "the shorter chain, the longer, then the shorter again",
        vec![
            (VInput::new(c[3].xid, bundle(&c[3], Some(h3))), ex(accept(&c[3], Some(vh3)), s3)),
            (VInput::new(c[5].xid, bundle(&c[5], Some(h5))), ex(accept(&c[5], Some(vh5)), s5.clone())),
            (VInput::new(c[3].xid, bundle(&c[3], Some(h3))), ex(reject(None, Reason::HeadRollback), s5)),
        ],
    )
    .note("The longer chain is remembered through its head. A chain given without a head is not remembered (gap 21).")]
}

/// The verdict for a bundle of `c` with a fresh head, with a grant result.
fn granted(c: &Chain, body: &[u8], g: VGrant) -> VCase {
    let (h, vh) = fresh_head(c, WITNESS);
    VCase::one(
        "",
        VInput::new(c.xid, bundle(c, Some(h))).grant(body),
        ex(accept(c, Some(vh)), stored(stored_head(&h), None, None)).grant(g),
    )
}

fn named(mut c: VCase, name: &str) -> VCase {
    c.name = name.to_owned();
    c
}

fn grant_live() -> Vec<VCase> {
    let (c, bytes, d, _) = with_grant(1);
    vec![named(
        granted(&c[1], &bytes, VGrant::Live(d)),
        "body, digest, window, and head age all good",
    )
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
    // `v: 1` written as `18 01`, not shortest form.
    let canonical = bytes.clone();
    let pos = canonical.windows(3).position(|w| w == [0x61, 0x76, 0x01]).unwrap();
    let mut non_canonical = canonical[..pos + 2].to_vec();
    non_canonical.extend_from_slice(&[0x18, 0x01]);
    non_canonical.extend_from_slice(&canonical[pos + 3..]);
    let r = |name: &str, body: &[u8], why: Refusal| {
        named(granted(&chain, body, VGrant::Refused(why)), name)
    };
    let old = NOW - 1_000;
    let h_old = head(WITNESS, &chain.xid, chain.state.seq, chain.last, old, [0; 32]);
    vec![
        r("altered body", &grant_bytes(&altered).0, Refusal::GrantNotStanding),
        r("another group's XID", &grant_bytes(&other_group).0, Refusal::GrantGroup),
        r("before nbf", &grant_bytes(&early).0, Refusal::GrantWindow),
        r("after exp", &grant_bytes(&late).0, Refusal::GrantWindow),
        r("nbf after exp", &grant_bytes(&inverted).0, Refusal::GrantWindow),
        VCase::one(
            "head too old",
            VInput::new(chain.xid, bundle(&chain, Some(h_old))).grant(&bytes),
            ex(
                accept(&chain, Some(vhead(chain.state.seq, chain.last, old, NOW, true))),
                stored(stored_head(&h_old), None, None),
            )
            .grant(VGrant::Refused(Refusal::GrantHeadTooOld)),
        ),
        VCase::one(
            "no head",
            VInput::new(chain.xid, bundle(&chain, None)).grant(&bytes),
            ex(accept(&chain, None), empty()).grant(VGrant::Refused(Refusal::GrantNoHead)),
        ),
        r("holder not a map", &shape, Refusal::GrantShape),
        r("scope without kind", &no_kind, Refusal::GrantShape),
        r("an extra top-level key", &extra, Refusal::GrantUnknownKey),
        r("a non-canonical body", &non_canonical, Refusal::GrantEncoding),
        r("v of 2", &v2, Refusal::GrantVersion),
        r("salt of 15 bytes", &salt15, Refusal::GrantLength),
        r("head_age of zero", &age0, Refusal::GrantHeadAgeZero),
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
            ex(
                accept(&c, Some(vhead(1, c.last, NOW - age, NOW, true))),
                stored(stored_head(&h), None, None),
            )
            .grant(want),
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
                ex(accept(&c[1], Some(vh1)), stored(stored_head(&h1), None, None))
                    .grant(VGrant::Live(d)),
            ),
            (
                VInput::new(r.xid, bundle(&r, Some(h2))).grant(&bytes),
                ex(accept(&r, Some(vh2)), stored(stored_head(&h2), None, None))
                    .grant(VGrant::Refused(Refusal::GrantNotStanding)),
            ),
        ],
    )]
}

fn grant_voided() -> Vec<VCase> {
    let (c, bytes, _, _) = with_grant(1);
    let mut p = owners_policy(2);
    p.rules.delegate = Some(num(1, OWNER));
    let v = c[1].clone().then(c[1].set_policy(&p, None, A, &[A, B]));
    vec![named(
        granted(&v, &bytes, VGrant::Refused(Refusal::GrantNotStanding)),
        "a policy change without keep",
    )]
}

fn grant_kept() -> Vec<VCase> {
    let (c, bytes, d, _) = with_grant(1);
    let mut p = owners_policy(2);
    p.rules.delegate = Some(num(1, OWNER));
    let k = c[1].clone().then(c[1].set_policy(&p, Some(vec![d]), A, &[A, B]));
    vec![named(granted(&k, &bytes, VGrant::Live(d)), "a policy change with keep")]
}

fn grant_reissued() -> Vec<VCase> {
    let (c, bytes, d, _) = with_grant(1);
    let r = c[1].clone().then(c[1].revoke(d, A, &[A, B]));
    let again = r.clone().then(r.delegate(d, A, &[A, B]));
    vec![named(granted(&again, &bytes, VGrant::Live(d)), "delegated, revoked, delegated again")]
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
    let st = stored(None, None, Some(3));
    let (h2, _) = fresh_head(&g, WITNESS);
    let refused = VGrant::Refused(Refusal::GroupUnsupported);
    vec![VCase::steps(
        "unknown kind at 3, approved and settled, then the shorter log with a fresh head",
        vec![
            (
                VInput::new(
                    g.xid,
                    bundle_of(with_unreadable(&g, &u, Rcpt::witness(WITNESS, 3)), vec![], None),
                )
                .grant(&bytes),
                ex(unsupported(&g), st.clone()).grant(refused),
            ),
            (
                VInput::new(g.xid, bundle(&g, Some(h2))).grant(&bytes),
                ex(unsupported(&g), st.clone()).grant(refused),
            ),
            (VInput::new(g.xid, vec![0xff]), ex(unsupported_bare(3), st)),
        ],
    )
    .note(
        "Step 3 gives bytes that are not a bundle. The stored finding still governs; with no \
         chain, no earlier state is reported as history.",
    )]
}

fn unreadable_not_established() -> Vec<VCase> {
    let mut cases = wrap_all(sc::unreadable_not_established());
    let (g, _) = unreadable_base();
    let u = unknown_kind(&g, &[A, B]);
    let low = unknown_kind(&g, &[A]);
    let valid = g.clone().then(g.delegate(grant(3), A, &[A, B]));
    let then_valid = (VInput::new(g.xid, bundle(&valid, None)), ex(accept(&valid, None), empty()));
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
    let st = stored(None, None, Some(3));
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
                (
                    VInput::new(g.xid, bundle(&g3, Some(h3))),
                    ex(accept(&g3, Some(vh3)), stored(stored_head(&h3), None, None)),
                ),
                (
                    VInput::new(g.xid, bundle_of(settled(&g3), vec![xu], None)),
                    ex(unsupported(&g), stored(stored_head(&h3), None, Some(3))),
                ),
            ],
        ),
        VCase::steps(
            "the unreadable entry first, then the readable chain",
            vec![
                (
                    VInput::new(g.xid, bundle_of(u_chain, vec![], None)),
                    ex(unsupported(&g), st.clone()),
                ),
                (VInput::new(g.xid, bundle(&g3, Some(h3))), ex(unsupported(&g), st)),
            ],
        ),
        VCase::one(
            "an unreadable rival that is not established is ignored",
            VInput::new(g.xid, bundle_of(settled(&g3), vec![xu_bad], None)),
            ex(accept(&g3, None), empty()),
        ),
    ]
}

/// The adoption cases of `algorithm-adoption` and `anchor-adoption`: a
/// policy entry at 5 naming `mech`, on a chain with a real grant at 1.
fn adoption(p: &Policy, later_layout: bool) -> Vec<VCase> {
    let (c, bytes, _, _) = with_grant(4);
    let g = c[4].clone();
    let (e, _) = g.set_policy(p, None, A, &[A, B]);
    let st = stored(None, None, Some(5));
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
            (VInput::new(g.xid, bundle(&valid, None)), ex(accept(&valid, None), empty())),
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
    ]
}

fn rival_ignored() -> Vec<VCase> {
    let (g, s1, s2) = siblings();
    let (_, st1) = g.delegate(grant(1), A, &[A, B]);
    let g1 = g.clone().then((s1.clone(), st1));
    let chain = |rival: Settled| bundle_of(settled(&g1), vec![rival], None);
    let (past, _) = g1.delegate(grant(2), A, &[A, B]);
    let other = three_owners(1);
    let (stranger_parent, _) = other.delegate(grant(1), A, &[A]);
    vec![
        VCase::one(
            "a rival whose receipt is by another key",
            VInput::new(g.xid, chain(settle_entry(&g.xid, &s2, 1, Rcpt::witness(STRANGER, 1)))),
            ex(accept(&g1, None), empty()),
        ),
        VCase::one(
            "a rival past the end of the chain",
            VInput::new(g.xid, chain(settle_entry(&g.xid, &past, 2, Rcpt::witness(WITNESS, 2)))),
            ex(accept(&g1, None), empty()),
        )
        .note("A rival competes with an entry of the chain at its sequence. One after the last entry competes with none (gap 18)."),
        VCase::one(
            "a rival whose parent is not in the chain",
            VInput::new(g.xid, chain(settle_entry(&g.xid, &stranger_parent, 1, Rcpt::witness(WITNESS, 1)))),
            ex(accept(&g1, None), empty()),
        ),
        VCase::one(
            "a rival that is not a signed entry",
            VInput::new(g.xid, chain(Settled { op: vec![0x01], keys: vec![key(A)], by: By::Witness, time: 1, receipt: [0; 64] })),
            ex(accept(&g1, None), empty()),
        ),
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
    // The witness's clock read 1 when it settled each entry.
    let entries: Vec<Settled> = g2
        .entries
        .iter()
        .enumerate()
        .map(|(i, p)| settle(&g2.xid, p, i as u64, Rcpt::witness(WITNESS, i as u64).at(1)))
        .collect();
    let b = bundle_of(entries, vec![], None);
    let digests = [g.state.digest(), s1.digest(), s2.digest()];
    let at = |name: &str, now: u64| {
        let mut c = VCase::one(
            name,
            VInput::new(g2.xid, b.clone()).now(now),
            ex(accept(&g2, None), empty()),
        );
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
