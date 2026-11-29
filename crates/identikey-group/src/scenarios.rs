//! The stage-1 slots of §17 as functions.
//!
//! Each slot function builds its cases from fixed seeds and returns them with
//! the expected result. The crate's tests call them, and the stage-2 vector
//! generator calls the same functions to write vector files. [`all`] lists
//! every slot; [`run`] replays one case and compares it with its expectation.
//!
//! Expected states are computed here by a separate, plain model of §6 (the
//! `model_*` functions), not by the verifier's own transition code, so an
//! accepted case checks the verifier against a second reading.
//!
//! Compiled only with the `scenarios` feature. Inputs here are fixed, so the
//! panic and arithmetic lints that guard the verifier are relaxed.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use dcbor::{Map, CBOR};
use ed25519_dalek::{SigningKey, VerifyingKey};
use sha2::{Digest, Sha512};

use crate::{
    body::{FoundBody, GrantBody, Member, Policy, PolicyBody, RosterBody, Rule, Rules, Threshold},
    build::{self, Content, SignedEntry, Signer},
    check::{replay, Presented},
    entry,
    key::Key,
    reason::{Reason, Unreadable},
    state::State,
};

// ---------------------------------------------------------------------------
// Fixed inputs
// ---------------------------------------------------------------------------

/// `exp` on every entry after the founding one.
pub const EXP: u64 = 1_900_000_000;
pub const OWNER: &str = "owner";
pub const ADMIN: &str = "admin";
pub const MEMBER: &str = "member";

/// Seeds. A member numbered `n` has XID `[n; 32]` and, unless a case says
/// otherwise, one key from seed `[n; 32]`.
pub const A: u8 = 1;
pub const B: u8 = 2;
pub const C: u8 = 3;
pub const D: u8 = 4;
pub const E: u8 = 5;
pub const X: u8 = 10;
pub const M: u8 = 12;
pub const STRANGER: u8 = 99;
/// Extra key seeds for members with more than one key.
pub const A2: u8 = 101;
pub const X2: u8 = 110;
pub const WITNESS: u8 = 200;
pub const EXIT: u8 = 201;
pub const WITNESS2: u8 = 202;
pub const EXIT2: u8 = 203;
pub const WITNESS3: u8 = 204;

/// The founding salt every case uses unless it needs a rival founding.
pub const SALT: [u8; 16] = [0x5a; 16];

pub fn signer(seed: u8) -> Signer { Signer::from_seed(&[seed; 32]) }

pub fn key(seed: u8) -> Key { signer(seed).key() }

pub fn xid(n: u8) -> [u8; 32] { [n; 32] }

/// A grant digest, distinct per `n`.
pub fn grant(n: u8) -> [u8; 32] {
    let mut g = [0xee; 32];
    g[31] = n;
    g
}

/// Member `n` with its one default key.
pub fn member(n: u8, roles: &[&str]) -> Member { member_with(n, &[n], roles) }

/// Member `n` with keys from the given seeds. Keys and roles sorted.
pub fn member_with(n: u8, seeds: &[u8], roles: &[&str]) -> Member {
    let mut keys: Vec<Key> = seeds.iter().map(|s| key(*s)).collect();
    keys.sort();
    let mut roles: Vec<String> = roles.iter().map(|r| (*r).to_owned()).collect();
    roles.sort();
    Member { xid: xid(n), keys, roles }
}

pub fn num(k: u64, role: &str) -> Rule { Rule::new(Threshold::Number(k), role) }
pub fn majority(role: &str) -> Rule { Rule::new(Threshold::Majority, role) }
pub fn all_of(role: &str) -> Rule { Rule::new(Threshold::All, role) }

pub fn rules(roster: Rule, policy: Rule, delegate: Option<Rule>, revoke: Option<Rule>) -> Rules {
    Rules { roster, policy, delegate, revoke }
}

/// A v1 policy with the fixed witness and exit keys.
pub fn policy(rules: Rules) -> Policy { Policy::v1(rules, key(WITNESS), Some(key(EXIT))) }

/// Every rule `k of owner`.
pub fn owners_policy(k: u64) -> Policy {
    policy(rules(num(k, OWNER), num(k, OWNER), Some(num(k, OWNER)), Some(num(k, OWNER))))
}

/// The weak identity point (§2.1).
pub const IDENTITY_POINT: [u8; 32] = {
    let mut k = [0u8; 32];
    k[0] = 1;
    k
};
/// Thirty-two `0x02` bytes, which do not decode to a point.
pub const NOT_A_POINT: [u8; 32] = [2u8; 32];
/// The field prime plus three, little-endian: decodes to `y = 3`, not
/// canonical.
pub const PRIME_PLUS_THREE: [u8; 32] = {
    let mut k = [0xffu8; 32];
    k[0] = 0xf0;
    k[31] = 0x7f;
    k
};

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------

/// One entry as a transport presents it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Presentation {
    pub signed: Vec<u8>,
    pub keys: Vec<Key>,
}

impl Presentation {
    pub fn of(signed: &SignedEntry) -> Presentation {
        Presentation { signed: signed.to_bytes(), keys: signed.keys() }
    }
}

/// What replaying a case gives.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expect {
    /// Every entry applies; the state after the last one.
    Accepted { state: State },
    /// The entry at `seq` is rejected for `reason`.
    Rejected { seq: u64, reason: Reason },
    /// The entry at `seq` is unreadable and passes §15 checks 1 to 3.
    /// Whether it is established needs a receipt (stage 2). `state` is the
    /// state before it, from the model.
    Unreadable { seq: u64, reason: Unreadable, state: State },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case {
    pub slot: &'static str,
    pub name: String,
    pub xid: [u8; 32],
    pub entries: Vec<Presentation>,
    /// The witness key admissible for each entry (§9), from the model: the
    /// witness the founding entry names, then the witness of the state
    /// before each later entry. The stage-2 vectors settle with it.
    pub witness: Vec<Key>,
    pub expect: Expect,
}

impl Case {
    pub fn presented(&self) -> Vec<Presented<'_>> {
        self.entries.iter().map(|p| Presented { signed: &p.signed, keys: &p.keys }).collect()
    }
}

/// Replay a case and compare with its expectation.
pub fn run(case: &Case) -> Result<(), String> {
    let got = replay(&case.xid, &case.presented());
    let fail = |what: String| Err(format!("{} / {}: {}", case.slot, case.name, what));
    match (&case.expect, got) {
        (Expect::Accepted { state }, Ok(r)) => {
            if r.unreadable.is_some() {
                return fail("stopped at an unreadable entry".into());
            }
            if r.steps.len() != case.entries.len() {
                return fail(format!(
                    "{} of {} entries applied",
                    r.steps.len(),
                    case.entries.len()
                ));
            }
            match r.state() {
                Some(s) if s == state => Ok(()),
                other => fail(format!("state {other:?}, expected {state:?}")),
            }
        }
        (Expect::Rejected { seq, reason }, Err(e)) if e.seq == *seq && e.reason == *reason => {
            Ok(())
        }
        (Expect::Unreadable { seq, reason, .. }, Ok(r))
            if r.unreadable.as_ref().is_some_and(|u| u.seq == *seq && u.reason == *reason) =>
        {
            Ok(())
        }
        (expect, got) => fail(format!("expected {expect:?}, got {got:?}")),
    }
}

// ---------------------------------------------------------------------------
// The model of §6 used for expected states
// ---------------------------------------------------------------------------

pub fn model_found(roster: &[Member], policy: &Policy) -> State {
    State { seq: 0, roster: roster.to_vec(), policy: policy.clone(), grants: vec![] }
}

pub fn model_roster(prior: &State, set: &[Member], drop: &[[u8; 32]]) -> State {
    let mut roster: Vec<Member> = prior
        .roster
        .iter()
        .filter(|m| !drop.contains(&m.xid) && !set.iter().any(|s| s.xid == m.xid))
        .cloned()
        .collect();
    roster.extend(set.iter().cloned());
    roster.sort_by_key(|m| m.xid);
    State { seq: prior.seq + 1, roster, policy: prior.policy.clone(), grants: prior.grants.clone() }
}

pub fn model_policy(prior: &State, policy: &Policy, keep: &[[u8; 32]]) -> State {
    State {
        seq: prior.seq + 1,
        roster: prior.roster.clone(),
        policy: policy.clone(),
        grants: keep.to_vec(),
    }
}

pub fn model_grant(prior: &State, g: [u8; 32], add: bool) -> State {
    let mut grants: Vec<[u8; 32]> = prior.grants.iter().copied().filter(|x| *x != g).collect();
    if add {
        grants.push(g);
    }
    grants.sort();
    State { seq: prior.seq + 1, roster: prior.roster.clone(), policy: prior.policy.clone(), grants }
}

// ---------------------------------------------------------------------------
// A chain under construction
// ---------------------------------------------------------------------------

/// Sign a content with each seed in turn.
pub fn sign(content: Content, seeds: &[u8]) -> SignedEntry {
    seeds.iter().fold(SignedEntry::new(content), |s, seed| s.sign(&signer(*seed)))
}

/// A founding entry and the state it gives.
pub fn founding(
    roster: &[Member],
    policy: &Policy,
    salt: [u8; 16],
    actor: u8,
    seeds: &[u8],
) -> (SignedEntry, State) {
    let state = model_found(roster, policy);
    let body = FoundBody {
        v: 1,
        salt,
        roster: roster.to_vec(),
        policy: policy.clone(),
        state: state.digest(),
    };
    (sign(build::found(&body, signer(actor).public(), (1_700_000_000_000, 0)), seeds), state)
}

#[derive(Clone, Debug)]
pub struct Chain {
    pub xid: [u8; 32],
    pub entries: Vec<Presentation>,
    /// The witness admissible for each entry, as in [`Case::witness`].
    pub witness: Vec<Key>,
    pub state: State,
    pub last: [u8; 32],
}

impl Chain {
    /// Found a group: every listed seed signs, `actor` proposes.
    pub fn found(roster: &[Member], policy: &Policy, actor: u8, seeds: &[u8]) -> Chain {
        let (signed, state) = founding(roster, policy, SALT, actor, seeds);
        Chain::start(&signed, state)
    }

    /// Found a group with every key of every member signing.
    pub fn found_all(roster: &[Member], policy: &Policy, actor: u8) -> Chain {
        let (signed, state) = founding_all(roster, policy, actor);
        Chain::start(&signed, state)
    }

    pub fn start(signed: &SignedEntry, state: State) -> Chain {
        Chain {
            xid: signed.content.xid(),
            entries: vec![Presentation::of(signed)],
            witness: vec![state.policy.witness.clone()],
            state,
            last: signed.content.entry_hash(),
        }
    }

    /// The sequence of the next entry.
    pub fn seq(&self) -> u64 { self.state.seq + 1 }

    pub fn hlc(&self) -> (u64, u64) { (1_700_000_000_000 + self.seq(), 0) }

    pub fn roster_body(
        &self,
        set: Option<Vec<Member>>,
        drop: Option<Vec<[u8; 32]>>,
    ) -> (RosterBody, State) {
        let next = model_roster(
            &self.state,
            set.as_deref().unwrap_or(&[]),
            drop.as_deref().unwrap_or(&[]),
        );
        let body = RosterBody {
            group: self.xid,
            seq: self.seq(),
            exp: EXP,
            set,
            drop,
            state: next.digest(),
        };
        (body, next)
    }

    pub fn policy_body(&self, policy: &Policy, keep: Option<Vec<[u8; 32]>>) -> (PolicyBody, State) {
        let next = model_policy(&self.state, policy, keep.as_deref().unwrap_or(&[]));
        let body = PolicyBody {
            group: self.xid,
            seq: self.seq(),
            exp: EXP,
            policy: policy.clone(),
            keep,
            state: next.digest(),
        };
        (body, next)
    }

    pub fn grant_body(&self, g: [u8; 32], add: bool) -> (GrantBody, State) {
        let next = model_grant(&self.state, g, add);
        (
            GrantBody {
                group: self.xid,
                seq: self.seq(),
                exp: EXP,
                grant: g,
                state: next.digest(),
            },
            next,
        )
    }

    pub fn roster(
        &self,
        set: Option<Vec<Member>>,
        drop: Option<Vec<[u8; 32]>>,
        actor: u8,
        seeds: &[u8],
    ) -> (SignedEntry, State) {
        let (body, next) = self.roster_body(set, drop);
        (sign(build::roster(&body, signer(actor).public(), self.last, self.hlc()), seeds), next)
    }

    pub fn set_policy(
        &self,
        policy: &Policy,
        keep: Option<Vec<[u8; 32]>>,
        actor: u8,
        seeds: &[u8],
    ) -> (SignedEntry, State) {
        let (body, next) = self.policy_body(policy, keep);
        (sign(build::policy(&body, signer(actor).public(), self.last, self.hlc()), seeds), next)
    }

    pub fn delegate(&self, g: [u8; 32], actor: u8, seeds: &[u8]) -> (SignedEntry, State) {
        let (body, next) = self.grant_body(g, true);
        (sign(build::delegate(&body, signer(actor).public(), self.last, self.hlc()), seeds), next)
    }

    pub fn revoke(&self, g: [u8; 32], actor: u8, seeds: &[u8]) -> (SignedEntry, State) {
        let (body, next) = self.grant_body(g, false);
        (sign(build::revoke(&body, signer(actor).public(), self.last, self.hlc()), seeds), next)
    }

    /// A content of any kind and body after the last entry.
    pub fn content(&self, kind: &str, body: Vec<u8>, actor: u8) -> Content {
        Content {
            kind: kind.to_owned(),
            body,
            actor: signer(actor).public(),
            parents: vec![self.last],
            hlc: self.hlc(),
        }
    }

    /// Append an entry that applies, with the state it gives.
    pub fn then(mut self, (signed, state): (SignedEntry, State)) -> Chain {
        self.entries.push(Presentation::of(&signed));
        self.witness.push(self.state.policy.witness.clone());
        self.last = signed.content.entry_hash();
        self.state = state;
        self
    }

    pub fn accepted(&self, slot: &'static str, name: &str) -> Case {
        self.case(slot, name, Expect::Accepted { state: self.state.clone() })
    }

    /// The chain plus one more presented entry, expected to be rejected.
    pub fn rejected(
        &self,
        slot: &'static str,
        name: &str,
        p: Presentation,
        reason: Reason,
    ) -> Case {
        let mut c = self.case(slot, name, Expect::Rejected { seq: self.seq(), reason });
        c.entries.push(p);
        c.witness.push(self.state.policy.witness.clone());
        c
    }

    /// The chain plus one more presented entry, expected to be unreadable.
    pub fn unreadable(
        &self,
        slot: &'static str,
        name: &str,
        p: Presentation,
        reason: Unreadable,
    ) -> Case {
        let mut c = self.case(
            slot,
            name,
            Expect::Unreadable { seq: self.seq(), reason, state: self.state.clone() },
        );
        c.entries.push(p);
        c.witness.push(self.state.policy.witness.clone());
        c
    }

    fn case(&self, slot: &'static str, name: &str, expect: Expect) -> Case {
        Case {
            slot,
            name: name.to_owned(),
            xid: self.xid,
            entries: self.entries.clone(),
            witness: self.witness.clone(),
            expect,
        }
    }
}

/// A founding entry signed by every key of every member, proposed by `actor`.
pub fn founding_all(roster: &[Member], policy: &Policy, actor: u8) -> (SignedEntry, State) {
    let (signed, state) = founding(roster, policy, SALT, actor, &[]);
    let signed = roster.iter().flat_map(|m| m.keys.iter()).fold(signed, |s, k| {
        let seed = seed_of(k);
        s.sign(&signer(seed))
    });
    (signed, state)
}

/// The seed of a key made by [`key`]. Searches the seed space.
pub fn seed_of(k: &Key) -> u8 { try_seed_of(k).expect("a key from a one-byte seed") }

/// The seed of a key made by [`key`], if it is one. The 256 keys are derived
/// once.
pub fn try_seed_of(k: &Key) -> Option<u8> {
    static KEYS: std::sync::OnceLock<Vec<Key>> = std::sync::OnceLock::new();
    let keys = KEYS.get_or_init(|| (0u8..=255).map(key).collect());
    keys.iter().position(|x| x == k).map(|i| i as u8)
}

/// A founding case: one entry, its own XID.
pub fn founding_case(slot: &'static str, name: &str, signed: &SignedEntry, expect: Expect) -> Case {
    Case {
        slot,
        name: name.to_owned(),
        xid: signed.content.xid(),
        entries: vec![Presentation::of(signed)],
        witness: vec![founding_witness(&signed.content)],
        expect,
    }
}

/// The witness key a founding content names, read from its raw body; the
/// fixed witness when the body does not name a 32-byte one.
pub fn founding_witness(content: &Content) -> Key {
    CBOR::try_from_data(&content.body)
        .ok()
        .and_then(|b| b.as_map().and_then(|m| m.get::<&str, CBOR>("policy")))
        .and_then(|p| p.as_map().and_then(|m| m.get::<&str, CBOR>("witness")))
        .and_then(|w| w.as_map().and_then(|m| m.get::<&str, CBOR>("key")))
        .and_then(|k| k.as_byte_string().and_then(|b| <[u8; 32]>::try_from(b).ok()))
        .map_or_else(|| key(WITNESS), Key::Ed25519)
}

// ---------------------------------------------------------------------------
// Raw CBOR, for entries the builders do not write
// ---------------------------------------------------------------------------

pub fn cbor_of(bytes: &[u8]) -> CBOR { CBOR::try_from_data(bytes).expect("dCBOR") }

/// A copy of a map with `key` set to `value`, or removed when `None`.
pub fn with_field(map: &CBOR, key: &str, value: Option<CBOR>) -> CBOR {
    let mut out = Map::new();
    for (k, v) in map.as_map().expect("a map").iter() {
        if k.as_text() != Some(key) {
            out.insert(k.clone(), v.clone());
        }
    }
    if let Some(v) = value {
        out.insert(key, v);
    }
    CBOR::from(out)
}

/// A member map with raw key values.
pub fn member_raw(n: u8, keys: Vec<CBOR>, roles: &[&str]) -> CBOR {
    let mut m = Map::new();
    m.insert("xid", CBOR::to_byte_string(xid(n)));
    m.insert("keys", keys);
    m.insert("roles", roles.iter().map(|r| CBOR::from(*r)).collect::<Vec<_>>());
    CBOR::from(m)
}

/// `{3: 201(40020([2, sig]))}`.
pub fn signature_assertion(sig: &[u8; 64]) -> CBOR {
    let mut m = Map::new();
    m.insert(
        3u64,
        CBOR::to_tagged_value(
            201u64,
            CBOR::to_tagged_value(40020u64, vec![CBOR::from(2u64), CBOR::to_byte_string(sig)]),
        ),
    );
    CBOR::from(m)
}

/// `200([subject, assertions...])`.
pub fn envelope(subject: CBOR, assertions: Vec<CBOR>) -> Vec<u8> {
    let mut items = vec![subject];
    items.extend(assertions);
    CBOR::to_tagged_value(200u64, items).to_cbor_data()
}

/// `200(201(core))`: the wrapped content.
pub fn wrapped(content: &Content) -> CBOR {
    CBOR::to_tagged_value(200u64, CBOR::to_tagged_value(201u64, cbor_of(&content.core_map())))
}

/// A second valid signature by `seed` over `message`, different from the
/// deterministic one: the same scalar with another nonce prefix.
pub fn second_signature(seed: u8, message: &[u8]) -> [u8; 64] {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let mut expanded: [u8; 64] = Sha512::digest([seed; 32]).into();
    expanded[32] ^= 0xff;
    let esk = ed25519_dalek::hazmat::ExpandedSecretKey::from_bytes(&expanded);
    let vk: VerifyingKey = sk.verifying_key();
    ed25519_dalek::hazmat::raw_sign::<Sha512>(&esk, message, &vk).to_bytes()
}

// ---------------------------------------------------------------------------
// Groups used by several slots
// ---------------------------------------------------------------------------

/// Owners A, B, C; every rule `k of owner`; founded by all three.
pub fn three_owners(k: u64) -> Chain {
    let roster = [member(A, &[OWNER]), member(B, &[OWNER]), member(C, &[OWNER])];
    Chain::found(&roster, &owners_policy(k), A, &[A, B, C])
}

/// Owners A, B, C and admin X; `roster: 1 of admin`, `policy` and
/// `delegate` `2 of owner`.
pub fn admin_and_owners() -> Chain {
    let roster =
        [member(A, &[OWNER]), member(B, &[OWNER]), member(C, &[OWNER]), member(X, &[ADMIN])];
    let p = policy(rules(num(1, ADMIN), num(2, OWNER), Some(num(2, OWNER)), None));
    Chain::found(&roster, &p, A, &[A, B, C, X])
}

// ---------------------------------------------------------------------------
// Slots
// ---------------------------------------------------------------------------

/// Every stage-1 slot, in the order of the §17 table.
pub fn all() -> Vec<Case> {
    [
        found_xid(),
        sign_digest(),
        signed_entry_bytes(),
        co_signers(),
        signature_unattributable(),
        signature_same_key_twice(),
        key_weak(),
        key_non_canonical(),
        signature_ml_dsa(),
        key_tagged_form(),
        key_default_bytes(),
        algorithm_adoption(),
        entry_elided(),
        entry_shape(),
        kind_found(),
        kind_roster(),
        kind_policy(),
        kind_delegate(),
        kind_revoke(),
        quorum_number(),
        quorum_majority(),
        quorum_all(),
        quorum_rule_absent(),
        found_quorum(),
        policy_root(),
        role_key_guard(),
        lockout_guard(),
        rule_limit_48(),
        acceptance_present(),
        acceptance_missing(),
        added_key_never_approves(),
        policy_makes_role_governing(),
        state_digest_mismatch(),
        reducer_rejections(),
        mechanism_unknown(),
        threshold_form_unknown(),
        unreadable_established(),
        unreadable_not_established(),
        unreadable_policy(),
        anchor_adoption(),
        limits(),
        replay_no_clock(),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// `found-xid`: the founding entry and its XID. A rival founding entry is a
/// different XID. Byte values are checked by the test.
pub fn found_xid() -> Vec<Case> {
    let s = "found-xid";
    let roster = [member(A, &[OWNER])];
    let (signed, state) = founding(&roster, &owners_policy(1), SALT, A, &[A]);
    let (rival, _) = founding(&roster, &owners_policy(1), [0xa5; 16], A, &[A]);
    let mut rival_case = founding_case(
        s,
        "rival founding under the first XID",
        &rival,
        Expect::Rejected { seq: 0, reason: Reason::XidMismatch },
    );
    rival_case.xid = signed.content.xid();
    vec![founding_case(s, "founding entry", &signed, Expect::Accepted { state }), rival_case]
}

/// `sign-digest`: a signature over `sign_digest` verifies; one over
/// `entry_hash` is rejected.
pub fn sign_digest() -> Vec<Case> {
    let s = "sign-digest";
    let g = three_owners(2);
    let ok = g.clone().then(g.delegate(grant(1), A, &[A, B]));
    let (good, _) = g.delegate(grant(1), A, &[A]);
    let over_hash = signer(B).sign(&good.content.entry_hash());
    let bad = good.with_signature(over_hash, key(B));
    vec![
        ok.accepted(s, "signature over sign_digest"),
        g.rejected(
            s,
            "signature over entry_hash",
            Presentation::of(&bad),
            Reason::SignatureInvalid,
        ),
    ]
}

/// `signed-entry-bytes`: three signers; wire order is assertion-digest
/// order. Bytes in another order, and a repeated assertion, are rejected.
pub fn signed_entry_bytes() -> Vec<Case> {
    let s = "signed-entry-bytes";
    let roster = [member(A, &[OWNER]), member(B, &[OWNER]), member(C, &[OWNER])];
    let (signed, state) = founding(&roster, &owners_policy(2), SALT, A, &[A, B, C]);
    let sigs = signed.signatures();
    let mut reversed = sigs.clone();
    reversed.reverse();
    let eb = signed.content.entry_bytes();
    // The keys follow the bytes, so only the order of the assertions is wrong.
    let mut reversed_keys = signed.keys();
    reversed_keys.reverse();
    let wrong_order =
        Presentation { signed: entry::signed_entry_bytes(&eb, &reversed), keys: reversed_keys };
    let repeated = Presentation {
        signed: entry::signed_entry_bytes(&eb, &[sigs[0], sigs[0], sigs[1], sigs[2]]),
        keys: signed.keys(),
    };
    let xid = signed.content.xid();
    let one = |name: &str, p: Presentation, reason| Case {
        slot: s,
        name: name.to_owned(),
        xid,
        entries: vec![p],
        witness: vec![key(WITNESS)],
        expect: Expect::Rejected { seq: 0, reason },
    };
    vec![
        founding_case(s, "three signers", &signed, Expect::Accepted { state }),
        one("assertions out of order", wrong_order, Reason::SignatureOrder),
        one("an assertion repeated", repeated, Reason::SignatureRepeated),
    ]
}

/// `co-signers`: proposer plus two owners, each under its own key. Proposer
/// absent is rejected.
pub fn co_signers() -> Vec<Case> {
    let s = "co-signers";
    let g = three_owners(2);
    let (absent, _) = g.delegate(grant(1), A, &[B, C]);
    vec![
        g.clone().then(g.delegate(grant(1), A, &[A, B, C])).accepted(s, "proposer and two owners"),
        g.rejected(s, "proposer absent", Presentation::of(&absent), Reason::ActorNotSigner),
    ]
}

/// `signature-unattributable`: a stranger's signature on top of a quorum.
pub fn signature_unattributable() -> Vec<Case> {
    let g = three_owners(2);
    let (e, _) = g.delegate(grant(1), A, &[A, B, STRANGER]);
    vec![g.rejected(
        "signature-unattributable",
        "stranger co-signs",
        Presentation::of(&e),
        Reason::SignatureUnattributable,
    )]
}

/// `signature-same-key-twice`: two different valid signatures by one key,
/// and one key supplied for two signatures.
pub fn signature_same_key_twice() -> Vec<Case> {
    let s = "signature-same-key-twice";
    let g = three_owners(2);
    let (e, _) = g.delegate(grant(1), A, &[A, B]);
    let twice = e.clone().with_signature(second_signature(A, &e.content.sign_digest()), key(A));
    let mut wrong_keys = Presentation::of(&e);
    wrong_keys.keys = vec![key(A), key(A)];
    vec![
        g.rejected(s, "two signatures by one key", Presentation::of(&twice), Reason::KeyRepeated),
        g.rejected(s, "one key supplied twice", wrong_keys, Reason::KeyRepeated),
    ]
}

/// A roster entry that puts raw key `k` beside A's key, signed by A and B.
fn roster_with_raw_key(g: &Chain, k: CBOR) -> Presentation {
    let (body, _) = g.roster_body(Some(vec![member(A, &[OWNER])]), None);
    let set = vec![member_raw(A, vec![key(A).to_cbor(), k], &[OWNER])];
    let body = with_field(&body.to_cbor(), "set", Some(CBOR::from(set)));
    Presentation::of(&sign(g.content(entry::KIND_ROSTER, body.to_cbor_data(), A), &[A, B]))
}

/// `key-weak`: an added key that is a small-order point, and one that is not
/// a point.
pub fn key_weak() -> Vec<Case> {
    let s = "key-weak";
    let g = three_owners(2);
    vec![
        g.rejected(
            s,
            "added key of small order",
            roster_with_raw_key(&g, CBOR::to_byte_string(IDENTITY_POINT)),
            Reason::KeyWeak,
        ),
        g.rejected(
            s,
            "added key not a point",
            roster_with_raw_key(&g, CBOR::to_byte_string(NOT_A_POINT)),
            Reason::KeyNotAPoint,
        ),
    ]
}

/// `key-non-canonical`: a witness key written as the field prime plus three,
/// at founding and in a policy change.
pub fn key_non_canonical() -> Vec<Case> {
    let s = "key-non-canonical";
    let roster = [member(A, &[OWNER])];
    let p = Policy::v1(
        rules(num(1, OWNER), num(1, OWNER), None, None),
        Key::Ed25519(PRIME_PLUS_THREE),
        None,
    );
    let (f, _) = founding(&roster, &p, SALT, A, &[A]);
    let g = three_owners(2);
    let mut p2 = owners_policy(2);
    p2.witness = Key::Ed25519(PRIME_PLUS_THREE);
    let (e, _) = g.set_policy(&p2, None, A, &[A, B]);
    vec![
        founding_case(
            s,
            "founding witness key",
            &f,
            Expect::Rejected { seq: 0, reason: Reason::KeyNonCanonical },
        ),
        g.rejected(s, "replacement witness key", Presentation::of(&e), Reason::KeyNonCanonical),
    ]
}

/// `{3: 201(40105([3, h'..']))}`: an ML-DSA-65 signature assertion.
pub fn ml_dsa_assertion() -> CBOR {
    let mut m = Map::new();
    m.insert(
        3u64,
        CBOR::to_tagged_value(
            201u64,
            CBOR::to_tagged_value(
                40105u64,
                vec![CBOR::from(3u64), CBOR::to_byte_string(vec![0x11u8; 3309])],
            ),
        ),
    );
    CBOR::from(m)
}

/// `signature-ml-dsa`: an ML-DSA signature on an entry.
pub fn signature_ml_dsa() -> Vec<Case> {
    let g = three_owners(1);
    let (e, _) = g.delegate(grant(1), A, &[A]);
    let sigs = e.signatures();
    let bytes =
        envelope(wrapped(&e.content), vec![signature_assertion(&sigs[0]), ml_dsa_assertion()]);
    let p = Presentation { signed: bytes, keys: vec![key(A), key(B)] };
    vec![g.rejected("signature-ml-dsa", "ML-DSA signature attached", p, Reason::SignatureAlgorithm)]
}

/// A `p256` key in the tagged form.
pub fn p256_key() -> Key {
    let mut k = vec![0x02u8];
    k.extend_from_slice(&[0x33; 32]);
    Key::Tagged { alg: "p256".into(), key: k }
}

/// `key-tagged-form`: a member key, a witness key, an exit key, and a
/// supplied key in the tagged form; an Ed25519 key as a map; a bare key of
/// 33 bytes.
pub fn key_tagged_form() -> Vec<Case> {
    let s = "key-tagged-form";
    let g = three_owners(2);
    let mut witness = owners_policy(2);
    witness.witness = p256_key();
    let (w, _) = g.set_policy(&witness, None, A, &[A, B]);
    let mut exit = owners_policy(2);
    exit.exit = Some(p256_key());
    let (x, _) = g.set_policy(&exit, None, A, &[A, B]);
    let (d, _) = g.delegate(grant(1), A, &[A, B]);
    let mut supplied = Presentation::of(&d);
    let i = supplied.keys.iter().position(|k| *k == key(B)).unwrap();
    supplied.keys[i] = p256_key();
    let mut ed_map = Map::new();
    ed_map.insert("alg", "ed25519");
    ed_map.insert("key", CBOR::to_byte_string(signer(A2).public()));
    let mut long = signer(A2).public().to_vec();
    long.push(0);
    vec![
        g.rejected(
            s,
            "member key tagged",
            roster_with_raw_key(&g, p256_key().to_cbor()),
            Reason::KeyTaggedForm,
        ),
        g.rejected(s, "witness key tagged", Presentation::of(&w), Reason::KeyTaggedForm),
        g.rejected(s, "exit key tagged", Presentation::of(&x), Reason::KeyTaggedForm),
        g.rejected(s, "supplied key tagged", supplied, Reason::KeyTaggedForm),
        g.rejected(
            s,
            "Ed25519 key as a map",
            roster_with_raw_key(&g, CBOR::from(ed_map)),
            Reason::KeyEd25519Map,
        ),
        g.rejected(
            s,
            "bare key of 33 bytes",
            roster_with_raw_key(&g, CBOR::to_byte_string(long)),
            Reason::KeyLength,
        ),
    ]
}

/// `key-default-bytes`: a roster of default keys. The state bytes are
/// compared with a hand-built encoding by the test.
pub fn key_default_bytes() -> Vec<Case> {
    let roster = [member_with(A, &[A, A2], &[OWNER]), member(B, &[OWNER])];
    let p = policy(rules(num(1, OWNER), num(2, OWNER), None, None));
    vec![Chain::found_all(&roster, &p, A).accepted("key-default-bytes", "default keys")]
}

/// Five entries on three owners, so an adoption lands at sequence 5.
pub fn five_entries() -> Chain {
    let mut g = three_owners(2);
    for n in 1..=4 {
        g = g.clone().then(g.delegate(grant(n), A, &[A, B]));
    }
    g
}

/// `algorithm-adoption`, stage-1 part: a policy entry at sequence 5 naming
/// another `auth` and a tagged witness key is unreadable, not malformed; with
/// a signature in a later layout attached it is rejected. Establishment and
/// storage (a receipt) are stage 2.
pub fn algorithm_adoption() -> Vec<Case> {
    let s = "algorithm-adoption";
    let g = five_entries();
    let mut p = owners_policy(2);
    p.mech.auth = "quorum-v2".into();
    p.witness = p256_key();
    let (e, _) = g.set_policy(&p, None, A, &[A, B]);
    let mut later = e.signatures().iter().map(signature_assertion).collect::<Vec<_>>();
    later.push(ml_dsa_assertion());
    let later = Presentation {
        signed: envelope(wrapped(&e.content), later),
        keys: {
            let mut k = e.keys();
            k.push(p256_key());
            k
        },
    };
    vec![
        g.unreadable(
            s,
            "other auth and tagged witness at 5",
            Presentation::of(&e),
            Unreadable::Mechanism,
        ),
        g.rejected(s, "later-layout signature attached", later, Reason::SignatureAlgorithm),
    ]
}

/// `entry-elided`: a signature assertion elided, and a content assertion
/// elided. Their signatures still verify.
pub fn entry_elided() -> Vec<Case> {
    let s = "entry-elided";
    let g = three_owners(2);
    let (e, _) = g.delegate(grant(1), A, &[A, B]);
    let sigs = e.signatures();
    let elided_sig = envelope(
        wrapped(&e.content),
        vec![
            signature_assertion(&sigs[0]),
            CBOR::to_byte_string(entry::assertion_digest(&sigs[1])),
        ],
    );
    let node = CBOR::to_tagged_value(
        200u64,
        vec![
            CBOR::to_tagged_value(201u64, cbor_of(&e.content.core_map())),
            CBOR::to_byte_string([0x77u8; 32]),
        ],
    );
    let elided_content = envelope(node, sigs.iter().map(signature_assertion).collect());
    vec![
        g.rejected(
            s,
            "signature assertion elided",
            Presentation { signed: elided_sig, keys: e.keys() },
            Reason::EntryElided,
        ),
        g.rejected(
            s,
            "content assertion elided",
            Presentation { signed: elided_content, keys: e.keys() },
            Reason::EntryElided,
        ),
    ]
}

/// `entry-shape`: a timestamp assertion, a second parent, a missing body, a
/// non-canonical encoding, a non-canonical body, and an unsigned entry.
pub fn entry_shape() -> Vec<Case> {
    let s = "entry-shape";
    let g = three_owners(2);
    let (e, _) = g.delegate(grant(1), A, &[A, B]);
    let sigs = e.signatures();
    let keys = e.keys();

    let mut ts = Map::new();
    ts.insert(
        CBOR::to_tagged_value(201u64, "timestamp"),
        CBOR::to_tagged_value(201u64, CBOR::to_tagged_value(1u64, 1_700_000_000u64)),
    );
    let node = CBOR::to_tagged_value(
        200u64,
        vec![CBOR::to_tagged_value(201u64, cbor_of(&e.content.core_map())), CBOR::from(ts)],
    );
    let timestamp = envelope(node, sigs.iter().map(signature_assertion).collect());

    let mut two = e.content.clone();
    two.parents.push([0x10; 32]);
    let two = sign(two, &[A, B]);

    let core = with_field(&cbor_of(&e.content.core_map()), "body", None);
    let subject = CBOR::to_tagged_value(200u64, CBOR::to_tagged_value(201u64, core.clone()));
    let digest = entry::sign_digest(&core.to_cbor_data());
    let no_body_sigs: Vec<CBOR> = {
        let mut v = [signer(A).sign(&digest), signer(B).sign(&digest)];
        v.sort_by_key(entry::assertion_digest);
        v.iter().map(signature_assertion).collect()
    };
    let no_body = envelope(subject, no_body_sigs);

    // The outer array header `83` written as `98 03`.
    let good = e.to_bytes();
    let mut non_canonical = vec![0xd8, 0xc8, 0x98, 0x03];
    non_canonical.extend_from_slice(&good[3..]);

    let mut nc_body = e.content.clone();
    nc_body.body = vec![0x18, 0x01];
    let nc_body = sign(nc_body, &[A, B]);

    // A bundle carries at least one key per entry (§13), so one is supplied.
    let unsigned = Presentation { signed: e.content.entry_bytes(), keys: vec![key(A)] };
    vec![
        g.rejected(
            s,
            "timestamp assertion",
            Presentation { signed: timestamp, keys: keys.clone() },
            Reason::EntryAssertion,
        ),
        g.rejected(s, "second parent", Presentation::of(&two), Reason::EntryParents),
        g.rejected(
            s,
            "missing body",
            Presentation { signed: no_body, keys: keys.clone() },
            Reason::EntryCore,
        ),
        g.rejected(
            s,
            "non-canonical encoding",
            Presentation { signed: non_canonical, keys },
            Reason::EntryEncoding,
        ),
        g.rejected(s, "non-canonical body", Presentation::of(&nc_body), Reason::BodyEncoding),
        g.rejected(s, "unsigned", unsigned, Reason::EntryUnsigned),
    ]
}

/// `kind-found`: accepted, with `State.grants` empty.
pub fn kind_found() -> Vec<Case> {
    let mut c = three_owners(2).accepted("kind-found", "founding accepted");
    if let Expect::Accepted { state } = &mut c.expect {
        // Written out, not taken from the model.
        *state = State {
            seq: 0,
            roster: vec![member(A, &[OWNER]), member(B, &[OWNER]), member(C, &[OWNER])],
            policy: owners_policy(2),
            grants: vec![],
        };
    }
    vec![c]
}

/// `kind-roster`: add, change, and drop.
pub fn kind_roster() -> Vec<Case> {
    let s = "kind-roster";
    let g = three_owners(2);
    let g1 = g.clone().then(g.roster(Some(vec![member(D, &[OWNER])]), None, A, &[A, B, D]));
    let g2 =
        g1.clone().then(g1.roster(Some(vec![member(C, &[ADMIN, OWNER])]), None, A, &[A, B, C]));
    let g3 = g2.clone().then(g2.roster(None, Some(vec![xid(D)]), A, &[A, B]));
    vec![
        g1.accepted(s, "add"),
        g2.accepted(s, "add then change"),
        g3.accepted(s, "add, change, drop"),
    ]
}

/// `kind-policy`: rules, witness, and exit key replaced.
pub fn kind_policy() -> Vec<Case> {
    let g = three_owners(2);
    let p = Policy::v1(
        rules(num(1, OWNER), majority(OWNER), Some(num(1, OWNER)), None),
        key(WITNESS2),
        Some(key(EXIT2)),
    );
    vec![g
        .clone()
        .then(g.set_policy(&p, None, A, &[A, B]))
        .accepted("kind-policy", "rules, witness, exit replaced")]
}

/// `kind-delegate`: a digest becomes standing.
pub fn kind_delegate() -> Vec<Case> {
    let g = three_owners(2);
    vec![g.clone().then(g.delegate(grant(1), A, &[A, B])).accepted("kind-delegate", "delegate")]
}

/// `kind-revoke`: a digest stops standing; the last one leaves `[]`.
pub fn kind_revoke() -> Vec<Case> {
    let s = "kind-revoke";
    let g = three_owners(2);
    let g = g.clone().then(g.delegate(grant(1), A, &[A, B]));
    let g = g.clone().then(g.delegate(grant(2), A, &[A, B]));
    let g1 = g.clone().then(g.revoke(grant(1), A, &[A, B]));
    let g2 = g1.clone().then(g1.revoke(grant(2), A, &[A, B]));
    assert!(g2.state.grants.is_empty());
    vec![g1.accepted(s, "one of two revoked"), g2.accepted(s, "last revoked leaves []")]
}

/// `quorum-number`: 2 of 3 accepted; one owner and a non-owner not
/// approved; two keys of one member count once.
pub fn quorum_number() -> Vec<Case> {
    let s = "quorum-number";
    let g = three_owners(2);
    let roster = [
        member_with(A, &[A, A2], &[OWNER]),
        member(B, &[OWNER]),
        member(C, &[OWNER]),
        member(M, &[MEMBER]),
    ];
    let h = Chain::found_all(&roster, &owners_policy(2), A);
    let (non_owner, _) = h.delegate(grant(1), A, &[A, M]);
    let (two_keys, _) = h.delegate(grant(1), A, &[A, A2]);
    vec![
        g.clone().then(g.delegate(grant(1), A, &[A, B])).accepted(s, "2 of 3"),
        h.rejected(s, "owner and non-owner", Presentation::of(&non_owner), Reason::RuleNotMet),
        h.rejected(s, "two keys of one member", Presentation::of(&two_keys), Reason::RuleNotMet),
    ]
}

fn owners(ns: &[u8], p: &Policy) -> Chain {
    let roster: Vec<Member> = ns.iter().map(|n| member(*n, &[OWNER])).collect();
    Chain::found(&roster, p, ns[0], ns)
}

/// `quorum-majority`: 2 of 5 not approved, 3 of 5 approved.
pub fn quorum_majority() -> Vec<Case> {
    let s = "quorum-majority";
    let p = policy(rules(majority(OWNER), majority(OWNER), Some(majority(OWNER)), None));
    let g = owners(&[A, B, C, D, E], &p);
    let (two, _) = g.delegate(grant(1), A, &[A, B]);
    vec![
        g.rejected(s, "2 of 5", Presentation::of(&two), Reason::RuleNotMet),
        g.clone().then(g.delegate(grant(1), A, &[A, B, C])).accepted(s, "3 of 5"),
    ]
}

/// `quorum-all`: 3 of 4 not approved.
pub fn quorum_all() -> Vec<Case> {
    let p = policy(rules(all_of(OWNER), all_of(OWNER), Some(all_of(OWNER)), None));
    let g = owners(&[A, B, C, D], &p);
    let (three, _) = g.delegate(grant(1), A, &[A, B, C]);
    vec![g.rejected("quorum-all", "3 of 4", Presentation::of(&three), Reason::RuleNotMet)]
}

/// `quorum-rule-absent`: `group.delegate` with no `delegate` rule, signed by
/// every member.
pub fn quorum_rule_absent() -> Vec<Case> {
    let g = owners(&[A, B, C], &policy(rules(num(2, OWNER), num(2, OWNER), None, None)));
    let (e, _) = g.delegate(grant(1), A, &[A, B, C]);
    vec![g.rejected(
        "quorum-rule-absent",
        "no delegate rule",
        Presentation::of(&e),
        Reason::RuleAbsent,
    )]
}

/// `found-quorum`: one owner `1 of owner` accepted; three owners `2 of
/// owner` all signed accepted; a listed member unsigned rejected; `2 of
/// owner` with one owner rejected by the lockout guard.
pub fn found_quorum() -> Vec<Case> {
    let s = "found-quorum";
    let three = [member(A, &[OWNER]), member(B, &[OWNER]), member(C, &[OWNER])];
    let (unsigned, _) = founding(&three, &owners_policy(2), SALT, A, &[A, B]);
    let (lock, _) = founding(&[member(A, &[OWNER])], &owners_policy(2), SALT, A, &[A]);
    vec![
        Chain::found(&[member(A, &[OWNER])], &owners_policy(1), A, &[A])
            .accepted(s, "one owner, 1 of owner"),
        three_owners(2).accepted(s, "three owners, 2 of owner, all signed"),
        founding_case(
            s,
            "listed member unsigned",
            &unsigned,
            Expect::Rejected { seq: 0, reason: Reason::AcceptanceMemberUnsigned },
        ),
        founding_case(
            s,
            "2 of owner with one owner",
            &lock,
            Expect::Rejected { seq: 0, reason: Reason::LockoutKAboveHolders },
        ),
    ]
}

/// `policy-root`: an admin under `policy: 1 of admin` rewrites a stricter
/// `delegate` rule, then delegates alone; owners lower their own threshold.
pub fn policy_root() -> Vec<Case> {
    let s = "policy-root";
    let roster = [member(A, &[OWNER]), member(B, &[OWNER]), member(X, &[ADMIN])];
    let g = Chain::found(
        &roster,
        &policy(rules(num(1, ADMIN), num(1, ADMIN), Some(num(2, OWNER)), None)),
        X,
        &[A, B, X],
    );
    let g = g.clone().then(g.set_policy(
        &policy(rules(num(1, ADMIN), num(1, ADMIN), Some(num(1, ADMIN)), None)),
        None,
        X,
        &[X],
    ));
    let g = g.clone().then(g.delegate(grant(1), X, &[X]));
    let h = three_owners(2);
    let h = h.clone().then(h.set_policy(&owners_policy(1), None, A, &[A, B]));
    vec![
        g.accepted(s, "admin rewrites delegate, then delegates alone"),
        h.accepted(s, "owners lower their threshold"),
    ]
}

/// `role-key-guard`: an admin mints an owner, drops an owner, re-keys an
/// owner: each rejected. Owners re-key an owner who lost a key: accepted.
pub fn role_key_guard() -> Vec<Case> {
    let s = "role-key-guard";
    let g = admin_and_owners();
    let (mint, _) = g.roster(Some(vec![member(D, &[OWNER])]), None, X, &[X, D]);
    let (drop, _) = g.roster(None, Some(vec![xid(B)]), X, &[X]);
    let (rekey, _) = g.roster(Some(vec![member_with(A, &[X2], &[OWNER])]), None, X, &[X, X2]);
    let (lost, next) =
        g.roster(Some(vec![member_with(A, &[A2], &[OWNER])]), None, X, &[X, B, C, A2]);
    vec![
        g.rejected(s, "admin mints an owner", Presentation::of(&mint), Reason::GuardNotMet),
        g.rejected(s, "admin drops an owner", Presentation::of(&drop), Reason::GuardNotMet),
        g.rejected(s, "admin re-keys an owner", Presentation::of(&rekey), Reason::GuardNotMet),
        g.clone().then((lost, next)).accepted(s, "owners re-key an owner who lost a key"),
    ]
}

/// `lockout-guard`: a role with no holder, `k` of zero, `k` above the
/// holders, a removal that strands a rule.
pub fn lockout_guard() -> Vec<Case> {
    let s = "lockout-guard";
    let g = three_owners(2);
    let with_delegate = |r: Rule| policy(rules(num(2, OWNER), num(2, OWNER), Some(r), None));
    let (none, _) = g.set_policy(&with_delegate(num(1, "treasurer")), None, A, &[A, B]);
    let (zero, _) = g.set_policy(&with_delegate(num(0, OWNER)), None, A, &[A, B]);
    let (above, _) = g.set_policy(&with_delegate(num(4, OWNER)), None, A, &[A, B]);
    let h = owners(&[A, B, C], &policy(rules(num(2, OWNER), num(3, OWNER), None, None)));
    let (strand, _) = h.roster(None, Some(vec![xid(C)]), A, &[A, B, C]);
    vec![
        g.rejected(s, "role with no holder", Presentation::of(&none), Reason::LockoutNoHolder),
        g.rejected(s, "k of zero", Presentation::of(&zero), Reason::LockoutKZero),
        g.rejected(
            s,
            "k above the holders",
            Presentation::of(&above),
            Reason::LockoutKAboveHolders,
        ),
        h.rejected(
            s,
            "removal strands a rule",
            Presentation::of(&strand),
            Reason::LockoutKAboveHolders,
        ),
    ]
}

/// Seeds for numbered members beyond the named ones: 20 and up.
fn many(from: u8, count: u8) -> Vec<u8> { (from..from + count).collect() }

/// `rule-limit-48`: `all` of 49 rejected; the 96th holder of a `majority`
/// role rejected. Each with a passing control. Adding a holder affects the
/// role, so each roster entry is also signed by 48 holders (§8.3).
pub fn rule_limit_48() -> Vec<Case> {
    let s = "rule-limit-48";
    let all_rule = |n: u8| {
        let roster: Vec<Member> = many(20, n).iter().map(|m| member(*m, &[OWNER])).collect();
        founding(
            &roster,
            &policy(rules(num(1, OWNER), all_of(OWNER), None, None)),
            SALT,
            20,
            &many(20, n),
        )
    };
    let (ok48, st48) = all_rule(48);
    let (bad49, _) = all_rule(49);

    // Owner A, and 63 holders of `member` under `delegate: majority`.
    let mut roster = vec![member(A, &[OWNER])];
    roster.extend(many(20, 63).iter().map(|m| member(*m, &[MEMBER])));
    let p = policy(rules(num(1, OWNER), num(1, OWNER), Some(majority(MEMBER)), None));
    let mut g = Chain::found_all(&roster, &p, A);
    for start in [83u8, 99] {
        let set: Vec<Member> = many(start, 16).iter().map(|m| member(*m, &[MEMBER])).collect();
        // The `member` role is affected, so its rule is met too (§8.3).
        let mut seeds = vec![A];
        seeds.extend(many(20, 48));
        seeds.extend(many(start, 16));
        g = g.clone().then(g.roster(Some(set), None, A, &seeds));
    }
    // 95 holders now. A 96th needs 49.
    let mut seeds = vec![A, 115];
    seeds.extend(many(20, 48));
    let (bad96, _) = g.roster(Some(vec![member(115, &[MEMBER])]), None, A, &seeds);
    vec![
        founding_case(s, "all of 48", &ok48, Expect::Accepted { state: st48 }),
        founding_case(
            s,
            "all of 49",
            &bad49,
            Expect::Rejected { seq: 0, reason: Reason::LockoutOver48 },
        ),
        g.accepted(s, "95 holders of a majority role"),
        g.rejected(
            s,
            "96th holder of a majority role",
            Presentation::of(&bad96),
            Reason::LockoutOver48,
        ),
    ]
}

/// `acceptance-present`: a new member and a second key, each signing.
pub fn acceptance_present() -> Vec<Case> {
    let s = "acceptance-present";
    let g = three_owners(2);
    vec![
        g.clone()
            .then(g.roster(Some(vec![member(D, &[OWNER])]), None, A, &[A, B, D]))
            .accepted(s, "new member signs"),
        g.clone()
            .then(g.roster(Some(vec![member_with(A, &[A, A2], &[OWNER])]), None, A, &[A, B, A2]))
            .accepted(s, "second key signs"),
    ]
}

/// `acceptance-missing`: a new member unsigned, an added key unsigned, a
/// promotion unsigned.
pub fn acceptance_missing() -> Vec<Case> {
    let s = "acceptance-missing";
    let g = three_owners(2);
    let (new_member, _) = g.roster(Some(vec![member(D, &[OWNER])]), None, A, &[A, B]);
    let (added_key, _) = g.roster(Some(vec![member_with(A, &[A, A2], &[OWNER])]), None, A, &[A, B]);
    let roster =
        [member(A, &[OWNER]), member(B, &[OWNER]), member(C, &[OWNER]), member(M, &[MEMBER])];
    let h = Chain::found(&roster, &owners_policy(2), A, &[A, B, C, M]);
    let (promotion, _) = h.roster(Some(vec![member(M, &[MEMBER, OWNER])]), None, A, &[A, B]);
    vec![
        g.rejected(
            s,
            "new member unsigned",
            Presentation::of(&new_member),
            Reason::AcceptanceMemberUnsigned,
        ),
        g.rejected(
            s,
            "added key unsigned",
            Presentation::of(&added_key),
            Reason::AcceptanceKeyUnsigned,
        ),
        h.rejected(
            s,
            "promotion unsigned",
            Presentation::of(&promotion),
            Reason::AcceptanceMemberUnsigned,
        ),
    ]
}

/// `added-key-never-approves`: a new owner's signature does not count toward
/// `roster`; key X2 added to owner A's seat does not count as A; a promotion
/// signed with an old key is consent and approval.
pub fn added_key_never_approves() -> Vec<Case> {
    let s = "added-key-never-approves";
    let g = three_owners(2);
    let (new_owner, _) = g.roster(Some(vec![member(D, &[OWNER])]), None, A, &[A, D]);
    let (seat, _) = g.roster(Some(vec![member_with(A, &[A, X2], &[OWNER])]), None, B, &[B, X2]);
    let h = admin_and_owners();
    let promo = h.clone().then(h.roster(Some(vec![member(X, &[ADMIN, "auditor"])]), None, X, &[X]));
    vec![
        g.rejected(s, "new owner does not count", Presentation::of(&new_owner), Reason::RuleNotMet),
        g.rejected(
            s,
            "added key does not count as its member",
            Presentation::of(&seat),
            Reason::RuleNotMet,
        ),
        promo.accepted(s, "promotion signed with an old key"),
    ]
}

/// `policy-makes-role-governing`: a policy change names a role in a rule with
/// no signature from its holders.
pub fn policy_makes_role_governing() -> Vec<Case> {
    let roster =
        [member(A, &[OWNER]), member(B, &[OWNER]), member(C, &[OWNER]), member(M, &[MEMBER])];
    let g = Chain::found(&roster, &owners_policy(2), A, &[A, B, C, M]);
    let p = policy(rules(num(2, OWNER), num(2, OWNER), Some(num(1, MEMBER)), Some(num(2, OWNER))));
    vec![g
        .clone()
        .then(g.set_policy(&p, None, A, &[A, B]))
        .accepted("policy-makes-role-governing", "member role made governing")]
}

/// `state-digest-mismatch`: a wrong `state` with valid signatures. The
/// receipt half is stage 2.
pub fn state_digest_mismatch() -> Vec<Case> {
    let g = three_owners(2);
    let (mut body, _) = g.grant_body(grant(1), true);
    body.state = [0x00; 32];
    let e = sign(build::delegate(&body, signer(A).public(), g.last, g.hlc()), &[A, B]);
    vec![g.rejected(
        "state-digest-mismatch",
        "wrong state",
        Presentation::of(&e),
        Reason::StateDigestMismatch,
    )]
}

/// A roster entry from a raw body, signed by A and B.
fn raw_roster(g: &Chain, body: CBOR) -> Presentation {
    Presentation::of(&sign(g.content(entry::KIND_ROSTER, body.to_cbor_data(), A), &[A, B]))
}

/// `reducer-rejections`: one case per rejection in §6, the roster rules of
/// §7, and one case per shape rule of §5.2.
pub fn reducer_rejections() -> Vec<Case> {
    let s = "reducer-rejections";
    let g = three_owners(2);
    let gd = g.clone().then(g.delegate(grant(1), A, &[A, B]));
    let p = |e: (SignedEntry, State)| Presentation::of(&e.0);
    let mut cases = vec![
        // §6
        g.rejected(
            s,
            "roster with neither set nor drop",
            p(g.roster(None, None, A, &[A, B])),
            Reason::RosterNoChange,
        ),
        g.rejected(
            s,
            "xid in set and drop",
            p(g.roster(Some(vec![member(C, &[ADMIN, OWNER])]), Some(vec![xid(C)]), A, &[A, B, C])),
            Reason::RosterSetAndDrop,
        ),
        g.rejected(
            s,
            "drop names no member",
            p(g.roster(None, Some(vec![xid(D)]), A, &[A, B])),
            Reason::RosterDropAbsent,
        ),
        g.rejected(
            s,
            "set member unchanged",
            p(g.roster(Some(vec![member(C, &[OWNER]), member(D, &[OWNER])]), None, A, &[A, B, D])),
            Reason::RosterSetUnchanged,
        ),
        g.rejected(
            s,
            "key moves between members",
            p(g.roster(
                Some(vec![member_with(B, &[B, C], &[OWNER]), member_with(C, &[A2], &[OWNER])]),
                None,
                A,
                &[A, B, C, A2],
            )),
            Reason::RosterKeyMoved,
        ),
        gd.rejected(
            s,
            "keep not standing",
            p(gd.set_policy(&owners_policy(1), Some(vec![grant(9)]), A, &[A, B])),
            Reason::KeepNotStanding,
        ),
        gd.rejected(
            s,
            "delegate already standing",
            p(gd.delegate(grant(1), A, &[A, B])),
            Reason::DelegateStanding,
        ),
        g.rejected(
            s,
            "revoke not standing",
            p(g.revoke(grant(1), A, &[A, B])),
            Reason::RevokeNotStanding,
        ),
        gd.rejected(
            s,
            "same policy keeping every grant",
            p(gd.set_policy(&owners_policy(2), Some(vec![grant(1)]), A, &[A, B])),
            Reason::NoOp,
        ),
        gd.clone()
            .then(gd.set_policy(&owners_policy(2), None, A, &[A, B]))
            .accepted(s, "same policy keeping fewer grants"),
        // §7
        g.rejected(
            s,
            "new key under two members",
            p(g.roster(
                Some(vec![member_with(D, &[A2], &[OWNER]), member_with(E, &[A2], &[OWNER])]),
                None,
                A,
                &[A, B, A2],
            )),
            Reason::KeyShared,
        ),
        g.rejected(
            s,
            "witness key is a member key",
            p(g.set_policy(
                &Policy::v1(owners_policy(2).rules, key(A), Some(key(EXIT))),
                None,
                A,
                &[A, B],
            )),
            Reason::WitnessIsMemberKey,
        ),
        g.rejected(
            s,
            "exit key is a member key",
            p(g.set_policy(
                &Policy::v1(owners_policy(2).rules, key(WITNESS), Some(key(B))),
                None,
                A,
                &[A, B],
            )),
            Reason::ExitIsMemberKey,
        ),
        g.rejected(
            s,
            "exit key is the witness key",
            p(g.set_policy(
                &Policy::v1(owners_policy(2).rules, key(WITNESS), Some(key(WITNESS))),
                None,
                A,
                &[A, B],
            )),
            Reason::ExitIsWitness,
        ),
    ];

    // §5.2, on raw bodies.
    let (rb, _) = g.roster_body(Some(vec![member(D, &[OWNER])]), None);
    let rb = rb.to_cbor();
    let shape =
        |name: &str, body: CBOR, reason: Reason| g.rejected(s, name, raw_roster(&g, body), reason);
    let d_member = |keys: Vec<CBOR>, roles: &[&str]| CBOR::from(vec![member_raw(D, keys, roles)]);
    let with_int_key = |body: &CBOR| {
        let mut m = body.as_map().expect("a map").clone();
        m.insert(7u64, 1u64);
        CBOR::from(m)
    };
    let non_text_key_only = with_int_key(&rb);
    let non_text_key =
        with_int_key(&with_field(&rb, "group", Some(CBOR::to_byte_string([0x77u8; 32]))));
    let mut unsorted_keys = vec![key(D).to_cbor(), key(A2).to_cbor()];
    if key(D) < key(A2) {
        unsorted_keys.reverse();
    }
    cases.extend([
        shape(
            "unknown top-level key",
            with_field(&rb, "note", Some(CBOR::from("x"))),
            Reason::ShapeUnknownKey,
        ),
        shape(
            "unknown key in a member",
            with_field(
                &rb,
                "set",
                Some(CBOR::from(vec![with_field(
                    &member_raw(D, vec![key(D).to_cbor()], &[OWNER]),
                    "name",
                    Some(CBOR::from("d")),
                )])),
            ),
            Reason::ShapeUnknownKey,
        ),
        shape("missing exp", with_field(&rb, "exp", None), Reason::ShapeMissingKey),
        shape("seq negative", with_field(&rb, "exp", Some(CBOR::from(-1i64))), Reason::ShapeType),
        shape(
            "exp a bignum",
            with_field(
                &rb,
                "exp",
                Some(CBOR::to_tagged_value(2u64, CBOR::to_byte_string([1u8; 9]))),
            ),
            Reason::ShapeType,
        ),
        shape(
            "set unsorted",
            with_field(
                &rb,
                "set",
                Some(CBOR::from(vec![
                    member_raw(E, vec![key(E).to_cbor()], &[OWNER]),
                    member_raw(D, vec![key(D).to_cbor()], &[OWNER]),
                ])),
            ),
            Reason::ShapeUnsorted,
        ),
        shape(
            "set duplicate",
            with_field(
                &rb,
                "set",
                Some(CBOR::from(vec![
                    member_raw(D, vec![key(D).to_cbor()], &[OWNER]),
                    member_raw(D, vec![key(D).to_cbor()], &[OWNER]),
                ])),
            ),
            Reason::ShapeDuplicate,
        ),
        shape(
            "keys unsorted",
            with_field(&rb, "set", Some(d_member(unsorted_keys, &[OWNER]))),
            Reason::ShapeUnsorted,
        ),
        shape(
            "keys duplicate",
            with_field(
                &rb,
                "set",
                Some(d_member(vec![key(D).to_cbor(), key(D).to_cbor()], &[OWNER])),
            ),
            Reason::ShapeDuplicate,
        ),
        shape(
            "roles unsorted",
            with_field(&rb, "set", Some(d_member(vec![key(D).to_cbor()], &[OWNER, ADMIN]))),
            Reason::ShapeUnsorted,
        ),
        shape(
            "set present and empty",
            with_field(&rb, "set", Some(CBOR::from(Vec::<CBOR>::new()))),
            Reason::ShapeEmptyOptional,
        ),
        shape(
            "drop present and empty",
            with_field(&rb, "drop", Some(CBOR::from(Vec::<CBOR>::new()))),
            Reason::ShapeEmptyOptional,
        ),
        shape(
            "drop unsorted",
            with_field(
                &with_field(&rb, "set", None),
                "drop",
                Some(CBOR::from(vec![CBOR::to_byte_string(xid(C)), CBOR::to_byte_string(xid(B))])),
            ),
            Reason::ShapeUnsorted,
        ),
        shape(
            "roles empty",
            with_field(&rb, "set", Some(d_member(vec![key(D).to_cbor()], &[]))),
            Reason::ShapeEmptyRequired,
        ),
        shape(
            "keys empty",
            with_field(&rb, "set", Some(d_member(vec![], &[OWNER]))),
            Reason::ShapeEmptyRequired,
        ),
        shape(
            "group of 31 bytes",
            with_field(&rb, "group", Some(CBOR::to_byte_string([1u8; 31]))),
            Reason::ShapeLength,
        ),
        // §14 step 2 reads `group` and `seq` each on its own.
        shape(
            "group of 31 bytes beside a wrong seq",
            with_field(
                &with_field(&rb, "group", Some(CBOR::to_byte_string([1u8; 31]))),
                "seq",
                Some(CBOR::from(9u64)),
            ),
            Reason::SeqMismatch,
        ),
        shape(
            "another group beside a seq that is text",
            with_field(
                &with_field(&rb, "group", Some(CBOR::to_byte_string([0x77u8; 32]))),
                "seq",
                Some(CBOR::from("1")),
            ),
            Reason::GroupMismatch,
        ),
        shape(
            "another group beside a key that is not text",
            non_text_key.clone(),
            Reason::GroupMismatch,
        ),
        shape(
            "the right group and seq beside a key that is not text",
            non_text_key_only.clone(),
            Reason::ShapeUnknownKey,
        ),
        shape(
            "state of 33 bytes",
            with_field(&rb, "state", Some(CBOR::to_byte_string([1u8; 33]))),
            Reason::ShapeLength,
        ),
        shape(
            "role with a capital",
            with_field(&rb, "set", Some(d_member(vec![key(D).to_cbor()], &["Owner"]))),
            Reason::ShapeRole,
        ),
        shape(
            "role of 33 bytes",
            with_field(
                &rb,
                "set",
                Some(d_member(vec![key(D).to_cbor()], &["a23456789012345678901234567890123"])),
            ),
            Reason::ShapeRole,
        ),
        shape(
            "member not a map",
            with_field(&rb, "set", Some(CBOR::from(vec![CBOR::from(1u64)]))),
            Reason::ShapeType,
        ),
    ]);

    // Policy and grant bodies.
    let (pb, _) = gd.policy_body(&owners_policy(1), Some(vec![grant(1)]));
    let keep_empty = with_field(&pb.to_cbor(), "keep", Some(CBOR::from(Vec::<CBOR>::new())));
    let pe = sign(gd.content(entry::KIND_POLICY, keep_empty.to_cbor_data(), A), &[A, B]);
    cases.push(gd.rejected(
        s,
        "keep present and empty",
        Presentation::of(&pe),
        Reason::ShapeEmptyOptional,
    ));
    let policy_unknown = with_field(
        &pb.to_cbor(),
        "policy",
        Some(with_field(&owners_policy(1).to_cbor(), "extra", Some(CBOR::from(1u64)))),
    );
    let pe = sign(gd.content(entry::KIND_POLICY, policy_unknown.to_cbor_data(), A), &[A, B]);
    cases.push(gd.rejected(
        s,
        "unknown key in a policy",
        Presentation::of(&pe),
        Reason::ShapeUnknownKey,
    ));
    let (gb, _) = g.grant_body(grant(1), true);
    let short = with_field(&gb.to_cbor(), "grant", Some(CBOR::to_byte_string([1u8; 16])));
    let ge = sign(g.content(entry::KIND_DELEGATE, short.to_cbor_data(), A), &[A, B]);
    cases.push(g.rejected(
        s,
        "grant digest of 16 bytes",
        Presentation::of(&ge),
        Reason::ShapeLength,
    ));

    // Founding bodies.
    let roster = [member(A, &[OWNER])];
    let (f, _) = founding(&roster, &owners_policy(1), SALT, A, &[A]);
    let fb = cbor_of(&f.content.body);
    let found_raw = |name: &str, body: CBOR, reason: Reason| {
        let mut c = f.content.clone();
        c.body = body.to_cbor_data();
        founding_case(s, name, &sign(c, &[A]), Expect::Rejected { seq: 0, reason })
    };
    cases.extend([
        found_raw(
            "salt of 15 bytes",
            with_field(&fb, "salt", Some(CBOR::to_byte_string([1u8; 15]))),
            Reason::ShapeLength,
        ),
        found_raw("v of 2", with_field(&fb, "v", Some(CBOR::from(2u64))), Reason::ShapeVersion),
        found_raw(
            "roster empty",
            with_field(&fb, "roster", Some(CBOR::from(Vec::<CBOR>::new()))),
            Reason::ShapeEmptyRequired,
        ),
    ]);
    cases
}

/// `mechanism-unknown`: a founding policy with another `settle` value.
pub fn mechanism_unknown() -> Vec<Case> {
    let mut p = owners_policy(1);
    p.mech.settle = "registry-v1".into();
    let (f, _) = founding(&[member(A, &[OWNER])], &p, SALT, A, &[A]);
    vec![founding_case(
        "mechanism-unknown",
        "founding settle unknown",
        &f,
        Expect::Rejected { seq: 0, reason: Reason::MechanismUnknown },
    )]
}

/// `threshold-form-unknown`: a `k` that is not a number, `majority`, or
/// `all`, in a policy change and at founding.
pub fn threshold_form_unknown() -> Vec<Case> {
    let s = "threshold-form-unknown";
    let g = three_owners(2);
    let (pb, _) = g.policy_body(&owners_policy(1), None);
    let mut rule = Map::new();
    rule.insert("k", "most");
    rule.insert("role", OWNER);
    let rules_cbor =
        with_field(&owners_policy(1).rules.to_cbor(), "delegate", Some(CBOR::from(rule.clone())));
    let policy_cbor = with_field(&owners_policy(1).to_cbor(), "rules", Some(rules_cbor));
    let body = with_field(&pb.to_cbor(), "policy", Some(policy_cbor.clone()));
    let e = sign(g.content(entry::KIND_POLICY, body.to_cbor_data(), A), &[A, B]);
    let (f, _) = founding(&[member(A, &[OWNER])], &owners_policy(1), SALT, A, &[A]);
    let mut fc = f.content.clone();
    fc.body = with_field(&cbor_of(&f.content.body), "policy", Some(policy_cbor)).to_cbor_data();
    let mut neg = Map::new();
    neg.insert("k", -2i64);
    neg.insert("role", OWNER);
    let neg_rules =
        with_field(&owners_policy(1).rules.to_cbor(), "delegate", Some(CBOR::from(neg)));
    let neg_body = with_field(
        &pb.to_cbor(),
        "policy",
        Some(with_field(&owners_policy(1).to_cbor(), "rules", Some(neg_rules))),
    );
    let ne = sign(g.content(entry::KIND_POLICY, neg_body.to_cbor_data(), A), &[A, B]);
    vec![
        g.rejected(s, "k is \"most\"", Presentation::of(&e), Reason::ThresholdForm),
        g.rejected(s, "k is negative", Presentation::of(&ne), Reason::ThresholdForm),
        founding_case(
            s,
            "founding k is \"most\"",
            &sign(fc, &[A]),
            Expect::Rejected { seq: 0, reason: Reason::ThresholdForm },
        ),
    ]
}

/// Three entries, so an unreadable entry lands at sequence 3.
pub fn three_entries() -> Chain {
    let g = three_owners(2);
    let g = g.clone().then(g.delegate(grant(1), A, &[A, B]));
    g.clone().then(g.delegate(grant(2), A, &[A, B]))
}

/// An entry of a kind v1 does not implement, after the last entry.
pub fn unknown_kind(g: &Chain, seeds: &[u8]) -> SignedEntry { unknown_kind_by(g, A, seeds) }

/// An entry of an unknown kind after the last entry of `g`, proposed by
/// `actor` and signed by `seeds`.
pub fn unknown_kind_by(g: &Chain, actor: u8, seeds: &[u8]) -> SignedEntry {
    let mut body = Map::new();
    body.insert("anything", "at all");
    sign(g.content("group.release", CBOR::from(body).to_cbor_data(), actor), seeds)
}

/// `unreadable-established`, stage-1 part: an unknown kind at sequence 3
/// approved under `policy` is unreadable. Settlement, the stored record, and
/// the grant refusal are stage 2.
pub fn unreadable_established() -> Vec<Case> {
    let g = three_entries();
    let e = unknown_kind(&g, &[A, B]);
    vec![g.unreadable(
        "unreadable-established",
        "unknown kind at 3, approved",
        Presentation::of(&e),
        Unreadable::Kind,
    )]
}

/// `unreadable-not-established`, stage-1 part: approvals below the `policy`
/// rule are rejected as evidence, and a valid entry at that sequence is then
/// accepted. A supplied key that is not old does not reject it. The
/// no-receipt case is stage 2.
pub fn unreadable_not_established() -> Vec<Case> {
    let s = "unreadable-not-established";
    let g = three_entries();
    let low = unknown_kind(&g, &[A]);
    let extra = unknown_kind(&g, &[A, B, STRANGER]);
    vec![
        g.rejected(
            s,
            "below the policy rule",
            Presentation::of(&low),
            Reason::UnreadableNotApproved,
        ),
        g.unreadable(
            s,
            "a key that is not old is not counted",
            Presentation::of(&extra),
            Unreadable::Kind,
        ),
        g.clone()
            .then(g.delegate(grant(3), A, &[A, B]))
            .accepted(s, "a valid entry at that sequence"),
    ]
}

/// `unreadable-policy`: an unknown `settle` with an undefined key, and an
/// unknown `visibility`. Unreadable, not malformed.
pub fn unreadable_policy() -> Vec<Case> {
    let s = "unreadable-policy";
    let g = three_owners(2);
    let (pb, _) = g.policy_body(&owners_policy(2), None);
    let mut mech = owners_policy(2).mech;
    mech.settle = "registry-v1".into();
    let mut pol = with_field(&owners_policy(2).to_cbor(), "mech", Some(mech.to_cbor()));
    pol = with_field(&pol, "registry", Some(CBOR::from("somewhere")));
    let body = with_field(
        &with_field(&pb.to_cbor(), "policy", Some(pol)),
        "frozen",
        Some(CBOR::from(true)),
    );
    let settle = sign(g.content(entry::KIND_POLICY, body.to_cbor_data(), A), &[A, B]);
    let mut vis = owners_policy(2);
    vis.visibility = "members".into();
    let (v, _) = g.set_policy(&vis, None, A, &[A, B]);
    vec![
        g.unreadable(
            s,
            "unknown settle and an undefined key",
            Presentation::of(&settle),
            Unreadable::Mechanism,
        ),
        g.unreadable(s, "unknown visibility", Presentation::of(&v), Unreadable::Visibility),
    ]
}

/// `anchor-adoption`, stage-1 part: a policy entry at 5 with another
/// `anchor` value is unreadable.
pub fn anchor_adoption() -> Vec<Case> {
    let g = five_entries();
    let mut p = owners_policy(2);
    p.mech.anchor = "log-v1".into();
    let (e, _) = g.set_policy(&p, None, A, &[A, B]);
    vec![g.unreadable(
        "anchor-adoption",
        "other anchor at 5",
        Presentation::of(&e),
        Unreadable::Mechanism,
    )]
}

/// `limits`: 65 signatures by old keys, 17 added keys, founding rosters of
/// 17, 64 and 65 keys, a member of 9 keys, an entry over 65,536 bytes, and a
/// removed key that still approves.
pub fn limits() -> Vec<Case> {
    let s = "limits";
    // Eight owners of eight keys: 64 keys. Seeds 20.. for member n's keys.
    let keys_of = |i: u8| many(20 + 8 * i, 8);
    let roster: Vec<Member> =
        (0..8u8).map(|i| member_with(30 + i, &keys_of(i), &[OWNER])).collect();
    let p = policy(rules(num(1, OWNER), num(1, OWNER), Some(num(1, OWNER)), None));
    let actor = 20;
    let g64 = Chain::found_all(&roster, &p, actor);
    let g = g64.clone().then(g64.roster(
        Some(vec![member_with(90, &[90], &[OWNER])]),
        None,
        actor,
        &[actor, 90],
    ));
    let all65: Vec<u8> = (20..84).chain([90]).collect();
    let (old65, _) = g.delegate(grant(1), actor, &all65);
    let all64: Vec<u8> = (20..84).collect();

    let set17 = vec![
        member_with(91, &many(150, 8), &[OWNER]),
        member_with(92, &many(160, 8), &[OWNER]),
        member_with(93, &[170], &[OWNER]),
    ];
    let mut seeds17 = vec![actor];
    seeds17.extend(many(150, 8).into_iter().chain(many(160, 8)).chain([170]));
    let (added17, _) = g64.roster(Some(set17), None, actor, &seeds17);

    let found_keys = |n: u8| {
        let r: Vec<Member> = many(20, n).iter().map(|m| member(*m, &[OWNER])).collect();
        founding_all(&r, &p, 20)
    };
    let (f17, s17) = found_keys(17);
    let (f65, _) = found_keys(65);
    let (nine, _) = g64.roster(
        Some(vec![member_with(91, &many(150, 9), &[OWNER])]),
        None,
        actor,
        &[&[actor][..], &many(150, 9)].concat(),
    );

    let mut big = g64.content(
        entry::KIND_DELEGATE,
        CBOR::to_byte_string(vec![0u8; 66_000]).to_cbor_data(),
        actor,
    );
    big.hlc = g64.hlc();
    let big = sign(big, &[actor]);

    let h = owners(&[A, B, C], &policy(rules(num(2, OWNER), num(2, OWNER), None, None)));
    let removed = h.clone().then(h.roster(None, Some(vec![xid(C)]), A, &[A, C]));
    vec![
        g64.accepted(s, "founding roster of 64 keys"),
        founding_case(s, "founding roster of 17 keys", &f17, Expect::Accepted { state: s17 }),
        founding_case(
            s,
            "founding roster of 65 keys",
            &f65,
            Expect::Rejected { seq: 0, reason: Reason::LimitFoundingKeys },
        ),
        g.clone()
            .then(g.delegate(grant(1), actor, &all64))
            .accepted(s, "64 signatures by old keys"),
        g.rejected(
            s,
            "65 signatures by old keys",
            Presentation::of(&old65),
            Reason::LimitOldSignatures,
        ),
        g64.rejected(s, "17 added keys", Presentation::of(&added17), Reason::LimitAddedKeys),
        g64.rejected(s, "a member of 9 keys", Presentation::of(&nine), Reason::LimitMemberKeys),
        g64.rejected(s, "entry over 65,536 bytes", Presentation::of(&big), Reason::EntryTooLarge),
        removed.accepted(s, "a removed key still approves"),
    ]
}

/// `replay-no-clock`: a chain whose every `exp` is long past. Replay takes
/// no time; the test replays it twice and compares every digest.
pub fn replay_no_clock() -> Vec<Case> {
    let g = three_owners(2);
    let (mut b1, s1) = g.grant_body(grant(1), true);
    b1.exp = 1;
    let e1 = sign(build::delegate(&b1, signer(A).public(), g.last, g.hlc()), &[A, B]);
    let g = g.then((e1, s1));
    let (mut b2, s2) = g.grant_body(grant(1), false);
    b2.exp = 1;
    let e2 = sign(build::revoke(&b2, signer(A).public(), g.last, g.hlc()), &[A, B]);
    vec![g.then((e2, s2)).accepted("replay-no-clock", "exp long past")]
}
