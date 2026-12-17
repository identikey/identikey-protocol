//! Checking one signed entry against the state at its predecessor (§14 steps
//! 1 to 7, and §15 checks 1 to 3), and replay (§6) as a function of entries
//! alone.
//!
//! Nothing here reads a clock or a receipt. Step 8 of §14 (the settlement
//! record) and §15 check 4 (the outgoing witness's receipt) belong to the
//! caller.

use std::collections::BTreeSet;

use dcbor::CBOR;

use crate::{
    body::{self, Fault, Member, Rule},
    cbor,
    entry::{self, Entry, Kind},
    key::{self, Key},
    quorum,
    reason::{Reason, Rejected, Unreadable},
    state::{self, State, MAX_MEMBERS},
};

/// Most keys a member holds (§5.4).
pub const MAX_MEMBER_KEYS: usize = 8;
/// Most roles a member holds (§5.4).
pub const MAX_MEMBER_ROLES: usize = 64;
/// Most keys on a founding roster (§5.4).
pub const MAX_FOUNDING_KEYS: usize = 64;
/// Most signatures by old keys on an entry after the founding one (§5.4).
pub const MAX_OLD_SIGNATURES: usize = 64;
/// Most keys an entry after the founding one adds (§5.4).
pub const MAX_ADDED_KEYS: usize = 16;

/// An entry that passed steps 1 to 7 of §14: valid and approved. It is
/// effective only once it also has a settlement record, which is not checked
/// here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Applied {
    pub seq: u64,
    pub kind: Kind,
    /// `exp`, carried and not checked: `None` for the founding entry. Whether
    /// a receipt's time is within it is a settlement question (§8.6, §9).
    pub exp: Option<u64>,
    /// The state after the entry.
    pub state: State,
    pub state_digest: [u8; 32],
    /// The decoded entry: its bytes, `entry_hash`, `sign_digest`, signatures.
    pub entry: Entry,
}

impl Applied {
    pub fn entry_hash(&self) -> &[u8; 32] { &self.entry.entry_hash }
}

/// An unreadable entry (§15) that passed checks 1 to 3: well formed, its one
/// parent is the predecessor, every signature verifies under its supplied key
/// with no key twice, the proposer is an old key and signed, and the old-key
/// signatures meet the prior `policy` rule.
///
/// It is **not** established yet. Check 4 is the caller's: a receipt that
/// verifies under the witness key of the state before the entry
/// (`prior.policy.witness`), over `seq` and `entry.entry_hash`. Until then it
/// is evidence only, and nothing about it is to be stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnreadableEntry {
    pub seq: u64,
    pub reason: Unreadable,
    pub entry: Entry,
}

/// The result of checking an entry after the founding one.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Checked {
    Applied(Applied),
    Unreadable(UnreadableEntry),
}

/// Check the founding entry against the group XID (§14 steps 1 to 7, §8.1).
///
/// `keys` is one key per signature, in wire order (§4.3, §13).
pub fn check_founding(xid: &[u8; 32], signed: &[u8], keys: &[Key]) -> Result<Applied, Rejected> {
    founding(xid, signed, keys).map_err(|reason| Rejected { seq: 0, reason })
}

/// Check an entry after the founding one against the state at its
/// predecessor (§14 steps 1 to 7, or §15 checks 1 to 3 for an unreadable
/// entry).
///
/// `prior` is the state at the predecessor and `prior_entry_hash` its entry
/// hash. `keys` is one key per signature, in wire order.
///
/// This is also the proposal check of §12: an unsettled proposal is its
/// signed entry and its keys, checked against the state at the head (the
/// state and entry hash of an accepted verdict). `Ok` means **approved, not
/// settled**: no receipt is read here, and an approved entry has no effect
/// until it has a settlement record (§9). Use [`verify`](crate::verify())
/// to decide what a log says.
pub fn check_entry(
    xid: &[u8; 32],
    prior: &State,
    prior_entry_hash: &[u8; 32],
    signed: &[u8],
    keys: &[Key],
) -> Result<Checked, Rejected> {
    let Some(seq) = prior.seq.checked_add(1) else {
        return Err(Rejected { seq: u64::MAX, reason: Reason::SeqMismatch });
    };
    successor(xid, prior, prior_entry_hash, seq, signed, keys)
        .map_err(|reason| Rejected { seq, reason })
}

/// Whether a decoded entry is unreadable by §15, and why. This answers the
/// §15 question and nothing else.
///
/// `Some` when the entry's `kind` is one this verifier does not implement
/// ([`Unreadable::Kind`]), or when it is a `group.policy` entry or the
/// founding entry and the body's `policy.mech` or `policy.visibility` is
/// present and not the v1 value ([`Unreadable::Mechanism`],
/// [`Unreadable::Visibility`]). For a policy body it makes exactly the three
/// lookups of §15, in order: `policy` in the body, then `mech` and
/// `visibility` in it, each by its text key, and looks at nothing else.
///
/// `None` means only that the entry is not unreadable. It does not mean the
/// entry is readable or valid: a body that §15 calls malformed (no `policy`,
/// `policy` not a map, `mech` or `visibility` absent) is `None` here and is
/// rejected by the full check. A caller still runs [`check_entry`] or
/// [`check_founding`] afterwards, and those decide every other fault, the
/// §15 checks 1 to 4 of an unreadable entry included.
///
/// This is the classification [`check_entry`] makes before step 2, so a
/// service can decide "unreadable" first, whatever else is wrong with the
/// entry. For a founding entry the answer is the same lookups, but the group
/// standard rejects a founding entry that is unreadable (§15), and
/// [`check_founding`] reports it as [`Reason::MechanismUnknown`].
pub fn why_unreadable(entry: &Entry) -> Option<Unreadable> {
    let kind = match entry.known_kind() {
        None => return Some(Unreadable::Kind),
        Some(kind) => kind,
    };
    if kind != Kind::Policy && kind != Kind::Found {
        return None;
    }
    // Step 1 already required canonical dCBOR; a body that is not is left to
    // the full check, which reports it.
    let body = body_of(entry).ok()?;
    policy_unreadable(&body)
}

/// One entry as presented: its signed bytes and one key per signature, in
/// wire order.
#[derive(Clone, Copy, Debug)]
pub struct Presented<'a> {
    pub signed: &'a [u8],
    pub keys: &'a [Key],
}

/// What replay gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replay {
    /// One per entry applied, from sequence 0, in order.
    pub steps: Vec<Applied>,
    /// The entry replay stopped at, if it met one it cannot read. Entries
    /// after it are not looked at.
    pub unreadable: Option<UnreadableEntry>,
}

impl Replay {
    /// The state after the last applied entry.
    pub fn state(&self) -> Option<&State> { self.steps.last().map(|s| &s.state) }
}

/// Replay a chain from its founding entry (§6). A function of the entries
/// alone: no clock, no receipt, no grant body. Two calls with the same input
/// give the same states and digests.
///
/// Every step it returns is **approved, not settled**: replay reads no
/// receipt, so [`Replay::state`] is not the group's state unless every entry
/// also has a settlement record. Use [`verify`](crate::verify()) for that.
///
/// Replay stops at the first rejected entry and returns that rejection, and
/// stops at the first unreadable entry that passes §15 checks 1 to 3 and
/// returns it in [`Replay::unreadable`]. An empty list gives an empty replay.
pub fn replay(xid: &[u8; 32], entries: &[Presented<'_>]) -> Result<Replay, Rejected> {
    let mut steps: Vec<Applied> = Vec::with_capacity(entries.len());
    for presented in entries {
        let next = match steps.last() {
            None => check_founding(xid, presented.signed, presented.keys)?,
            Some(last) => {
                match check_entry(
                    xid,
                    &last.state,
                    last.entry_hash(),
                    presented.signed,
                    presented.keys,
                )? {
                    Checked::Applied(applied) => applied,
                    Checked::Unreadable(u) => return Ok(Replay { steps, unreadable: Some(u) }),
                }
            }
        };
        steps.push(next);
    }
    Ok(Replay { steps, unreadable: None })
}

// ---------------------------------------------------------------------------

fn founding(xid: &[u8; 32], signed: &[u8], keys: &[Key]) -> Result<Applied, Reason> {
    // Step 1.
    let entry = Entry::decode(signed)?;
    // Kind first (§15).
    match entry.known_kind() {
        Some(Kind::Found) => {}
        Some(_) => return Err(Reason::KindPosition),
        None => return Err(Reason::FoundingUnreadable),
    }
    let body_cbor = body_of(&entry)?;
    // Step 2. The parent count was checked with the bytes.
    if entry::xid(&entry.entry_bytes) != *xid {
        return Err(Reason::XidMismatch);
    }
    // Step 3. An unknown mechanism here is `MechanismUnknown`.
    let body = body::read_found(&body_cbor)?;

    // Step 4.
    member_key_limit(&body.roster)?;
    if body.roster.len() > MAX_MEMBERS {
        return Err(Reason::LimitMembers);
    }
    let added: Vec<Key> = body.roster.iter().flat_map(|m| m.keys.iter().cloned()).collect();
    if added.len() > MAX_FOUNDING_KEYS {
        return Err(Reason::LimitFoundingKeys);
    }
    signatures(&entry, keys, &[], &added, None)?;
    if !added.contains(&Key::Ed25519(entry.actor)) {
        return Err(Reason::ActorNotMember);
    }
    actor_signed(&entry, keys)?;

    // Step 5.
    let next = state::found(body.roster.clone(), body.policy.clone());
    state::roster_rules(&next)?;

    // Step 6 (§8.1). Acceptance first: every key signs. Then the lockout
    // guard, which is what decides the rule once every key has signed.
    quorum::acceptance(None, &next, keys, &added)?;
    quorum::lockout(&next)?;
    let approvers: BTreeSet<[u8; 32]> = next
        .roster
        .iter()
        .filter(|m| m.keys.iter().any(|k| keys.contains(k)))
        .map(|m| m.xid)
        .collect();
    if !quorum::met(&next.policy.rules.policy, &next, &approvers) {
        return Err(Reason::RuleNotMet);
    }

    // Step 7.
    let state_digest = next.digest();
    if state_digest != body.state {
        return Err(Reason::StateDigestMismatch);
    }
    Ok(Applied { seq: 0, kind: Kind::Found, exp: None, state: next, state_digest, entry })
}

/// The typed body of a readable entry after the founding one.
#[allow(clippy::large_enum_variant)]
enum Typed {
    Roster(body::RosterBody),
    Policy(body::PolicyBody),
    Delegate(body::GrantBody),
    Revoke(body::GrantBody),
}

fn successor(
    xid: &[u8; 32],
    prior: &State,
    prior_entry_hash: &[u8; 32],
    seq: u64,
    signed: &[u8],
    keys: &[Key],
) -> Result<Checked, Reason> {
    // Step 1.
    let entry = Entry::decode(signed)?;
    let body_cbor = body_of(&entry)?;

    // Kind first, then `mech` and `visibility` of a policy (§15).
    let kind = match entry.known_kind() {
        None => return unreadable(prior, prior_entry_hash, seq, entry, keys, Unreadable::Kind),
        Some(Kind::Found) => return Err(Reason::KindPosition),
        Some(kind) => kind,
    };
    if kind == Kind::Policy
        && let Some(why) = policy_unreadable(&body_cbor)
    {
        return unreadable(prior, prior_entry_hash, seq, entry, keys, why);
    }

    // Step 2.
    if entry.parent != Some(*prior_entry_hash) {
        return Err(Reason::ParentMismatch);
    }
    let (group, body_seq) = body::peek_group_seq(&body_cbor);
    if group.is_some_and(|g| g != *xid) {
        return Err(Reason::GroupMismatch);
    }
    if body_seq.is_some_and(|s| s != seq) {
        return Err(Reason::SeqMismatch);
    }

    // Step 3.
    let typed = match kind {
        Kind::Roster => Typed::Roster(body::read_roster(&body_cbor)?),
        Kind::Policy => match body::read_policy_body(&body_cbor) {
            Ok(b) => Typed::Policy(b),
            Err(Fault::Reject(r)) => return Err(r),
            // Classified above; a second answer here would be a bug.
            Err(Fault::Unreadable(_)) => return Err(Reason::ShapeType),
        },
        Kind::Delegate => Typed::Delegate(body::read_grant(&body_cbor)?),
        Kind::Revoke => Typed::Revoke(body::read_grant(&body_cbor)?),
        Kind::Found => return Err(Reason::KindPosition),
    };
    let (body_group, body_seq, exp, body_state) = match &typed {
        Typed::Roster(b) => (b.group, b.seq, b.exp, b.state),
        Typed::Policy(b) => (b.group, b.seq, b.exp, b.state),
        Typed::Delegate(b) | Typed::Revoke(b) => (b.group, b.seq, b.exp, b.state),
    };
    if body_group != *xid {
        return Err(Reason::GroupMismatch);
    }
    if body_seq != seq {
        return Err(Reason::SeqMismatch);
    }

    // Step 4. Old keys are the prior roster's; added keys are the keys of
    // `set` members that are not old. That equals "after minus old" whenever
    // the transition succeeds, and needs no transition to compute.
    let old: Vec<Key> = prior.keys().cloned().collect();
    let mut added: Vec<Key> = Vec::new();
    if let Typed::Roster(b) = &typed {
        let set = b.set.as_deref().unwrap_or(&[]);
        member_key_limit(set)?;
        for k in set.iter().flat_map(|m| m.keys.iter()) {
            if !old.contains(k) && !added.contains(k) {
                added.push(k.clone());
            }
        }
    }
    if added.len() > MAX_ADDED_KEYS {
        return Err(Reason::LimitAddedKeys);
    }
    signatures(&entry, keys, &old, &added, Some(MAX_OLD_SIGNATURES))?;
    if !old.contains(&Key::Ed25519(entry.actor)) {
        return Err(Reason::ActorNotMember);
    }
    actor_signed(&entry, keys)?;

    // Step 5.
    let next = match &typed {
        Typed::Roster(b) => state::apply_roster(prior, b)?,
        Typed::Policy(b) => state::apply_policy(prior, b)?,
        Typed::Delegate(b) => state::apply_delegate(prior, b)?,
        Typed::Revoke(b) => state::apply_revoke(prior, b)?,
    };
    state::roster_rules(&next)?;

    // Step 6. Approvals are old keys only, counted per prior member.
    let approvers = approvers(prior, keys);
    let rules = &prior.policy.rules;
    let rule: &Rule = match kind {
        Kind::Roster => &rules.roster,
        Kind::Policy => &rules.policy,
        Kind::Delegate => rules.delegate.as_ref().ok_or(Reason::RuleAbsent)?,
        Kind::Revoke => rules.revoke.as_ref().ok_or(Reason::RuleAbsent)?,
        Kind::Found => return Err(Reason::KindPosition),
    };
    if !quorum::met(rule, prior, &approvers) {
        return Err(Reason::RuleNotMet);
    }
    if kind == Kind::Roster {
        quorum::guard(prior, &next, &approvers)?;
    }
    quorum::lockout(&next)?;
    quorum::acceptance(Some(prior), &next, keys, &added)?;

    // Step 7.
    let state_digest = next.digest();
    if state_digest != body_state {
        return Err(Reason::StateDigestMismatch);
    }
    Ok(Checked::Applied(Applied { seq, kind, exp: Some(exp), state: next, state_digest, entry }))
}

/// §15 checks 1 to 3. Nothing of the body is read.
fn unreadable(
    prior: &State,
    prior_entry_hash: &[u8; 32],
    seq: u64,
    entry: Entry,
    keys: &[Key],
    reason: Unreadable,
) -> Result<Checked, Reason> {
    // Check 1. Well formed was step 1; the parent count was checked with it.
    if entry.parent != Some(*prior_entry_hash) {
        return Err(Reason::ParentMismatch);
    }
    // Check 2. A supplied key that is not old is not counted and not refused.
    // The cheap parts come first, then the actor's own signature, and only
    // then every other signature (review F3): a party without the
    // proposer's key is stopped after one verification.
    if keys.len() != entry.signatures.len() {
        return Err(Reason::SignatureKeyCount);
    }
    no_key_twice(keys)?;
    let actor = Key::Ed25519(entry.actor);
    if prior.member_of(&actor).is_none() {
        return Err(Reason::ActorNotMember);
    }
    actor_signed(&entry, keys)?;
    let mut verifying = Vec::with_capacity(keys.len());
    for k in keys {
        verifying.push(k.v1()?);
    }
    let pairs = || verifying.iter().zip(keys).zip(&entry.signatures);
    for ((vk, _), sig) in pairs().filter(|((_, k), _)| **k == actor) {
        if !key::verify_strict(vk, &entry.sign_digest, sig) {
            return Err(Reason::SignatureInvalid);
        }
    }
    for ((vk, _), sig) in pairs().filter(|((_, k), _)| **k != actor) {
        if !key::verify_strict(vk, &entry.sign_digest, sig) {
            return Err(Reason::SignatureInvalid);
        }
    }
    // Check 3.
    if !quorum::met(&prior.policy.rules.policy, prior, &approvers(prior, keys)) {
        return Err(Reason::UnreadableNotApproved);
    }
    Ok(Checked::Unreadable(UnreadableEntry { seq, reason, entry }))
}

/// The body as CBOR. Step 1 already required it to be canonical dCBOR.
fn body_of(entry: &Entry) -> Result<CBOR, Reason> {
    cbor::decode(&entry.body).ok_or(Reason::BodyEncoding)
}

/// `Some` when a policy body is unreadable by §15. A malformed one is left
/// to the shape rules of step 3, where [`body::classify_body`] reports it
/// first.
fn policy_unreadable(body: &CBOR) -> Option<Unreadable> {
    match body::classify_body(body) {
        Err(Fault::Unreadable(why)) => Some(why),
        _ => None,
    }
}

/// The per-member limits of §5.4, on the members a body carries.
fn member_key_limit(members: &[Member]) -> Result<(), Reason> {
    if members.iter().any(|m| m.keys.len() > MAX_MEMBER_KEYS) {
        return Err(Reason::LimitMemberKeys);
    }
    if members.iter().any(|m| m.roles.len() > MAX_MEMBER_ROLES) {
        return Err(Reason::LimitMemberRoles);
    }
    Ok(())
}

fn no_key_twice(keys: &[Key]) -> Result<(), Reason> {
    let mut sorted: Vec<&Key> = keys.iter().collect();
    sorted.sort();
    if sorted.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
        Err(Reason::KeyRepeated)
    } else {
        Ok(())
    }
}

/// §4.4 for a readable entry: one key per signature, each key valid under
/// v1, each a candidate key, none twice, the old-key limit, and each
/// signature verifying under its key over `sign_digest`.
fn signatures(
    entry: &Entry,
    keys: &[Key],
    old: &[Key],
    added: &[Key],
    max_old: Option<usize>,
) -> Result<(), Reason> {
    if keys.len() != entry.signatures.len() {
        return Err(Reason::SignatureKeyCount);
    }
    let mut verifying = Vec::with_capacity(keys.len());
    for k in keys {
        verifying.push(k.v1()?);
    }
    if keys.iter().any(|k| !old.contains(k) && !added.contains(k)) {
        return Err(Reason::SignatureUnattributable);
    }
    no_key_twice(keys)?;
    if let Some(max) = max_old
        && keys.iter().filter(|k| old.contains(*k)).count() > max
    {
        return Err(Reason::LimitOldSignatures);
    }
    for (vk, sig) in verifying.iter().zip(&entry.signatures) {
        if !key::verify_strict(vk, &entry.sign_digest, sig) {
            return Err(Reason::SignatureInvalid);
        }
    }
    Ok(())
}

fn actor_signed(entry: &Entry, keys: &[Key]) -> Result<(), Reason> {
    if keys.contains(&Key::Ed25519(entry.actor)) {
        Ok(())
    } else {
        Err(Reason::ActorNotSigner)
    }
}

/// The prior members with at least one old key among the signers.
fn approvers(prior: &State, keys: &[Key]) -> BTreeSet<[u8; 32]> {
    keys.iter().filter_map(|k| prior.member_of(k)).map(|m| m.xid).collect()
}
