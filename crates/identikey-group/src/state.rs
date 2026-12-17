//! State, its digest (§5.1), the transitions of replay (§6), and the roster
//! rules (§7).

use dcbor::{Map, CBOR};

use crate::{
    body::{self, GrantBody, Member, Policy, PolicyBody, RosterBody},
    entry::sha256,
    key::Key,
    reason::Reason,
};

/// Most members a roster holds (§5.4).
pub const MAX_MEMBERS: usize = 256;
/// Most standing grants a state holds (§5.4).
pub const MAX_GRANTS: usize = 1_024;

/// `State` (§5): the group after an entry is applied.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct State {
    pub seq: u64,
    /// Sorted by `xid`.
    pub roster: Vec<Member>,
    pub policy: Policy,
    /// Standing grant digests, sorted. May be empty.
    pub grants: Vec<[u8; 32]>,
}

impl State {
    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        m.insert("seq", self.seq);
        m.insert("roster", body::members_cbor(&self.roster));
        m.insert("policy", self.policy.to_cbor());
        m.insert("grants", body::digests_cbor(&self.grants));
        CBOR::from(m)
    }

    /// `dCBOR(State)`.
    pub fn encoded(&self) -> Vec<u8> { self.to_cbor().to_cbor_data() }

    /// The state digest (§5.1): SHA-256 of `dCBOR(State)`.
    pub fn digest(&self) -> [u8; 32] { sha256(&self.encoded()) }

    pub fn member(&self, xid: &[u8; 32]) -> Option<&Member> {
        self.roster.iter().find(|m| m.xid == *xid)
    }

    /// The member a key sits under.
    pub fn member_of(&self, key: &Key) -> Option<&Member> {
        self.roster.iter().find(|m| m.keys.contains(key))
    }

    /// Every member key, under any member.
    pub fn keys(&self) -> impl Iterator<Item = &Key> {
        self.roster.iter().flat_map(|m| m.keys.iter())
    }

    /// The members holding `role`.
    pub fn holders<'a>(&'a self, role: &'a str) -> impl Iterator<Item = &'a Member> + 'a {
        self.roster.iter().filter(move |m| m.holds(role))
    }

    fn same_apart_from_seq(&self, other: &State) -> bool {
        self.roster == other.roster && self.policy == other.policy && self.grants == other.grants
    }
}

fn next_seq(prior: &State) -> Result<u64, Reason> {
    prior.seq.checked_add(1).ok_or(Reason::SeqMismatch)
}

fn not_a_no_op(prior: &State, next: State) -> Result<State, Reason> {
    if next.same_apart_from_seq(prior) {
        Err(Reason::NoOp)
    } else {
        Ok(next)
    }
}

/// The state after a founding entry (§6).
pub(crate) fn found(roster: Vec<Member>, policy: Policy) -> State {
    State { seq: 0, roster, policy, grants: Vec::new() }
}

/// `group.roster` (§6).
pub(crate) fn apply_roster(prior: &State, b: &RosterBody) -> Result<State, Reason> {
    let set: &[Member] = b.set.as_deref().unwrap_or(&[]);
    let drop: &[[u8; 32]] = b.drop.as_deref().unwrap_or(&[]);
    if set.is_empty() && drop.is_empty() {
        return Err(Reason::RosterNoChange);
    }
    if set.iter().any(|m| drop.contains(&m.xid)) {
        return Err(Reason::RosterSetAndDrop);
    }
    if drop.iter().any(|x| prior.member(x).is_none()) {
        return Err(Reason::RosterDropAbsent);
    }
    if set.iter().any(|m| prior.member(&m.xid) == Some(m)) {
        return Err(Reason::RosterSetUnchanged);
    }
    let mut roster: Vec<Member> = prior
        .roster
        .iter()
        .filter(|m| !drop.contains(&m.xid) && !set.iter().any(|s| s.xid == m.xid))
        .cloned()
        .collect();
    roster.extend(set.iter().cloned());
    roster.sort_by_key(|m| m.xid);

    for before in &prior.roster {
        for key in &before.keys {
            if roster.iter().any(|after| after.xid != before.xid && after.keys.contains(key)) {
                return Err(Reason::RosterKeyMoved);
            }
        }
    }
    let next = State {
        seq: next_seq(prior)?,
        roster,
        policy: prior.policy.clone(),
        grants: prior.grants.clone(),
    };
    not_a_no_op(prior, next)
}

/// `group.policy` (§6).
pub(crate) fn apply_policy(prior: &State, b: &PolicyBody) -> Result<State, Reason> {
    let keep: &[[u8; 32]] = b.keep.as_deref().unwrap_or(&[]);
    if keep.iter().any(|g| !prior.grants.contains(g)) {
        return Err(Reason::KeepNotStanding);
    }
    let next = State {
        seq: next_seq(prior)?,
        roster: prior.roster.clone(),
        policy: b.policy.clone(),
        grants: keep.to_vec(),
    };
    not_a_no_op(prior, next)
}

/// `group.delegate` (§6).
pub(crate) fn apply_delegate(prior: &State, b: &GrantBody) -> Result<State, Reason> {
    if prior.grants.contains(&b.grant) {
        return Err(Reason::DelegateStanding);
    }
    if prior.grants.len() >= MAX_GRANTS {
        return Err(Reason::LimitGrants);
    }
    let mut grants = prior.grants.clone();
    grants.push(b.grant);
    grants.sort_unstable();
    let next = State {
        seq: next_seq(prior)?,
        roster: prior.roster.clone(),
        policy: prior.policy.clone(),
        grants,
    };
    not_a_no_op(prior, next)
}

/// `group.revoke` (§6).
pub(crate) fn apply_revoke(prior: &State, b: &GrantBody) -> Result<State, Reason> {
    if !prior.grants.contains(&b.grant) {
        return Err(Reason::RevokeNotStanding);
    }
    let grants = prior.grants.iter().copied().filter(|g| *g != b.grant).collect();
    let next = State {
        seq: next_seq(prior)?,
        roster: prior.roster.clone(),
        policy: prior.policy.clone(),
        grants,
    };
    not_a_no_op(prior, next)
}

/// The roster rules (§7), and the member limit (§5.4), on a resulting state.
pub(crate) fn roster_rules(state: &State) -> Result<(), Reason> {
    if state.roster.len() > MAX_MEMBERS {
        return Err(Reason::LimitMembers);
    }
    let mut keys: Vec<&Key> = state.keys().collect();
    keys.sort();
    if keys.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
        return Err(Reason::KeyShared);
    }
    let witness = &state.policy.witness;
    if keys.contains(&witness) {
        return Err(Reason::WitnessIsMemberKey);
    }
    if let Some(exit) = &state.policy.exit {
        if keys.contains(&exit) {
            return Err(Reason::ExitIsMemberKey);
        }
        if exit == witness {
            return Err(Reason::ExitIsWitness);
        }
    }
    Ok(())
}
