//! `quorum-v1` (§8): counting, the role and key guard, the lockout guard,
//! and acceptance.

use std::collections::BTreeSet;

use crate::{body::Rule, key::Key, reason::Reason, state::State};

/// No rule may need more than this many members (§5.4, §8.4).
pub const MAX_RULE_NEED: u64 = 48;

/// Whether `rule` is met in `state` by the members whose XIDs are in
/// `approvers` (§8). Counted per member: a member counts once however many of
/// its keys signed.
pub(crate) fn met(rule: &Rule, state: &State, approvers: &BTreeSet<[u8; 32]>) -> bool {
    let holders: Vec<[u8; 32]> = state.holders(&rule.role).map(|m| m.xid).collect();
    let needed = rule.k.needed(holders.len());
    let got = holders.iter().filter(|x| approvers.contains(*x)).count() as u64;
    got >= needed
}

/// The lockout guard (§8.4), on a resulting state and its policy.
pub(crate) fn lockout(state: &State) -> Result<(), Reason> {
    for (_, rule) in state.policy.rules.iter() {
        let holders = state.holders(&rule.role).count();
        if holders == 0 {
            return Err(Reason::LockoutNoHolder);
        }
        if let crate::body::Threshold::Number(k) = rule.k {
            if k == 0 {
                return Err(Reason::LockoutKZero);
            }
            if k > holders as u64 {
                return Err(Reason::LockoutKAboveHolders);
            }
        }
        if rule.k.needed(holders) > MAX_RULE_NEED {
            return Err(Reason::LockoutOver48);
        }
    }
    Ok(())
}

/// The roles a roster entry affects (§8.3): the set of holders differs, or a
/// member who holds the role on both sides has a different set of keys.
pub(crate) fn affected_roles(before: &State, after: &State) -> BTreeSet<String> {
    let roles: BTreeSet<&String> =
        before.roster.iter().chain(after.roster.iter()).flat_map(|m| m.roles.iter()).collect();
    let mut affected = BTreeSet::new();
    for role in roles {
        let b: BTreeSet<[u8; 32]> = before.holders(role).map(|m| m.xid).collect();
        let a: BTreeSet<[u8; 32]> = after.holders(role).map(|m| m.xid).collect();
        let rekeyed = || {
            b.iter().any(|x| {
                let kb = before.member(x).map(|m| &m.keys);
                let ka = after.member(x).map(|m| &m.keys);
                kb != ka
            })
        };
        if a != b || rekeyed() {
            affected.insert(role.clone());
        }
    }
    affected
}

/// The role and key guard (§8.3): every rule of the prior policy that names
/// an affected role is met, judged against the prior state.
pub(crate) fn guard(
    prior: &State,
    after: &State,
    approvers: &BTreeSet<[u8; 32]>,
) -> Result<(), Reason> {
    let affected = affected_roles(prior, after);
    for (_, rule) in prior.policy.rules.iter() {
        if affected.contains(&rule.role) && !met(rule, prior, approvers) {
            return Err(Reason::GuardNotMet);
        }
    }
    Ok(())
}

/// Acceptance (§8.5).
///
/// A member who gains a role signs with at least one of its keys: a key it
/// held before the entry or holds after it. Then every added key signs.
/// `prior` is `None` for the founding entry, where every member gains every
/// role it holds.
pub(crate) fn acceptance(
    prior: Option<&State>,
    after: &State,
    signers: &[Key],
    added: &[Key],
) -> Result<(), Reason> {
    for member in &after.roster {
        let before = prior.and_then(|p| p.member(&member.xid));
        let gains = member.roles.iter().any(|r| !before.is_some_and(|b| b.holds(r)));
        if !gains {
            continue;
        }
        let signed = signers
            .iter()
            .any(|k| member.keys.contains(k) || before.is_some_and(|b| b.keys.contains(k)));
        if !signed {
            return Err(Reason::AcceptanceMemberUnsigned);
        }
    }
    if added.iter().any(|k| !signers.contains(k)) {
        return Err(Reason::AcceptanceKeyUnsigned);
    }
    Ok(())
}
