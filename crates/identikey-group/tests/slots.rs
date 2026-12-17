//! One test per stage-1 slot of §17. Each replays every case the slot's
//! scenario function builds and asserts the exact result: the final state for
//! an accepted case, the sequence and the named reason for a rejected one.

use identikey_group::scenarios::{self, Case, Expect};

fn run_all(cases: Vec<Case>) {
    assert!(!cases.is_empty());
    let failures: Vec<String> = cases.iter().filter_map(|c| scenarios::run(c).err()).collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

macro_rules! slots {
    ($($test:ident),* $(,)?) => {
        $( #[test] fn $test() { run_all(scenarios::$test()); } )*
    };
}

slots!(
    found_xid,
    sign_digest,
    signed_entry_bytes,
    co_signers,
    signature_unattributable,
    signature_same_key_twice,
    key_weak,
    key_non_canonical,
    signature_ml_dsa,
    key_tagged_form,
    key_default_bytes,
    algorithm_adoption,
    entry_elided,
    entry_shape,
    kind_found,
    kind_roster,
    kind_policy,
    kind_delegate,
    kind_revoke,
    quorum_number,
    quorum_majority,
    quorum_all,
    quorum_rule_absent,
    found_quorum,
    policy_root,
    role_key_guard,
    lockout_guard,
    rule_limit_48,
    acceptance_present,
    acceptance_missing,
    added_key_never_approves,
    policy_makes_role_governing,
    state_digest_mismatch,
    reducer_rejections,
    mechanism_unknown,
    threshold_form_unknown,
    unreadable_established,
    unreadable_not_established,
    unreadable_policy,
    anchor_adoption,
    limits,
    replay_no_clock,
);

#[test]
fn every_case_has_a_unique_name_within_its_slot() {
    let all = scenarios::all();
    let mut seen = std::collections::BTreeSet::new();
    for c in &all {
        assert!(seen.insert((c.slot, c.name.clone())), "duplicate case {} / {}", c.slot, c.name);
    }
}

#[test]
fn every_rejection_named_in_reducer_rejections_is_distinct_per_rule() {
    // One case per §6 rejection and per §7 roster rule, each its own reason.
    let reasons: Vec<_> = scenarios::reducer_rejections()
        .into_iter()
        .filter_map(|c| match c.expect {
            Expect::Rejected { reason, .. } => Some(reason),
            _ => None,
        })
        .collect();
    use identikey_group::Reason::*;
    for r in [
        RosterNoChange,
        RosterSetAndDrop,
        RosterDropAbsent,
        RosterSetUnchanged,
        RosterKeyMoved,
        KeepNotStanding,
        DelegateStanding,
        RevokeNotStanding,
        NoOp,
        KeyShared,
        WitnessIsMemberKey,
        ExitIsMemberKey,
        ExitIsWitness,
        ShapeUnknownKey,
        ShapeMissingKey,
        ShapeType,
        ShapeUnsorted,
        ShapeDuplicate,
        ShapeEmptyOptional,
        ShapeEmptyRequired,
        ShapeLength,
        ShapeRole,
        ShapeVersion,
    ] {
        assert!(reasons.contains(&r), "no reducer-rejections case for {r}");
    }
}
