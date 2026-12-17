//! `why_unreadable`: the §15 classification on its own, which a service runs
//! before any other check so that an unreadable entry is answered as such
//! whatever else is wrong with it.

use dcbor::CBOR;
use identikey_group::{
    build::SignedEntry,
    check_entry, check_founding,
    entry::{self, Entry},
    scenarios::{
        self, founding, member, owners_policy, sign, three_owners, unknown_kind, with_field,
        Expect, A, B, C, OWNER, SALT,
    },
    why_unreadable, Checked, Reason, Unreadable,
};

fn decoded(signed: &[u8]) -> Entry { Entry::decode(signed).expect("a well-formed signed entry") }

/// A `group.policy` entry after the founding one with this body, signed by A
/// and B.
fn policy_entry(body: CBOR) -> SignedEntry {
    let g = three_owners(2);
    sign(g.content(entry::KIND_POLICY, body.to_cbor_data(), A), &[A, B])
}

/// The body of a readable policy entry at sequence 1 of `three_owners(2)`.
fn policy_body() -> CBOR { three_owners(2).policy_body(&owners_policy(2), None).0.to_cbor() }

#[test]
fn unknown_kind_is_unreadable() {
    let e = unknown_kind(&three_owners(2), &[A, B]);
    assert_eq!(why_unreadable(&decoded(&e.to_bytes())), Some(Unreadable::Kind));
}

#[test]
fn unknown_kind_with_wrong_signatures_is_still_unreadable() {
    // Proposed by A and signed by nobody who met the `policy` rule: the full
    // check rejects it, and the classification still says unreadable.
    let g = three_owners(2);
    let e = unknown_kind(&g, &[A]);
    let got = check_entry(&g.xid, &g.state, &g.last, &e.to_bytes(), &e.keys());
    assert_eq!(got.map_err(|r| r.reason), Err(Reason::UnreadableNotApproved));
    assert_eq!(why_unreadable(&decoded(&e.to_bytes())), Some(Unreadable::Kind));
}

#[test]
fn policy_with_another_mechanism_is_unreadable() {
    let g = three_owners(2);
    let mut p = owners_policy(2);
    p.mech.settle = "registry-v1".into();
    let (e, _) = g.set_policy(&p, None, A, &[A, B]);
    assert_eq!(why_unreadable(&decoded(&e.to_bytes())), Some(Unreadable::Mechanism));
    // Signed by A alone it fails §15 check 3, and the full check cannot say
    // it is unreadable. The classification can.
    let (low, _) = g.set_policy(&p, None, A, &[A]);
    let got = check_entry(&g.xid, &g.state, &g.last, &low.to_bytes(), &low.keys());
    assert_eq!(got.map_err(|r| r.reason), Err(Reason::UnreadableNotApproved));
    assert_eq!(why_unreadable(&decoded(&low.to_bytes())), Some(Unreadable::Mechanism));
}

#[test]
fn policy_with_another_visibility_is_unreadable() {
    let g = three_owners(2);
    let mut p = owners_policy(2);
    p.visibility = "members".into();
    let (e, _) = g.set_policy(&p, None, A, &[A, B]);
    assert_eq!(why_unreadable(&decoded(&e.to_bytes())), Some(Unreadable::Visibility));
}

#[test]
fn readable_entries_are_not_unreadable() {
    let g = three_owners(2);
    let mut p = owners_policy(2);
    p.exit = None;
    let (e, _) = g.set_policy(&p, None, A, &[A, B]);
    assert_eq!(why_unreadable(&decoded(&e.to_bytes())), None);
    match check_entry(&g.xid, &g.state, &g.last, &e.to_bytes(), &e.keys()) {
        Ok(Checked::Applied(_)) => {}
        other => panic!("{other:?}"),
    }
    let (d, _) = g.delegate(scenarios::grant(1), A, &[A, B]);
    assert_eq!(why_unreadable(&decoded(&d.to_bytes())), None);
}

#[test]
fn malformed_policy_bodies_are_not_unreadable() {
    let body = policy_body();
    let pol = body
        .as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("policy")))
        .map(|(_, v)| v.clone())
        .expect("policy");
    let cases = [
        // No `policy`.
        with_field(&body, "policy", None),
        // `policy` not a map.
        with_field(&body, "policy", Some(CBOR::from("v1"))),
        // `mech` absent, `visibility` public.
        with_field(&body, "policy", Some(with_field(&pol, "mech", None))),
        // `visibility` absent, `mech` v1.
        with_field(&body, "policy", Some(with_field(&pol, "visibility", None))),
    ];
    let g = three_owners(2);
    for body in cases {
        let e = policy_entry(body);
        assert_eq!(why_unreadable(&decoded(&e.to_bytes())), None);
        // The full check rejects it as malformed, never as unreadable.
        let got = check_entry(&g.xid, &g.state, &g.last, &e.to_bytes(), &e.keys());
        let reason = got.map_err(|r| r.reason);
        assert!(
            matches!(reason, Err(Reason::ShapeType | Reason::ShapeMissingKey)),
            "{reason:?}"
        );
    }
}

#[test]
fn founding_bodies() {
    let roster = [member(A, &[OWNER]), member(B, &[OWNER]), member(C, &[OWNER])];
    let (v1, _) = founding(&roster, &owners_policy(2), SALT, A, &[A, B, C]);
    assert_eq!(why_unreadable(&decoded(&v1.to_bytes())), None);

    let mut p = owners_policy(2);
    p.mech.auth = "quorum-v2".into();
    let (other, _) = founding(&roster, &p, SALT, A, &[A, B, C]);
    assert_eq!(why_unreadable(&decoded(&other.to_bytes())), Some(Unreadable::Mechanism));
    // The group standard rejects an unreadable founding entry.
    let got = check_founding(&other.content.xid(), &other.to_bytes(), &other.keys());
    assert_eq!(got.map_err(|r| r.reason), Err(Reason::MechanismUnknown));
}

#[test]
fn agrees_with_every_unreadable_slot() {
    for case in scenarios::all() {
        let Expect::Unreadable { reason, .. } = case.expect else { continue };
        let last = case.entries.last().expect("an entry");
        assert_eq!(
            why_unreadable(&decoded(&last.signed)),
            Some(reason),
            "{} / {}",
            case.slot,
            case.name
        );
    }
}
