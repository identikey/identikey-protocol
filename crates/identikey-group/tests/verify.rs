//! The verifier's API: the proposal check of §12 against an accepted verdict,
//! and the outcome's shape.

use identikey_group::{
    check_entry,
    scenarios::{grant, key, three_owners, A, B, WITNESS},
    vectors, verify, Checked, Input, Reason, Stored, Verdict,
};

#[test]
fn check_entry_is_the_proposal_check_against_the_state_at_the_head() {
    let g = three_owners(2);
    let (h, _) = vectors::fresh_head(&g, WITNESS);
    let bundle = vectors::bundle(&g, Some(h));
    let out = verify(&Input {
        xid: g.xid,
        bundle: &bundle,
        stored: None,
        now: vectors::NOW,
        nonce: None,
        grant: None,
        cap: None,
    });
    let Verdict::Accept(a) = &out.verdict else { panic!("{:?}", out.verdict) };
    assert!(a.head.is_some_and(|h| h.current));
    assert_eq!(out.grant, None);
    // An approved proposal: approved, and never settled by this check.
    let (p, _) = g.delegate(grant(1), A, &[A, B]);
    match check_entry(&g.xid, &a.state, &a.entry_hash, &p.to_bytes(), &p.keys()) {
        Ok(Checked::Applied(applied)) => assert_eq!(applied.seq, 1),
        other => panic!("{other:?}"),
    }
    // One signature short of the rule: not approved.
    let (q, _) = g.delegate(grant(1), A, &[A]);
    let e = check_entry(&g.xid, &a.state, &a.entry_hash, &q.to_bytes(), &[key(A)]).unwrap_err();
    assert_eq!((e.seq, e.reason), (1, Reason::RuleNotMet));
}

#[test]
fn the_outcome_record_is_the_input_record_when_nothing_is_learned() {
    let stored = Stored::decode(&vectors::stored(Some((0, [9; 32], 1)), None, None, None)).unwrap();
    let out = verify(&Input {
        xid: [0; 32],
        bundle: &[0xa0],
        stored: Some(&stored),
        now: 0,
        nonce: None,
        grant: Some(&[0xa0]),
        cap: None,
    });
    assert!(matches!(out.verdict, Verdict::Reject(r) if r.reason == Reason::BundleShape));
    assert_eq!(out.stored, stored);
    assert!(out.grant.is_some());
}
