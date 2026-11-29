//! Every case of every §17 slot, built in memory from fixed seeds, through
//! `verify`.

use identikey_group::vectors;

#[test]
fn every_slot_of_section_17_has_a_file_with_cases() {
    let files = vectors::files();
    assert_eq!(files.len(), 85);
    for f in &files {
        assert!(!f.cases.is_empty(), "{} has no case", f.slot);
        let mut names = std::collections::BTreeSet::new();
        for c in &f.cases {
            assert!(names.insert(c.name.clone()), "duplicate case {} / {}", f.slot, c.name);
            assert!(!c.steps.is_empty());
        }
    }
}

#[test]
fn every_case_gives_its_expected_outcome() {
    let mut failures = Vec::new();
    for f in vectors::files() {
        for c in &f.cases {
            if let Err(e) = vectors::run_case(f.slot, c) {
                failures.push(e);
            }
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn a_wrong_expectation_is_caught() {
    use identikey_group::{vectors::VVerdict, Reason};
    let f = vectors::files().into_iter().find(|f| f.slot == "head-future").unwrap();
    let good = &f.cases[0];
    assert!(vectors::run_case(f.slot, good).is_ok());
    let mut bad = good.clone();
    bad.steps[0].expect.verdict =
        VVerdict::Reject { seq: None, reason: Reason::HeadNonce, history: None };
    assert!(vectors::run_case(f.slot, &bad).is_err());
    let mut bad = good.clone();
    bad.steps[0].expect.stored = vectors::stored(None, None, None, Some(1));
    assert!(vectors::run_case(f.slot, &bad).is_err());
    let mut bad = f.cases[1].clone();
    if let VVerdict::Accept { head: Some(h), .. } = &mut bad.steps[0].expect.verdict {
        h.age = 1;
    }
    assert!(vectors::run_case(f.slot, &bad).is_err());
}
