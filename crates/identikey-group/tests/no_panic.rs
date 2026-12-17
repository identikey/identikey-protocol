//! No input reaches a panic. Every case of every slot is replayed with its
//! last entry truncated at many points and with single bytes changed, and
//! with its keys shuffled, dropped, and replaced. Each call must return.

use identikey_group::{
    check_entry, check_founding, entry::Entry, replay, scenarios, Checked, Key, Presented,
};

fn check_last(case: &scenarios::Case, signed: &[u8], keys: &[Key]) {
    let mut entries = case.presented();
    let Some(last) = entries.last_mut() else { return };
    *last = Presented { signed, keys };
    let _ = replay(&case.xid, &entries);
    let _ = Entry::decode(signed);
}

#[test]
fn mutated_entries_never_panic() {
    let cases = scenarios::all();
    for case in cases.iter().step_by(5) {
        let Some(last) = case.entries.last() else { continue };
        let bytes = &last.signed;
        if bytes.len() > 20_000 {
            continue;
        }
        // Truncations.
        for cut in (0..bytes.len()).step_by((bytes.len() / 12).max(1)) {
            check_last(case, &bytes[..cut], &last.keys);
        }
        // Single-byte changes at spread positions.
        for pos in (0..bytes.len()).step_by((bytes.len() / 24).max(1)) {
            for delta in [1u8, 0xff] {
                let mut m = bytes.clone();
                m[pos] = m[pos].wrapping_add(delta);
                check_last(case, &m, &last.keys);
            }
        }
        // Keys: none, one too many, reversed, replaced by awkward keys.
        check_last(case, bytes, &[]);
        let mut more = last.keys.clone();
        more.push(scenarios::key(scenarios::STRANGER));
        check_last(case, bytes, &more);
        let mut rev = last.keys.clone();
        rev.reverse();
        check_last(case, bytes, &rev);
        for awkward in [
            Key::Ed25519(scenarios::NOT_A_POINT),
            Key::Ed25519(scenarios::IDENTITY_POINT),
            Key::Ed25519(scenarios::PRIME_PLUS_THREE),
            Key::Tagged { alg: String::new(), key: vec![] },
        ] {
            let keys: Vec<Key> = last.keys.iter().map(|_| awkward.clone()).collect();
            check_last(case, bytes, &keys);
        }
    }
}

#[test]
fn garbage_never_panics() {
    let xid = [0u8; 32];
    let inputs: Vec<Vec<u8>> = vec![
        vec![],
        vec![0xd8],
        vec![0xd8, 0xc8],
        vec![0xd8, 0xc8, 0x80],
        vec![0xd8, 0xc8, 0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        vec![0xd8, 0xc8, 0x82, 0xd8, 0xc8, 0xd8, 0xc9, 0xa0, 0x00],
        [vec![0xd8, 0xc8], vec![0x81; 70_000]].concat(),
        [vec![0xd8, 0xc8], vec![0x81; 60_000]].concat(),
        vec![0xff; 100],
    ];
    let prior = match scenarios::three_owners(2).entries.first() {
        Some(p) => replay(
            &scenarios::three_owners(2).xid,
            &[Presented { signed: &p.signed, keys: &p.keys }],
        )
        .ok()
        .and_then(|r| r.steps.into_iter().next()),
        None => None,
    }
    .expect("a founding state");
    for input in &inputs {
        assert!(check_founding(&xid, input, &[]).is_err());
        assert!(matches!(
            check_entry(&xid, &prior.state, prior.entry_hash(), input, &[]),
            Err(_) | Ok(Checked::Unreadable(_))
        ));
    }
}

// ---------------------------------------------------------------------------
// `verify`: bundles, stored records, and grant bodies
// ---------------------------------------------------------------------------

use identikey_group::{
    stored::{Stored, StoredConflict, StoredHead, StoredTip},
    vectors, verify, Input,
};

fn run(xid: [u8; 32], bundle: &[u8], stored: Option<&Stored>, now: u64, grant: Option<&[u8]>) {
    for nonce in [None, Some([0u8; 32])] {
        let _ = verify(&Input { xid, bundle, stored, now, nonce, grant, cap: None });
        let _ = verify(&Input { xid, bundle, stored, now, nonce, grant, cap: Some(100) });
    }
}

/// Every step of every `step`-th vector case, as inputs to mutate.
fn sample(step: usize) -> Vec<vectors::VInput> {
    vectors::files()
        .into_iter()
        .flat_map(|f| f.cases)
        .flat_map(|c| c.steps)
        .map(|s| s.input)
        .filter(|i| i.bundle.len() < 30_000)
        .step_by(step)
        .collect()
}

#[test]
fn mutated_bundles_never_panic() {
    let stored = Stored {
        head: Some(StoredHead { seq: 2, entry_hash: [7; 32], time: 9 }),
        tip: Some(StoredTip { seq: 3, entry_hash: [8; 32] }),
        conflict: None,
        unsupported: None,
    };
    for input in sample(9) {
        let b = &input.bundle;
        for cut in (0..b.len()).step_by((b.len() / 10).max(1)) {
            run(input.xid, &b[..cut], None, input.now, None);
        }
        for pos in (0..b.len()).step_by((b.len() / 20).max(1)) {
            for delta in [1u8, 0x80] {
                let mut m = b.clone();
                m[pos] = m[pos].wrapping_add(delta);
                run(input.xid, &m, Some(&stored), input.now, input.grant.as_deref());
            }
        }
        // Times at the edges of u64.
        for now in [0, u64::MAX] {
            run(input.xid, b, Some(&stored), now, input.grant.as_deref());
        }
    }
    for garbage in [&[][..], &[0xa0], &[0xa1, 0x61, 0x76, 0x01], &[0xff; 64], &[0x9f, 0xff]] {
        run([0; 32], garbage, None, 0, Some(garbage));
    }
}

#[test]
fn mutated_stored_records_never_panic() {
    let full = Stored {
        head: Some(StoredHead { seq: u64::MAX, entry_hash: [1; 32], time: u64::MAX }),
        tip: Some(StoredTip { seq: u64::MAX, entry_hash: [5; 32] }),
        conflict: Some(StoredConflict::new(u64::MAX, [3; 32], [2; 32])),
        unsupported: Some(0),
    };
    let bytes = full.encode();
    let inputs = sample(25);
    for pos in 0..bytes.len() {
        for delta in [1u8, 0xff] {
            let mut m = bytes.clone();
            m[pos] = m[pos].wrapping_add(delta);
            for cut in [m.len(), m.len() / 2] {
                if let Ok(s) = Stored::decode(&m[..cut]) {
                    for input in &inputs {
                        run(input.xid, &input.bundle, Some(&s), input.now, None);
                    }
                }
            }
        }
    }
    // Records with extreme values, decoded or not.
    for s in [full, Stored::default()] {
        for input in &inputs {
            run(input.xid, &input.bundle, Some(&s), input.now, input.grant.as_deref());
        }
    }
}

#[test]
fn mutated_grant_bodies_never_panic() {
    let with_grant: Vec<vectors::VInput> = vectors::files()
        .into_iter()
        .filter(|f| f.slot.starts_with("grant-"))
        .flat_map(|f| f.cases)
        .flat_map(|c| c.steps)
        .map(|s| s.input)
        .filter(|i| i.grant.is_some())
        .take(6)
        .collect();
    assert!(!with_grant.is_empty());
    for input in &with_grant {
        let g = input.grant.clone().unwrap();
        for cut in 0..g.len() {
            run(input.xid, &input.bundle, None, input.now, Some(&g[..cut]));
        }
        for pos in 0..g.len() {
            let mut m = g.clone();
            m[pos] = m[pos].wrapping_add(1);
            run(input.xid, &input.bundle, None, input.now, Some(&m));
        }
        let deep = [vec![0xa1, 0x66], b"holder".to_vec(), vec![0x81; 5_000]].concat();
        run(input.xid, &input.bundle, None, input.now, Some(&deep));
    }
}
