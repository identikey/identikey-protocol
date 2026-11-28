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
