//! The byte-level slots, computed by hand from the standard's text and
//! compared with what the crate computes: `found-xid`, `sign-digest`,
//! `signed-entry-bytes`, `key-default-bytes`, the key checks of §2.1, and
//! `replay-no-clock`.

use dcbor::{Map, CBOR};
use ed25519_dalek::{Signature, VerifyingKey};
use identikey_group::{
    entry::{self, Entry},
    key::{ed25519_key, verify_strict},
    replay,
    scenarios::{self, signer, Expect, A, B, C},
    Key, Reason,
};
use sha2::{Digest, Sha256};

fn sha256(b: &[u8]) -> [u8; 32] { Sha256::digest(b).into() }

#[test]
fn found_xid_by_hand() {
    let cases = scenarios::found_xid();
    let founding = &cases[0].entries[0];
    let e = Entry::decode(&founding.signed).unwrap();
    // entry bytes = D8 C8 D8 C9 || core map
    assert_eq!(e.entry_bytes, [&[0xd8, 0xc8, 0xd8, 0xc9][..], &e.core_map].concat());
    assert_eq!(e.core_map[0], 0xa7, "a map of seven pairs");
    // xid = SHA-256("identikey/group/xid/v1" 0x00 || entry bytes)
    let xid = sha256(&[&b"identikey/group/xid/v1\0"[..], &e.entry_bytes].concat());
    assert_eq!(xid, cases[0].xid);
    assert_eq!(e.entry_hash, *blake3::hash(&e.entry_bytes).as_bytes());
    assert_ne!(e.entry_hash, xid);
    // A rival founding (another salt) is another XID.
    let rival = Entry::decode(&cases[1].entries[0].signed).unwrap();
    assert_ne!(entry::xid(&rival.entry_bytes), xid);
}

#[test]
fn sign_digest_by_hand() {
    let cases = scenarios::sign_digest();
    let delegate = &cases[0].entries[1];
    let e = Entry::decode(&delegate.signed).unwrap();
    let digest = sha256(&sha256(&e.core_map));
    assert_eq!(e.sign_digest, digest);
    assert_ne!(e.sign_digest, e.entry_hash);
    for (k, s) in delegate.keys.iter().zip(&e.signatures) {
        let vk = VerifyingKey::from_bytes(k.ed25519_bytes().unwrap()).unwrap();
        vk.verify_strict(&digest, &Signature::from_bytes(s)).unwrap();
        assert!(vk.verify_strict(&e.entry_hash, &Signature::from_bytes(s)).is_err());
    }
}

#[test]
fn signed_entry_bytes_by_hand() {
    let roster = [
        scenarios::member(A, &[scenarios::OWNER]),
        scenarios::member(B, &[scenarios::OWNER]),
        scenarios::member(C, &[scenarios::OWNER]),
    ];
    let p = scenarios::owners_policy(2);
    let (abc, _) = scenarios::founding(&roster, &p, scenarios::SALT, A, &[A, B, C]);
    let (cba, _) = scenarios::founding(&roster, &p, scenarios::SALT, A, &[C, B, A]);
    // Two signing orders give the same bytes.
    assert_eq!(abc.to_bytes(), cba.to_bytes());

    let content = &abc.content;
    let digest = content.sign_digest();
    let predicate = sha256(&[0xd9, 0x9c, 0x40, 0x03]);
    let assertion_digest = |sig: &[u8; 64]| {
        let mut object = vec![0xd9, 0x9c, 0x54, 0x82, 0x02, 0x58, 0x40];
        object.extend_from_slice(sig);
        sha256(&[predicate, sha256(&object)].concat())
    };
    let mut sigs: Vec<[u8; 64]> = [A, B, C].iter().map(|s| signer(*s).sign(&digest)).collect();
    sigs.sort_by_key(assertion_digest);
    for s in &sigs {
        assert_eq!(assertion_digest(s), entry::assertion_digest(s));
    }
    let mut expected = vec![0xd8, 0xc8, 0x84];
    expected.extend_from_slice(&content.entry_bytes());
    for s in &sigs {
        expected
            .extend_from_slice(&[0xa1, 0x03, 0xd8, 0xc9, 0xd9, 0x9c, 0x54, 0x82, 0x02, 0x58, 0x40]);
        expected.extend_from_slice(s);
    }
    assert_eq!(abc.to_bytes(), expected);

    // Keys are supplied in wire order, which is not signing order.
    let e = Entry::decode(&expected).unwrap();
    assert_eq!(e.signatures, sigs);
    for (k, s) in abc.keys().iter().zip(&sigs) {
        assert!(verify_strict(&k.v1().unwrap(), &digest, s));
    }
}

#[test]
fn signed_entry_array_header_above_23_items() {
    // 1 + 64 items: `98 41`.
    let cases = scenarios::limits();
    let founding64 = &cases[0].entries[0].signed;
    assert_eq!(&founding64[..4], &[0xd8, 0xc8, 0x98, 65]);
}

#[test]
fn key_default_bytes_are_plain_byte_strings() {
    let case = &scenarios::key_default_bytes()[0];
    let Expect::Accepted { state } = &case.expect else { panic!() };
    // The same state written with every key as a plain 32-byte string.
    let mut members = Vec::new();
    for m in &state.roster {
        let mut mm = Map::new();
        mm.insert("xid", CBOR::to_byte_string(m.xid));
        let keys: Vec<CBOR> =
            m.keys.iter().map(|k| CBOR::to_byte_string(k.ed25519_bytes().unwrap())).collect();
        mm.insert("keys", keys);
        mm.insert("roles", m.roles.iter().map(|r| CBOR::from(r.as_str())).collect::<Vec<_>>());
        members.push(CBOR::from(mm));
    }
    let mut s = Map::new();
    s.insert("seq", 0u64);
    s.insert("roster", members);
    s.insert("policy", state.policy.to_cbor());
    s.insert("grants", Vec::<CBOR>::new());
    let by_hand = CBOR::from(s).to_cbor_data();
    assert_eq!(state.encoded(), by_hand);
    assert_eq!(state.digest(), sha256(&by_hand));
    // The replayed state is that state.
    let r = replay(&case.xid, &case.presented()).unwrap();
    assert_eq!(r.steps[0].state_digest, sha256(&by_hand));
    // A member with two keys lists them in byte order.
    let keys = &state.roster[0].keys;
    assert!(keys[0].ed25519_bytes().unwrap() < keys[1].ed25519_bytes().unwrap());
}

#[test]
fn key_profile_of_section_2_1() {
    assert_eq!(ed25519_key(&scenarios::IDENTITY_POINT).err(), Some(Reason::KeyWeak));
    assert_eq!(ed25519_key(&scenarios::NOT_A_POINT).err(), Some(Reason::KeyNotAPoint));
    assert_eq!(ed25519_key(&scenarios::PRIME_PLUS_THREE).err(), Some(Reason::KeyNonCanonical));
    // dalek alone accepts p + 3 and calls it not weak.
    let lax = VerifyingKey::from_bytes(&scenarios::PRIME_PLUS_THREE).unwrap();
    assert!(!lax.is_weak());
    // y = -1 with the sign bit set: x = 0 must not carry the sign bit.
    let mut minus_one = [0xffu8; 32];
    minus_one[0] = 0xec;
    minus_one[31] = 0xff;
    assert!(ed25519_key(&minus_one).is_err());
    assert!(ed25519_key(&signer(A).public()).is_ok());
    assert_eq!(Key::Ed25519(scenarios::IDENTITY_POINT).v1().err(), Some(Reason::KeyWeak));
}

#[test]
fn a_non_canonical_signature_scalar_is_refused() {
    // S + L verifies under a lax check, never under verify_strict.
    let digest = [9u8; 32];
    let sig = signer(A).sign(&digest);
    let l: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut s_plus_l = sig;
    let mut carry = 0u16;
    for i in 0..32 {
        let v = u16::from(sig[32 + i]) + u16::from(l[i]) + carry;
        s_plus_l[32 + i] = v as u8;
        carry = v >> 8;
    }
    let vk = signer(A).key().v1().unwrap();
    assert!(verify_strict(&vk, &digest, &sig));
    assert!(!verify_strict(&vk, &digest, &s_plus_l));
}

#[test]
fn replay_no_clock_gives_the_same_digests_twice() {
    let case = &scenarios::replay_no_clock()[0];
    let first = replay(&case.xid, &case.presented()).unwrap();
    let second = replay(&case.xid, &case.presented()).unwrap();
    let digests =
        |r: &identikey_group::Replay| r.steps.iter().map(|s| s.state_digest).collect::<Vec<_>>();
    assert_eq!(digests(&first), digests(&second));
    assert_eq!(first.steps.len(), 3);
    // Every exp is 1, long past. Replay never compares it with anything.
    assert!(first.steps[1..].iter().all(|s| s.exp == Some(1)));
}

#[test]
fn every_reason_has_a_distinct_stable_name() {
    let names: std::collections::BTreeSet<&str> = Reason::ALL.iter().map(|r| r.name()).collect();
    assert_eq!(names.len(), Reason::ALL.len());
    for r in Reason::ALL {
        assert_eq!(Reason::from_name(r.name()), Some(*r));
    }
}

#[test]
fn receipt_exit_head_and_grant_bytes_by_hand() {
    use identikey_group::{grant, head, settle, vectors, By};
    let xid = [0x11u8; 32];
    let hash = [0x22u8; 32];
    let nonce = [0x33u8; 32];
    let fields = |label: &[u8], seq: u64, time: u64| {
        let mut t = label.to_vec();
        t.push(0);
        t.extend_from_slice(&xid);
        t.extend_from_slice(&seq.to_be_bytes());
        t.extend_from_slice(&hash);
        t.extend_from_slice(&time.to_be_bytes());
        t
    };
    let settle_t = fields(b"identikey/group/settle/v1", 7, 0x0102_0304_0506_0708);
    assert_eq!(settle::transcript(By::Witness, &xid, 7, &hash, 0x0102_0304_0506_0708), settle_t);
    assert_eq!(settle_t.len(), 25 + 1 + 32 + 8 + 32 + 8);
    assert_eq!(&settle_t[58..66], &[0, 0, 0, 0, 0, 0, 0, 7]);
    let exit_t = fields(b"identikey/group/exit/v1", 7, 9);
    assert_eq!(settle::transcript(By::Exit, &xid, 7, &hash, 9), exit_t);
    let mut head_t = fields(b"identikey/group/head/v1", 7, 9);
    head_t.extend_from_slice(&nonce);
    assert_eq!(head::transcript(&xid, 7, &hash, 9, &nonce), head_t);
    let body = [0xa0u8];
    let digest = sha256(&[&b"identikey/group/grant/v1\0"[..], &body].concat());
    assert_eq!(grant::digest(&body), digest);
    // The generator's own hand-written versions agree.
    assert_eq!(
        vectors::receipt_transcript(By::Witness, &xid, 7, &hash, 9),
        fields(b"identikey/group/settle/v1", 7, 9)
    );
    assert_eq!(vectors::head_transcript(&xid, 7, &hash, 9, &nonce), head_t);
    assert_eq!(vectors::grant_digest(&body), digest);
    // A head's age and the 60-second bound.
    assert_eq!(head::age(100, 40), 60);
    assert_eq!(head::age(100, 160), 0);
    assert!(!head::too_far_ahead(100, 160));
    assert!(head::too_far_ahead(100, 161));
    assert!(!head::too_far_ahead(u64::MAX, 0));
    assert!(head::too_far_ahead(0, u64::MAX));
}
