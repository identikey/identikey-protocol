//! An entry built by this crate is byte-identical to the op `identikey-log`
//! encodes and signs for the same content and keys, and `entry_hash` and
//! `sign_digest` agree with what the log crate computes.
//!
//! The log crate's `sign_digest` is the wrapper digest it signs. Its
//! signature is deterministic, so equality of the signature bytes, and the
//! log's signature verifying under our `sign_digest`, is that agreement.

use identikey_group::{
    build::{self, SignedEntry},
    entry::{self, Entry},
    key,
    scenarios::{self, signer, A, B, C},
};
use identikey_log::{codec, sign, Author, Hlc, LogError, Op, Signature};

fn raw(sig: &Signature) -> [u8; 64] {
    match sig {
        Signature::Ed25519(bytes) => *bytes,
        #[allow(unreachable_patterns)]
        _ => panic!("Ed25519 only"),
    }
}

/// The same content as an `identikey-log` op.
fn as_op(content: &build::Content) -> Op {
    Op::new(content.kind.clone(), content.actor, Hlc::new(content.hlc.0, content.hlc.1))
        .with_body(content.body.clone())
        .with_parents(content.parents.iter().copied())
}

fn agree(signed: &SignedEntry, seeds: &[u8]) {
    let content = &signed.content;
    let op = as_op(content);
    let mut log = Author::from_seed(&[seeds[0]; 32]).sign(op.clone()).unwrap();
    for s in &seeds[1..] {
        log = Author::from_seed(&[*s; 32]).counter_sign(log).unwrap();
    }

    // The unsigned bytes, and the content hash.
    assert_eq!(codec::encode(&op).unwrap(), content.entry_bytes());
    assert_eq!(codec::content_hash(&op).unwrap(), content.entry_hash());

    // The signed bytes.
    let ours = signed.to_bytes();
    assert_eq!(codec::encode_signed(&log).unwrap(), ours);

    // The signatures are the same bytes, and each verifies under its key over
    // our sign_digest: the digest the log crate signs is ours.
    let decoded = Entry::decode(&ours).unwrap();
    assert_eq!(decoded.sign_digest, content.sign_digest());
    let mut log_sigs: Vec<[u8; 64]> = log.signatures.iter().map(raw).collect();
    log_sigs.sort_by_key(entry::assertion_digest);
    assert_eq!(log_sigs, decoded.signatures);
    for s in seeds {
        let vk = signer(*s).key().v1().unwrap();
        let theirs = Author::from_seed(&[*s; 32]).sign(op.clone()).unwrap();
        assert!(key::verify_strict(&vk, &decoded.sign_digest, &raw(&theirs.signatures[0])));
    }

    // And the log crate reads back what this crate wrote.
    let back = codec::decode(&ours).unwrap();
    assert_eq!(back.op, op);
    assert_eq!(back.elided, 0);
}

#[test]
fn one_signer_is_byte_identical_to_identikey_log() {
    let g = scenarios::three_owners(1);
    let (signed, _) = g.delegate(scenarios::grant(1), A, &[A]);
    agree(&signed, &[A]);
}

#[test]
fn three_signers_are_byte_identical_to_identikey_log() {
    let g = scenarios::three_owners(2);
    let (signed, _) = g.delegate(scenarios::grant(1), A, &[A, B, C]);
    agree(&signed, &[A, B, C]);
    // Signing order does not matter on either side.
    agree(&signed, &[C, A, B]);
}

#[test]
fn a_founding_entry_is_byte_identical_to_identikey_log() {
    let roster = [
        scenarios::member(A, &[scenarios::OWNER]),
        scenarios::member(B, &[scenarios::OWNER]),
        scenarios::member(C, &[scenarios::OWNER]),
    ];
    let (signed, _) =
        scenarios::founding(&roster, &scenarios::owners_policy(2), scenarios::SALT, A, &[A, B, C]);
    agree(&signed, &[A, B, C]);
}

#[test]
fn the_generic_log_verifier_rejects_what_the_group_verifier_accepts() {
    // `sign::verify` checks every signature against `actor`, so a co-signed
    // group entry never passes it. That is why the group verifier does not
    // call it.
    let g = scenarios::three_owners(2);
    let (signed, _) = g.delegate(scenarios::grant(1), A, &[A, B]);
    assert!(matches!(sign::decode_and_verify(&signed.to_bytes()), Err(LogError::BadSignature)));
    let mut case = g.accepted("interop", "co-signed");
    case.entries.push(scenarios::Presentation::of(&signed));
    assert!(identikey_group::replay(&case.xid, &case.presented()).is_ok());
}
