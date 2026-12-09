//! Committed browser-approval vectors.
//!
//! One test loads the file and runs every case. Another rebuilds the
//! document from the fixed seeds and compares it to the file.

use std::fs;
use std::path::PathBuf;

use identikey_auth::browser_approval::{
    approval_payload, transcript_bytes_from_payload, vector_document, verify_approval,
    ApprovalTranscript,
};
use identikey_auth::key::ClassicalSignature;
use identikey_auth::{ApprovalSignature, ClassicalAlg};

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/standards/vectors/browser-approval-v1/browser-approval-v1.json")
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn sig_of(v: &serde_json::Value) -> ApprovalSignature {
    let bytes = unhex(v["sig"].as_str().unwrap());
    match v["alg"].as_str().unwrap() {
        "ed25519" => ApprovalSignature::Classical(ClassicalSignature {
            alg: ClassicalAlg::Ed25519,
            bytes,
        }),
        "p256" => ApprovalSignature::Classical(ClassicalSignature {
            alg: ClassicalAlg::P256,
            bytes,
        }),
        "ml-dsa-87" => ApprovalSignature::MlDsa87(bytes),
        other => panic!("alg {other}"),
    }
}

#[test]
fn vectors_on_disk_match_the_generator() {
    let generated = vector_document();
    if std::env::var("IDENTIKEY_REGEN_VECTORS").is_ok() {
        fs::write(path(), &generated).expect("write vectors");
    }
    let on_disk = fs::read_to_string(path()).expect("committed vector file");
    assert_eq!(
        on_disk, generated,
        "regenerate the committed file from vector_document()"
    );
}

#[test]
fn every_case_on_disk_loads() {
    let file: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(path()).unwrap()).unwrap();
    assert_eq!(file["format"], "identikey-browser-approval-v1");
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() > 5);
    for case in cases {
        match case["expect"].as_str().unwrap() {
            "ok" => {
                let transcript = unhex(case["transcript"].as_str().unwrap());
                let payload = unhex(case["payload"].as_str().unwrap());
                assert_eq!(approval_payload(&transcript), payload);
                let got = verify_approval(&transcript, &sig_of(&case["sig"]))
                    .unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
                assert_eq!(got.to_bytes(), transcript);
                assert_eq!(transcript_bytes_from_payload(&payload).unwrap(), transcript);
            }
            "reject" => {
                let transcript = unhex(case["transcript"].as_str().unwrap());
                assert!(ApprovalTranscript::from_bytes(&transcript).is_err());
            }
            "reject-payload" => {
                let payload = unhex(case["payload"].as_str().unwrap());
                assert!(transcript_bytes_from_payload(&payload).is_err());
            }
            "reject-signature" => {
                let transcript = unhex(case["transcript"].as_str().unwrap());
                assert!(verify_approval(&transcript, &sig_of(&case["sig"])).is_err());
                if let Some(payload) = case["payload"].as_str() {
                    let payload = unhex(payload);
                    assert_ne!(approval_payload(&transcript), payload);
                    assert!(transcript_bytes_from_payload(&payload).is_err());
                }
            }
            other => panic!("expect {other}"),
        }
    }
}
