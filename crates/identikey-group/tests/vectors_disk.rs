//! The published vectors under `docs/standards/vectors/group-v1/`.
//!
//! One test reads every file from disk and runs every case through `verify`,
//! using nothing but the file. Another regenerates every file in memory and
//! compares it with the file on disk, byte for byte.

use std::{fs, path::PathBuf};

use identikey_group::vectors::{self, VInput};
use serde_json::Value;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/standards/vectors/group-v1")
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn bytes(v: &Value) -> Option<Vec<u8>> { v.as_str().map(unhex) }

fn b32(v: &Value) -> Option<[u8; 32]> { bytes(v).map(|b| b.try_into().expect("32 bytes")) }

#[test]
fn the_files_on_disk_are_what_the_generator_writes() {
    let files = vectors::files();
    let mut expected: Vec<String> = files.iter().map(|f| vectors::file_name(f.slot)).collect();
    expected.sort();
    let mut on_disk: Vec<String> = fs::read_dir(dir())
        .expect("vector directory")
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".json"))
        .collect();
    on_disk.sort();
    assert_eq!(on_disk, expected, "regenerate with the group-vectors example");
    for f in &files {
        let disk = fs::read_to_string(dir().join(vectors::file_name(f.slot))).unwrap();
        assert!(disk == vectors::render(f), "{} differs from the generator", f.slot);
    }
}

#[test]
fn every_case_on_disk_runs_through_verify() {
    let mut failures = Vec::new();
    let mut count = 0;
    for entry in fs::read_dir(dir()).expect("vector directory") {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let file: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(file["format"], vectors::FORMAT);
        let slot = file["slot"].as_str().unwrap().to_owned();
        assert_eq!(path.file_stem().unwrap().to_str().unwrap(), slot);
        for case in file["cases"].as_array().unwrap() {
            count += 1;
            let name = case["name"].as_str().unwrap();
            let mut prior: Option<Vec<u8>> = None;
            for (i, step) in case["steps"].as_array().unwrap().iter().enumerate() {
                let inp = &step["input"];
                let input = VInput {
                    xid: b32(&inp["xid"]).unwrap(),
                    bundle: bytes(&inp["bundle"]).unwrap(),
                    stored: bytes(&inp["stored"]),
                    now: inp["now"].as_u64().unwrap(),
                    nonce: b32(&inp["nonce"]),
                    grant: bytes(&inp["grant"]),
                    cap: inp["cap"].as_u64(),
                };
                if !inp["cap"].is_null() && input.cap.is_none() {
                    failures.push(format!("{slot} / {name} / {i}: cap is not a number"));
                }
                // The first step's record is given: none, or one made by hand.
                if i > 0 && input.stored != prior {
                    failures.push(format!(
                        "{slot} / {name} / {i}: stored input is not the prior step's"
                    ));
                }
                let got = match vectors::call(&input) {
                    Ok(o) => vectors::outcome_expect(&o),
                    Err(e) => {
                        failures.push(format!("{slot} / {name} / {i}: {e}"));
                        break;
                    }
                };
                let mut text = String::new();
                vectors::expect_json(&got).write(&mut text, 0);
                let got_json: Value = serde_json::from_str(&text).unwrap();
                if got_json != step["expect"] {
                    failures.push(format!(
                        "{slot} / {name} / {i}:\n  expected {}\n  got      {}",
                        step["expect"], got_json
                    ));
                }
                prior = bytes(&step["expect"]["stored"]);
            }
        }
    }
    assert!(count > 0);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
