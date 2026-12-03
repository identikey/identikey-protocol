//! `ikey group` end to end: the binary against the in-process registrar and
//! witness of `identikey-group-service-v1`, over loopback HTTP.

use std::{path::Path, process::Command, sync::Arc};

use identikey_group_client::{
    memory::{Memory, Served},
    wire,
};
use serde_json::Value;

const PASSWORD: &str = "group-test-password";

struct World {
    _dir: tempfile::TempDir,
    wallet: String,
    home: String,
    mem: Arc<Memory>,
    served: Served,
}

impl World {
    fn new() -> World {
        let dir = tempfile::tempdir().unwrap();
        let mem = Memory::new([200; 32]);
        let served = mem.serve().unwrap();
        let w = World {
            wallet: dir.path().join("wallet.ikey").display().to_string(),
            home: dir.path().join("home").display().to_string(),
            _dir: dir,
            mem,
            served,
        };
        for name in ["alice", "bob", "carol", "dave", "erin"] {
            let o = w.ikey(&["identity", "new", "--name", name, "--no-pq"]);
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        }
        w
    }

    fn ikey(&self, args: &[&str]) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_ikey"))
            .arg("--wallet")
            .arg(&self.wallet)
            .args(args)
            .env("IDENTIKEY_WALLET_PASSWORD", PASSWORD)
            .env("IDENTIKEY_NO_KEYCHAIN", "1")
            .env("IKEY_GROUP_HOME", &self.home)
            .env("IKEY_REGISTRAR", self.served.registrar())
            .env("IKEY_WITNESS", self.served.witness())
            .env_remove("IKEY_OPERATOR")
            .output()
            .unwrap()
    }

    /// `ikey group ... --json --yes`, which must exit with `code`.
    fn group_code(&self, code: i32, args: &[&str]) -> Value {
        let mut all = vec!["group", "--json", "--yes"];
        all.extend_from_slice(args);
        let o = self.ikey(&all);
        let out = String::from_utf8_lossy(&o.stdout);
        assert_eq!(
            o.status.code(),
            Some(code),
            "ikey {all:?}\nstdout: {out}\nstderr: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        serde_json::from_str(out.trim()).unwrap_or_else(|e| panic!("{e}: {out}"))
    }

    fn group(&self, args: &[&str]) -> Value {
        self.group_code(0, args)
    }
}

fn s(v: &Value, k: &str) -> String {
    v[k].as_str()
        .unwrap_or_else(|| panic!("no {k} in {v}"))
        .to_owned()
}

fn member_xid(n: u8) -> String {
    wire::b58(&[n; 32])
}

/// Keys of a member as the verified state shows them.
fn keys_of(state: &Value, xid: &str) -> Vec<String> {
    state["roster"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["xid"] == xid)
        .unwrap_or_else(|| panic!("{xid} not in {state}"))["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k.as_str().unwrap().to_owned())
        .collect()
}

fn verdict(v: &Value) -> &str {
    v["verdict"]["verdict"].as_str().unwrap_or("")
}

#[test]
fn found_propose_approve_add_key_exit() {
    let w = World::new();
    let (x1, x2, x3) = (member_xid(1), member_xid(2), member_xid(3));
    let m1 = format!("{x1}:owner:@alice");
    let m2 = format!("{x2}:owner:@bob");

    // Found with two owners: alice proposes, so the founding proposal is
    // open until bob's key signs it (§8.5).
    let f = w.group(&[
        "found",
        "--policy",
        "2/owner",
        "--roster",
        "1/owner",
        "--delegate",
        "1/owner",
        "--revoke",
        "1/owner",
        "--member",
        &m1,
        "--member",
        &m2,
        "--exit-key",
        "@carol",
        "--as",
        "alice",
    ]);
    let xid = s(&f, "xid");
    assert_eq!(s(&f, "status"), "open");
    let founding = s(&f, "entry");
    let a = w.group(&["approve", &xid, &founding, "--as", "bob"]);
    assert_eq!(s(&a, "status"), "approved");
    assert_eq!(verdict(&a), "accept", "{a}");

    // Show keeps the verifier's record, and the state has both owners.
    let shown = w.group(&["show", &xid]);
    assert_eq!(verdict(&shown), "accept");
    assert_eq!(shown["stored_tip"]["seq"], 0);
    let alice = keys_of(&shown["state"], &x1);
    let bob = keys_of(&shown["state"], &x2);
    assert!(shown["state"]["exit"].as_str().is_some());
    let record = Path::new(&w.home)
        .join("groups")
        .join(&xid)
        .join("record.cbor");
    assert!(record.exists());

    // The operator holds both owners' keys: the policy rule (2/owner)
    // cannot be met without it.
    w.mem.set_held(
        alice
            .iter()
            .chain(bob.iter())
            .map(|k| wire::key_from_b58(k).unwrap())
            .collect(),
    );
    let i = w.group(&["independence", &xid]);
    assert_eq!(i["independence"]["result"], "dependent", "{i}");
    assert_eq!(i["independence"]["exit"], "unknown");

    // A grant and its revocation: 1/owner, so each settles on alice's word.
    let digest = wire::b58(&[77; 32]);
    let g = w.group(&[
        "propose", "grant", &xid, "--digest", &digest, "--as", "alice",
    ]);
    assert_eq!(s(&g, "status"), "approved");
    assert_eq!(verdict(&g), "accept");
    let shown = w.group(&["show", &xid]);
    assert_eq!(shown["state"]["grants"][0], digest.as_str());
    let r = w.group(&[
        "propose", "revoke", &xid, "--digest", &digest, "--as", "alice",
    ]);
    assert_eq!(verdict(&r), "accept", "{r}");

    // A roster entry adding erin: erin's added key signs it, and since it
    // adds a seat to the policy rule's role, the policy rule's guard needs
    // bob as well.
    let m3 = format!("{x3}:owner:@erin");
    let open = w.group(&[
        "propose",
        "roster",
        &xid,
        "--set",
        &m3,
        "--as",
        "alice",
        "--sign-with",
        "erin",
    ]);
    assert_eq!(s(&open, "check"), "open:guard-not-met", "{open}");
    let ro = w.group(&["approve", &xid, &s(&open, "entry"), "--as", "bob"]);
    assert_eq!(verdict(&ro), "accept", "{ro}");

    // A policy entry (2/owner) is open on alice's signature; bob approves.
    let p = w.group(&[
        "propose", "policy", &xid, "--policy", "1/owner", "--as", "alice",
    ]);
    assert_eq!(s(&p, "status"), "open");
    let pa = w.group(&["approve", &xid, &s(&p, "entry"), "--as", "bob"]);
    assert_eq!(verdict(&pa), "accept", "{pa}");

    // Add dave's key, held outside, to alice's seat. Now one seat is
    // outside and the rule is 1/owner: independent.
    let k = w.group(&[
        "add-key",
        &xid,
        "--member",
        &x1,
        "--key",
        "dave",
        "--outside",
        "--as",
        "alice",
    ]);
    assert_eq!(verdict(&k), "accept", "{k}");
    let shown = w.group(&["show", &xid]);
    assert_eq!(keys_of(&shown["state"], &x1).len(), 2);
    assert_eq!(shown["independence"]["result"], "independent", "{shown}");

    // Exit: a witness-only replacement, approved but not settled, then
    // settled with carol's exit key.
    let new_witness = wire::key_b58(&w.mem.add_witness_key([201; 32]));
    let rp = w.group(&[
        "propose",
        "policy",
        &xid,
        "--witness-key",
        &new_witness,
        "--as",
        "alice",
        "--no-settle",
    ]);
    assert_eq!(s(&rp, "status"), "approved");
    let before = shown["state"]["seq"].as_u64().unwrap();
    let e = w.group(&["exit", &xid, &s(&rp, "entry"), "--with", "carol"]);
    assert_eq!(verdict(&e), "accept", "{e}");
    assert_eq!(e["tip"]["seq"].as_u64().unwrap(), before + 1);
    assert_eq!(e["other_approved"].as_array().unwrap().len(), 0);
    let shown = w.group(&["show", &xid, "--no-fresh"]);
    assert_eq!(shown["state"]["witness"], new_witness.as_str());
}

#[test]
fn verify_refuses_a_log_without_the_stored_tip() {
    let w = World::new();
    let m1 = format!("{}:owner:@alice", member_xid(1));
    let f = w.group(&[
        "found",
        "--policy",
        "1/owner",
        "--roster",
        "1/owner",
        "--member",
        &m1,
        "--exit-key",
        "@carol",
        "--as",
        "alice",
    ]);
    let xid = s(&f, "xid");
    assert_eq!(verdict(&f), "accept", "{f}");
    w.group(&[
        "propose",
        "roster",
        &xid,
        "--set",
        &format!("{}:owner:@bob", member_xid(2)),
        "--as",
        "alice",
        "--sign-with",
        "bob",
    ]);
    let ok = w.group(&["verify", &xid]);
    assert_eq!(ok["stored_tip"]["seq"], 1);

    // The registrar loses the last entry: its log lacks the stored tip.
    let x = wire::from_b58_32(&xid).unwrap();
    w.mem.truncate_registrar(&x, 1);
    let bad = w.group_code(2, &["verify", &xid, "--no-repair"]);
    assert_ne!(verdict(&bad), "accept", "{bad}");
    assert_eq!(bad["stored_tip"]["seq"], 1, "the record keeps its tip");

    // Without --no-repair the client delivers the entries it kept.
    let fixed = w.group(&["verify", &xid]);
    assert_eq!(verdict(&fixed), "accept", "{fixed}");
    assert_eq!(w.mem.registrar_len(&x), 2);
}

#[test]
fn independence_is_dependent_when_the_operator_holds_the_rule() {
    let w = World::new();
    let m1 = format!("{}:owner:@alice", member_xid(1));
    let f = w.group(&[
        "found",
        "--policy",
        "1/owner",
        "--roster",
        "1/owner",
        "--member",
        &m1,
        "--exit-key",
        "@carol",
        "--as",
        "alice",
    ]);
    let xid = s(&f, "xid");
    let shown = w.group(&["show", &xid]);
    let alice = keys_of(&shown["state"], &member_xid(1));
    // Nothing known: not shown.
    assert_eq!(shown["independence"]["result"], "not-shown", "{shown}");

    w.mem.set_held(vec![wire::key_from_b58(&alice[0]).unwrap()]);
    let i = w.group(&["independence", &xid]);
    assert_eq!(i["independence"]["result"], "dependent", "{i}");

    // The person's own statement that a key is outside makes it so; the
    // operator's answer only ever adds to H.
    let op = s(&i, "operator");
    w.group(&["--operator", &op, "keys", "own", "carol"]);
    w.mem.set_held(vec![]);
    let i = w.group(&["independence", &xid]);
    assert_eq!(
        i["independence"]["result"], "dependent",
        "H keeps alice: {i}"
    );
    assert_eq!(i["independence"]["exit"], "outside", "{i}");
    w.group(&["--operator", &op, "keys", "unheld", &alice[0]]);
    w.group(&["--operator", &op, "keys", "own", "alice"]);
    let i = w.group(&["independence", &xid]);
    assert_eq!(i["independence"]["result"], "independent", "{i}");
}

#[test]
fn founding_without_an_exit_key_says_so() {
    let w = World::new();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("found.cbor");
    let m1 = format!("{}:owner:@alice", member_xid(1));
    let m2 = format!("{}:owner:@bob", member_xid(2));
    let o = w.ikey(&[
        "group",
        "--yes",
        "found",
        "--policy",
        "1/owner",
        "--roster",
        "1/owner",
        "--member",
        &m1,
        "--member",
        &m2,
        "--no-exit",
        "--as",
        "alice",
        "--out",
        file.to_str().unwrap(),
    ]);
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success(),
        "{out}{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(out.contains("no exit key"), "{out}");
    assert!(out.contains("cannot leave it"), "{out}");
    assert!(file.exists());

    // Bob signs the founding proposal file; then it is approved.
    let xid = out
        .lines()
        .find_map(|l| l.strip_prefix("group "))
        .unwrap()
        .to_owned();
    let a = w.group(&[
        "approve",
        &xid,
        "--in",
        file.to_str().unwrap(),
        "--as",
        "bob",
    ]);
    assert_eq!(s(&a, "status"), "approved", "{a}");
    let st = w.group(&["settle", &xid, "--in", file.to_str().unwrap()]);
    assert_eq!(verdict(&st), "accept", "{st}");
}

#[test]
fn signing_without_a_terminal_needs_yes() {
    let w = World::new();
    let m1 = format!("{}:owner:@alice", member_xid(1));
    let o = w.ikey(&[
        "group",
        "found",
        "--policy",
        "1/owner",
        "--roster",
        "1/owner",
        "--member",
        &m1,
        "--exit-key",
        "@carol",
        "--as",
        "alice",
    ]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("--yes"));
    // And no rule is assumed.
    let o = w.ikey(&[
        "group",
        "--yes",
        "found",
        "--member",
        &m1,
        "--exit-key",
        "@carol",
        "--as",
        "alice",
    ]);
    assert!(!o.status.success());
}
