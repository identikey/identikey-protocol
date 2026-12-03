//! The client cases of the profile's section 11, and the flows end to end,
//! against the in-memory registrar and witness.

use std::sync::Arc;

use identikey_group::{
    Policy, Reason, Rule, Rules, Threshold, Verdict, build::Signer, entry::Entry, grant,
};
use identikey_group_client::{
    flow::{self, Change, Check, Client, Current, ReadOpts},
    memory::Memory,
    model,
    store::Home,
    wire::{self, Status},
};

const WITNESS: [u8; 32] = [200; 32];
const NEW_WITNESS: [u8; 32] = [201; 32];

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32])
}

fn rule(k: u64) -> Rule {
    Rule::new(Threshold::Number(k), "owner")
}

fn rules(k: u64) -> Rules {
    Rules {
        roster: rule(k),
        policy: rule(k),
        delegate: Some(rule(k)),
        revoke: Some(rule(k)),
    }
}

struct Fixture {
    mem: Arc<Memory>,
    _dir: tempfile::TempDir,
    home: Home,
}

impl Fixture {
    fn new() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        Fixture {
            mem: Memory::new(WITNESS),
            home: Home::new(dir.path()),
            _dir: dir,
        }
    }

    fn client(&self) -> Client<'_> {
        Client {
            home: self.home.clone(),
            transport: &*self.mem,
            registrar: Some("mem://op/r".into()),
            witness: Some("mem://op/w".into()),
            operator: None,
        }
    }

    /// Found a group with owners from seeds, every owner signing, and
    /// settle it.
    fn found(&self, owners: &[u8], k: u64, exit: Option<u8>) -> [u8; 32] {
        let roster = owners
            .iter()
            .map(|n| model::member([*n; 32], vec![signer(*n).key()], vec!["owner".into()]))
            .collect();
        let policy = Policy::v1(
            rules(k),
            self.mem.witness_key(),
            exit.map(|e| signer(e).key()),
        );
        let signers: Vec<Signer> = owners.iter().map(|n| signer(*n)).collect();
        let refs: Vec<&Signer> = signers.iter().collect();
        let (xid, p) = flow::found(roster, policy, signer(owners[0]).public(), &refs);
        let c = self.client();
        assert!(matches!(
            flow::check(&xid, None, &p).unwrap(),
            Check::Approved(_)
        ));
        c.settle(&xid, None, &p, &mut Vec::new()).unwrap();
        xid
    }

    fn current(&self, xid: &[u8; 32]) -> Current {
        self.client()
            .read(
                xid,
                &ReadOpts {
                    fresh: true,
                    repair: true,
                    ..Default::default()
                },
            )
            .unwrap()
            .current()
            .unwrap()
    }

    /// Propose a change signed by `signers`, settle it, and return the new
    /// current state.
    fn apply(&self, xid: &[u8; 32], change: Change, actor: u8, signers: &[u8]) -> Current {
        let cur = self.current(xid);
        let s: Vec<Signer> = signers.iter().map(|n| signer(*n)).collect();
        let refs: Vec<&Signer> = s.iter().collect();
        let p = flow::build(
            xid,
            &cur,
            &change,
            flow::now() + 3600,
            signer(actor).public(),
            &refs,
        );
        let c = self.client();
        c.submit(xid, &p).unwrap();
        c.settle(xid, Some(&cur), &p, &mut Vec::new()).unwrap();
        self.current(xid)
    }
}

#[test]
fn model_builds_every_kind_the_crate_approves() {
    let f = Fixture::new();
    let xid = f.found(&[1, 2], 2, Some(99));
    // Roster: add a member, signed by both owners and the new key.
    let new = model::member([3; 32], vec![signer(3).key()], vec!["owner".into()]);
    let cur = f.apply(
        &xid,
        Change::Roster {
            set: vec![new],
            drop: vec![],
        },
        1,
        &[1, 2, 3],
    );
    assert_eq!(cur.state.roster.len(), 3);
    // Delegate and revoke.
    let g = [7u8; 32];
    let cur = f.apply(&xid, Change::Delegate(g), 1, &[1, 2]);
    assert_eq!(cur.state.grants, vec![g]);
    let g2 = [8u8; 32];
    let cur = f.apply(&xid, Change::Delegate(g2), 2, &[1, 2]);
    let mut policy = cur.state.policy.clone();
    policy.rules.delegate = None;
    let cur = f.apply(
        &xid,
        Change::Policy {
            policy,
            keep: vec![g2],
        },
        1,
        &[1, 2],
    );
    assert_eq!(cur.state.grants, vec![g2]);
    let cur = f.apply(&xid, Change::Revoke(g2), 1, &[1, 2]);
    assert!(cur.state.grants.is_empty());
    // Drop a member.
    let cur = f.apply(
        &xid,
        Change::Roster {
            set: vec![],
            drop: vec![[3; 32]],
        },
        1,
        &[1, 2],
    );
    assert_eq!(cur.state.roster.len(), 2);
    // Every settled body reads back exactly.
    let (entries, _) = wire::bundle_members(&f.home.bundle(&xid).unwrap().unwrap()).unwrap();
    for e in entries {
        let entry = Entry::decode(&e.op).unwrap();
        assert_eq!(
            model::body_bytes(&model::read_body(&entry).unwrap()),
            entry.body
        );
    }
}

#[test]
fn client_verifies() {
    // A registrar whose last entry carries a receipt that is not a
    // settlement record. Its tip says sequence 1; the verifier says pending.
    let f = Fixture::new();
    let xid = f.found(&[1], 1, Some(99));
    let cur = f.apply(&xid, Change::Delegate([4; 32]), 1, &[1]);
    assert_eq!(cur.seq, 1);
    let log = wire::bundle_members(&f.client().registrar().unwrap().log(&xid).unwrap())
        .unwrap()
        .0;
    let mut bad = log.clone();
    bad[1].receipt[0] ^= 1;
    let bundle = identikey_group::build::bundle(bad, vec![], None);
    let other = Fixture::new();
    let read = other
        .client()
        .read(
            &xid,
            &ReadOpts {
                bundle: Some(bundle),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(
        matches!(read.outcome.verdict, Verdict::Pending(_)),
        "{:?}",
        read.outcome.verdict
    );
    assert!(read.current().is_err());
}

#[test]
fn client_nonce_head() {
    let f = Fixture::new();
    let xid = f.found(&[1], 1, None);
    let read = f
        .client()
        .read(
            &xid,
            &ReadOpts {
                fresh: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(read.outcome.may_proceed(60));
    assert!(read.current().unwrap().fresh);
    // Without asking the witness there is no current head.
    let read = f.client().read(&xid, &ReadOpts::default()).unwrap();
    assert!(!read.outcome.may_proceed(60));
}

#[test]
fn client_head_past_chain() {
    let f = Fixture::new();
    let xid = f.found(&[1], 1, None);
    // Three entries the witness settles that never reach the registrar.
    let witness_only = Client {
        registrar: None,
        ..f.client()
    };
    let mut cur = f.current(&xid);
    for g in 0..3u8 {
        let p = flow::build(
            &xid,
            &cur,
            &Change::Delegate([g + 10; 32]),
            flow::now() + 600,
            signer(1).public(),
            &[&signer(1)],
        );
        let s = witness_only
            .settle(&xid, Some(&cur), &p, &mut Vec::new())
            .unwrap();
        let applied = flow::check_settled(&xid, Some(&cur), &s).unwrap();
        cur = Current {
            seq: applied.seq,
            entry_hash: *applied.entry_hash(),
            state: applied.state,
            fresh: false,
        };
    }
    assert_eq!(f.mem.registrar_len(&xid), 1);
    assert_eq!(f.mem.witness_len(&xid), 4);
    let read = f
        .client()
        .read(
            &xid,
            &ReadOpts {
                fresh: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(
        read.notes
            .iter()
            .any(|n| n.contains("relayed sequences 1 to 3")),
        "{:?}",
        read.notes
    );
    assert_eq!(f.mem.registrar_len(&xid), 4);
    assert!(read.outcome.may_proceed(60));
    assert_eq!(read.current().unwrap().seq, 3);
}

#[test]
fn client_signs_own_digest() {
    let f = Fixture::new();
    let xid = f.found(&[1, 2], 2, None);
    let cur = f.current(&xid);
    let p = flow::build(
        &xid,
        &cur,
        &Change::Delegate([5; 32]),
        flow::now() + 600,
        signer(1).public(),
        &[&signer(1)],
    );
    let view = f.client().submit(&xid, &p).unwrap();
    assert_eq!(view.status, Status::Open);
    // The registrar now serves another op under that entry hash.
    let other = flow::build(
        &xid,
        &cur,
        &Change::Delegate([6; 32]),
        flow::now() + 600,
        signer(1).public(),
        &[&signer(1)],
    );
    f.mem.tamper_proposal(&xid, &view.entry, other.op);
    let served = f.client().fetch_proposal(&xid, &view.entry).unwrap();
    let err = flow::inspect(&xid, Some(&cur), &served.proposal(), Some(view.entry)).unwrap_err();
    assert!(err.to_string().contains("not signing"), "{err}");
}

#[test]
fn client_tip_rollback() {
    let f = Fixture::new();
    let xid = f.found(&[1], 1, None);
    for g in 0..3u8 {
        f.apply(&xid, Change::Delegate([g + 20; 32]), 1, &[1]);
    }
    let before = f.home.record(&xid).unwrap().unwrap();
    assert_eq!(before.tip.unwrap().seq, 3);
    f.mem.truncate_registrar(&xid, 3);
    // Without repair: refused, record kept.
    let read = f.client().read(&xid, &ReadOpts::default()).unwrap();
    assert!(read.tip_refused);
    assert!(matches!(&read.outcome.verdict, Verdict::Reject(r) if r.reason == Reason::TipRollback));
    assert_eq!(f.home.record(&xid).unwrap().unwrap().tip, before.tip);
    // With repair: the kept entries are delivered, and the log verifies.
    let read = f
        .client()
        .read(
            &xid,
            &ReadOpts {
                repair: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(read.tip_refused);
    assert_eq!(f.mem.registrar_len(&xid), 4);
    assert!(matches!(read.outcome.verdict, Verdict::Accept(_)));
}

#[test]
fn approve_by_signature_route_then_exit() {
    let f = Fixture::new();
    let xid = f.found(&[1, 2], 2, Some(99));
    let c = f.client();
    let cur = f.current(&xid);
    // A witness-only replacement, proposed by owner 1.
    let new_key = f.mem.add_witness_key(NEW_WITNESS);
    let mut policy = cur.state.policy.clone();
    policy.witness = new_key.clone();
    let p = flow::build(
        &xid,
        &cur,
        &Change::Policy {
            policy,
            keep: vec![],
        },
        flow::now() + 600,
        signer(1).public(),
        &[&signer(1)],
    );
    let view = c.submit(&xid, &p).unwrap();
    // Owner 2 fetches it, inspects it, and signs the digest it computes.
    let served = c.fetch_proposal(&xid, &view.entry).unwrap();
    let seen = flow::inspect(&xid, Some(&cur), &served.proposal(), Some(served.entry)).unwrap();
    assert!(matches!(seen.check, Check::Open(_)));
    assert!(seen.touches_independence());
    let sig = flow::signature(&seen.entry, &signer(2));
    let view = c.post_signature(&xid, &served.entry, &sig).unwrap();
    assert_eq!(view.status, Status::Approved);
    // The exit key fires it.
    let settled =
        flow::exit_settled(&xid, &cur, &view.proposal(), &signer(99), flow::now()).unwrap();
    let mut notes = Vec::new();
    c.deliver(&xid, &settled, &mut notes).unwrap();
    assert_eq!(
        notes,
        vec!["registrar: chain".to_string(), "witness: chain".to_string()]
    );
    let read = c.read(&xid, &ReadOpts::default()).unwrap();
    assert_eq!(read.current().unwrap().state.policy.witness, new_key);
    // A wrong key is not the exit key.
    assert!(flow::exit_settled(&xid, &cur, &view.proposal(), &signer(98), flow::now()).is_err());
}

#[test]
fn file_merge_keeps_wire_order() {
    let f = Fixture::new();
    let xid = f.found(&[1, 2, 3], 3, None);
    let cur = f.current(&xid);
    let p = flow::build(
        &xid,
        &cur,
        &Change::Delegate([9; 32]),
        flow::now() + 600,
        signer(1).public(),
        &[&signer(1)],
    );
    let mut q = p.clone();
    for n in [3u8, 2] {
        let e = Entry::decode(&q.op).unwrap();
        let s = flow::signature(&e, &signer(n));
        q = flow::merge(&q, s.sig, s.key).unwrap();
    }
    assert!(matches!(
        flow::check(&xid, Some(&cur), &q).unwrap(),
        Check::Approved(_)
    ));
    // Merging the same signature again changes nothing.
    let e = Entry::decode(&q.op).unwrap();
    let s = flow::signature(&e, &signer(2));
    assert_eq!(flow::merge(&q, s.sig, s.key).unwrap(), q);
    let _ = grant::GRANT_LABEL;
}

#[test]
fn custody_only_adds_to_held() {
    let f = Fixture::new();
    let xid = f.found(&[1], 1, Some(99));
    let cur = f.current(&xid);
    let c = f.client();
    f.mem.set_held(vec![signer(1).key()]);
    let r = c.independence(&cur.state, true, &mut Vec::new()).unwrap();
    assert_eq!(r.result.as_str(), "dependent");
    f.mem.set_held(vec![]);
    let r = c.independence(&cur.state, true, &mut Vec::new()).unwrap();
    assert_eq!(r.result.as_str(), "dependent");
}

#[test]
fn http_server_round_trip() {
    let mem = Memory::new(WITNESS);
    let served = mem.serve().unwrap();
    let http = identikey_group_client::transport::Http::new();
    let dir = tempfile::tempdir().unwrap();
    let c = Client {
        home: Home::new(dir.path()),
        transport: &http,
        registrar: Some(served.registrar()),
        witness: Some(served.witness()),
        operator: None,
    };
    let roster = vec![model::member(
        [1; 32],
        vec![signer(1).key()],
        vec!["owner".into()],
    )];
    let (xid, p) = flow::found(
        roster,
        Policy::v1(rules(1), mem.witness_key(), None),
        signer(1).public(),
        &[&signer(1)],
    );
    c.settle(&xid, None, &p, &mut Vec::new()).unwrap();
    let read = c
        .read(
            &xid,
            &ReadOpts {
                fresh: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(read.outcome.may_proceed(60));
    assert_eq!(
        c.witness().unwrap().service().unwrap().keys,
        vec![mem.witness_key()]
    );
    let e = c.registrar().unwrap().group(&[0; 32]).unwrap_err();
    assert_eq!(e.name(), "unknown-group");
}
