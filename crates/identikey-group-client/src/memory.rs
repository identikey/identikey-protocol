//! An in-memory registrar and witness that speak the profile, for tests.
//!
//! It is not a server product. It keeps the routes' order of checks where a
//! client can tell the difference, and leaves out what a client test does
//! not need: witness recovery, findings at the witness (a delivered rival is
//! answered `ignored`), admission, receipt inspection, and operator limits.
//! Both roles answer `unreadable` first, by `identikey_group::why_unreadable`.
//!
//! [`Memory::serve`] puts both on loopback HTTP, the registrar at
//! `{base}/r` and the witness at `{base}/w`: two base URLs. [`Memory`] is
//! also a [`Transport`] for in-process use.

use std::{
    collections::{BTreeMap, HashMap},
    io::Read as _,
    sync::{Arc, Mutex, MutexGuard},
};

use identikey_group::{
    Applied, Key, Settled, State,
    build::{self, Signer},
    bundle::Bundle,
    entry::{self, Entry},
    settle::By,
};

use crate::{
    flow::{self, Check, Current, FlowError},
    transport::{Method, Response, Transport, TransportError},
    wire::{
        self, ErrorBody, GroupView, Placed, PlacedAs, Proposal, ProposalList, ProposalView,
        Service, Status, Tip,
    },
};

struct Link {
    settled: Settled,
    applied: Applied,
}

#[derive(Default)]
struct RegGroup {
    chain: Vec<Link>,
    rivals: Vec<Settled>,
    proposals: BTreeMap<[u8; 32], Prop>,
}

#[derive(Clone)]
struct Prop {
    proposal: Proposal,
    seq: u64,
    parent: Option<[u8; 32]>,
    exp: Option<u64>,
}

#[derive(Default)]
struct WitGroup {
    chain: Vec<Link>,
}

struct Inner {
    witness_keys: Vec<Signer>,
    held: Vec<Key>,
    registrar: HashMap<[u8; 32], RegGroup>,
    witness: HashMap<[u8; 32], WitGroup>,
    clock: Option<u64>,
}

/// The server. Cheap to share: clone the `Arc`.
pub struct Memory {
    inner: Mutex<Inner>,
}

/// A running loopback HTTP server.
pub struct Served {
    pub memory: Arc<Memory>,
    pub base: String,
}

impl Served {
    pub fn registrar(&self) -> String {
        format!("{}/r", self.base)
    }

    pub fn witness(&self) -> String {
        format!("{}/w", self.base)
    }
}

type Answer = (u16, Vec<u8>);

fn err(status: u16, e: ErrorBody) -> Answer {
    (status, e.to_bytes())
}

fn named(status: u16, name: &str) -> Answer {
    err(status, ErrorBody::new(name))
}

fn with_tip(status: u16, name: &str, tip: Option<Tip>) -> Answer {
    err(
        status,
        ErrorBody {
            tip,
            ..ErrorBody::new(name)
        },
    )
}

fn rejected(reason: &str) -> Answer {
    err(
        422,
        ErrorBody {
            reason: Some(reason.into()),
            ..ErrorBody::new("entry-rejected")
        },
    )
}

fn flow_answer(e: FlowError) -> Answer {
    match e {
        FlowError::Rejected(r) => rejected(r.name()),
        FlowError::Refused(m) if m.starts_with("not a settlement record: ") => err(
            422,
            ErrorBody {
                reason: Some(m.trim_start_matches("not a settlement record: ").into()),
                ..ErrorBody::new("not-settled")
            },
        ),
        other => err(
            422,
            ErrorBody {
                detail: Some(other.to_string()),
                ..ErrorBody::new("entry-rejected")
            },
        ),
    }
}

fn tip_of(chain: &[Link]) -> Option<Tip> {
    chain.last().map(|l| Tip {
        seq: l.applied.seq,
        entry: *l.applied.entry_hash(),
    })
}

fn current_at(chain: &[Link], i: usize) -> Current {
    let l = &chain[i];
    Current {
        seq: l.applied.seq,
        entry_hash: *l.applied.entry_hash(),
        state: l.applied.state.clone(),
        fresh: false,
    }
}

fn index_of(chain: &[Link], h: &[u8; 32]) -> Option<usize> {
    chain.iter().position(|l| l.applied.entry_hash() == h)
}

fn ok(status: u16, body: Vec<u8>) -> Answer {
    (status, body)
}

impl Memory {
    /// A server whose witness holds the key from `seed`.
    pub fn new(seed: [u8; 32]) -> Arc<Memory> {
        Arc::new(Memory {
            inner: Mutex::new(Inner {
                witness_keys: vec![Signer::from_seed(&seed)],
                held: Vec::new(),
                registrar: HashMap::new(),
                witness: HashMap::new(),
                clock: None,
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The witness key the server signs with first.
    pub fn witness_key(&self) -> Key {
        self.lock().witness_keys[0].key()
    }

    /// Give the witness another key.
    pub fn add_witness_key(&self, seed: [u8; 32]) -> Key {
        let s = Signer::from_seed(&seed);
        let k = s.key();
        self.lock().witness_keys.push(s);
        k
    }

    /// The keys the operator says it holds on the custody route.
    pub fn set_held(&self, keys: Vec<Key>) {
        self.lock().held = keys;
    }

    /// Fix the servers' clock (Unix seconds); `None` for the system clock.
    pub fn set_clock(&self, t: Option<u64>) {
        self.lock().clock = t;
    }

    /// Test hook: the registrar forgets the end of a chain, which an honest
    /// registrar never does (profile 5.2 rule 2).
    pub fn truncate_registrar(&self, xid: &[u8; 32], len: usize) {
        if let Some(g) = self.lock().registrar.get_mut(xid) {
            g.chain.truncate(len);
        }
    }

    /// Test hook: replace the `op` of a stored proposal.
    pub fn tamper_proposal(&self, xid: &[u8; 32], entry: &[u8; 32], op: Vec<u8>) {
        if let Some(p) = self
            .lock()
            .registrar
            .get_mut(xid)
            .and_then(|g| g.proposals.get_mut(entry))
        {
            p.proposal.op = op;
        }
    }

    /// The registrar's chain length for a group.
    pub fn registrar_len(&self, xid: &[u8; 32]) -> usize {
        self.lock().registrar.get(xid).map_or(0, |g| g.chain.len())
    }

    /// The witness's chain length for a group.
    pub fn witness_len(&self, xid: &[u8; 32]) -> usize {
        self.lock().witness.get(xid).map_or(0, |g| g.chain.len())
    }

    /// Serve both roles on `127.0.0.1` at a free port, in a thread.
    pub fn serve(self: &Arc<Memory>) -> std::io::Result<Served> {
        let server = tiny_http::Server::http("127.0.0.1:0").map_err(std::io::Error::other)?;
        let port = server
            .server_addr()
            .to_ip()
            .map(|a| a.port())
            .ok_or_else(|| std::io::Error::other("no port"))?;
        let me = Arc::clone(self);
        std::thread::spawn(move || {
            for mut req in server.incoming_requests() {
                let method = match req.method() {
                    tiny_http::Method::Get => Some(Method::Get),
                    tiny_http::Method::Post => Some(Method::Post),
                    _ => None,
                };
                let mut body = Vec::new();
                let read = req
                    .as_reader()
                    .take(wire::MAX_REQUEST as u64 + 1)
                    .read_to_end(&mut body);
                let (status, out) = match (method, read) {
                    (Some(m), Ok(_)) if body.len() <= wire::MAX_REQUEST => me.handle(
                        m,
                        req.url(),
                        if m == Method::Post { Some(&body) } else { None },
                    ),
                    _ => named(400, "malformed"),
                };
                let resp = tiny_http::Response::from_data(out)
                    .with_status_code(status)
                    .with_header(
                        tiny_http::Header::from_bytes(
                            &b"Content-Type"[..],
                            &b"application/cbor"[..],
                        )
                        .expect("header"),
                    )
                    .with_header(
                        tiny_http::Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..])
                            .expect("header"),
                    );
                let _ = req.respond(resp);
            }
        });
        Ok(Served {
            memory: Arc::clone(self),
            base: format!("http://127.0.0.1:{port}"),
        })
    }

    /// Answer one request. `path` starts at `/r` or `/w`.
    pub fn handle(&self, method: Method, path: &str, body: Option<&[u8]>) -> Answer {
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let mut inner = self.lock();
        let now = inner.clock.unwrap_or_else(flow::now);
        match parts.as_slice() {
            ["r", rest @ ..] => inner.registrar_route(method, rest, body, now),
            ["w", rest @ ..] => inner.witness_route(method, rest, body, now),
            _ => named(404, "unknown-group"),
        }
    }
}

impl Transport for Memory {
    fn request(
        &self,
        method: Method,
        url: &str,
        body: Option<&[u8]>,
    ) -> Result<Response, TransportError> {
        let path = url.split_once("://").map_or(url, |(_, r)| r);
        let path = path.find('/').map_or("/", |i| &path[i..]);
        let (status, body) = self.handle(method, path, body);
        Ok(Response { status, body })
    }
}

fn xid_of(s: &str) -> Option<[u8; 32]> {
    wire::from_b58_32(s)
}

fn seq_of(s: &str) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse().ok()
}

impl Inner {
    // -----------------------------------------------------------------------
    // Registrar
    // -----------------------------------------------------------------------

    fn registrar_route(
        &mut self,
        m: Method,
        rest: &[&str],
        body: Option<&[u8]>,
        now: u64,
    ) -> Answer {
        match (m, rest) {
            (Method::Get, ["service"]) => ok(
                200,
                Service {
                    roles: vec!["registrar".into()],
                    ..Default::default()
                }
                .to_bytes(),
            ),
            (_, ["groups", x, tail @ ..]) => {
                let Some(xid) = xid_of(x) else {
                    return named(400, "malformed");
                };
                match (m, tail) {
                    (Method::Get, []) => self.r_group(&xid, now),
                    (Method::Get, ["log"]) => self.r_log(&xid),
                    (Method::Post, ["proposals"]) => {
                        self.r_submit(&xid, body.unwrap_or_default(), now)
                    }
                    (Method::Get, ["proposals"]) => self.r_list(&xid, now),
                    (Method::Get, ["proposals", e]) => match xid_of(e) {
                        Some(e) => self.r_view(&xid, &e, now),
                        None => named(400, "malformed"),
                    },
                    (Method::Post, ["proposals", e, "signatures"]) => match xid_of(e) {
                        Some(e) => self.r_sign(&xid, &e, body.unwrap_or_default(), now),
                        None => named(400, "malformed"),
                    },
                    (Method::Post, ["entries"]) => self.r_deliver(&xid, body.unwrap_or_default()),
                    _ => named(400, "malformed"),
                }
            }
            _ => named(400, "malformed"),
        }
    }

    fn r_status(g: &RegGroup, p: &Prop, xid: &[u8; 32], now: u64) -> Status {
        let tip = tip_of(&g.chain);
        if p.parent.is_some() && p.parent != tip.map(|t| t.entry) {
            return Status::Superseded;
        }
        if p.exp.is_some_and(|e| e < now) {
            return Status::Expired;
        }
        let prior = (!g.chain.is_empty()).then(|| current_at(&g.chain, g.chain.len() - 1));
        match flow::check(xid, prior.as_ref(), &p.proposal) {
            Ok(Check::Approved(_)) => Status::Approved,
            _ => Status::Open,
        }
    }

    fn settled_view(s: &Settled, seq: u64) -> Option<ProposalView> {
        let e = Entry::decode(&s.op).ok()?;
        Some(ProposalView {
            entry: e.entry_hash,
            seq,
            op: s.op.clone(),
            keys: s.keys.clone(),
            exp: crate::model::read_body(&e).ok().and_then(|b| b.exp()),
            status: Status::Settled,
        })
    }

    fn find_settled(g: &RegGroup, h: &[u8; 32]) -> Option<ProposalView> {
        if let Some(i) = index_of(&g.chain, h) {
            return Self::settled_view(&g.chain[i].settled, g.chain[i].applied.seq);
        }
        for r in &g.rivals {
            if let Ok(e) = Entry::decode(&r.op)
                && e.entry_hash == *h
            {
                let seq = e
                    .parent
                    .and_then(|p| index_of(&g.chain, &p))
                    .map_or(0, |i| i as u64 + 1);
                return Self::settled_view(r, seq);
            }
        }
        None
    }

    fn view(g: &RegGroup, xid: &[u8; 32], h: &[u8; 32], p: &Prop, now: u64) -> ProposalView {
        ProposalView {
            entry: *h,
            seq: p.seq,
            op: p.proposal.op.clone(),
            keys: p.proposal.keys.clone(),
            exp: p.exp,
            status: Self::r_status(g, p, xid, now),
        }
    }

    fn r_group(&self, xid: &[u8; 32], now: u64) -> Answer {
        let Some(g) = self.registrar.get(xid) else {
            return named(404, "unknown-group");
        };
        let n = g
            .proposals
            .iter()
            .filter(|(h, p)| {
                matches!(
                    Self::r_status(g, p, xid, now),
                    Status::Open | Status::Approved
                ) && Self::find_settled(g, h).is_none()
            })
            .count();
        ok(
            200,
            GroupView {
                xid: *xid,
                tip: tip_of(&g.chain),
                proposals: n as u64,
            }
            .to_bytes(),
        )
    }

    fn r_log(&self, xid: &[u8; 32]) -> Answer {
        let Some(g) = self.registrar.get(xid) else {
            return named(404, "unknown-group");
        };
        if g.chain.is_empty() {
            return named(404, "not-founded");
        }
        let b = Bundle {
            entries: g.chain.iter().map(|l| l.settled.clone()).collect(),
            rival: g.rivals.clone(),
            head: None,
        };
        ok(200, b.to_bytes())
    }

    fn r_list(&self, xid: &[u8; 32], now: u64) -> Answer {
        let Some(g) = self.registrar.get(xid) else {
            return named(404, "unknown-group");
        };
        let proposals = g
            .proposals
            .iter()
            .filter(|(h, _)| Self::find_settled(g, h).is_none())
            .map(|(h, p)| Self::view(g, xid, h, p, now))
            .filter(|v| matches!(v.status, Status::Open | Status::Approved))
            .collect();
        ok(
            200,
            ProposalList {
                tip: tip_of(&g.chain),
                proposals,
            }
            .to_bytes(),
        )
    }

    fn r_view(&self, xid: &[u8; 32], h: &[u8; 32], now: u64) -> Answer {
        let Some(g) = self.registrar.get(xid) else {
            return named(404, "unknown-proposal");
        };
        if let Some(v) = Self::find_settled(g, h) {
            return ok(200, ProposalView::to_cbor(&v).to_cbor_data());
        }
        match g.proposals.get(h) {
            Some(p) => ok(200, Self::view(g, xid, h, p, now).to_cbor().to_cbor_data()),
            None => named(404, "unknown-proposal"),
        }
    }

    fn r_submit(&mut self, xid: &[u8; 32], body: &[u8], now: u64) -> Answer {
        let Ok(p) = Proposal::from_bytes(body) else {
            return named(400, "malformed");
        };
        let entry = match Entry::decode(&p.op) {
            Ok(e) => e,
            Err(r) => return rejected(r.name()),
        };
        if entry.parent.is_none() && entry::xid(&entry.entry_bytes) != *xid {
            return rejected("xid-mismatch");
        }
        let h = entry.entry_hash;
        if let Some(g) = self.registrar.get(xid)
            && let Some(v) = Self::find_settled(g, &h)
        {
            return ok(200, v.to_cbor().to_cbor_data());
        }
        let prior = match (entry.parent, self.registrar.get(xid)) {
            (None, Some(g)) if !g.chain.is_empty() => return rejected("xid-mismatch"),
            (None, _) => None,
            (Some(_), None) => return named(404, "unknown-group"),
            (Some(_), Some(g)) if g.chain.is_empty() => return named(404, "not-founded"),
            (Some(parent), Some(g)) => {
                let tip = tip_of(&g.chain);
                if Some(parent) != tip.map(|t| t.entry) {
                    return with_tip(409, "parent-not-tip", tip);
                }
                Some(current_at(&g.chain, g.chain.len() - 1))
            }
        };
        if identikey_group::why_unreadable(&entry).is_some() {
            return named(422, "unreadable");
        }
        if let Err(e) = flow::check(xid, prior.as_ref(), &p) {
            return flow_answer(e);
        }
        let exp = crate::model::read_body(&entry).ok().and_then(|b| b.exp());
        if exp.is_some_and(|e| e < now) {
            return named(422, "expired");
        }
        let g = self.registrar.entry(*xid).or_default();
        let existed = g.proposals.contains_key(&h);
        let merged = match g.proposals.get(&h) {
            None => p.clone(),
            Some(stored) => {
                let mut merged = stored.proposal.clone();
                let new = Entry::decode(&p.op)
                    .map(|e| e.signatures)
                    .unwrap_or_default();
                for (sig, key) in new.iter().zip(p.keys.iter()) {
                    let have = Entry::decode(&merged.op)
                        .map(|e| e.signatures)
                        .unwrap_or_default();
                    match merged.keys.iter().position(|k| k == key) {
                        Some(i) if have.get(i) == Some(sig) => {}
                        Some(_) => return named(409, "key-signed"),
                        None => match flow::merge(&merged, *sig, key.clone()) {
                            Ok(m) => merged = m,
                            Err(e) => return flow_answer(e),
                        },
                    }
                }
                if let Err(e) = flow::check(xid, prior.as_ref(), &merged) {
                    return flow_answer(e);
                }
                merged
            }
        };
        let prop = Prop {
            proposal: merged,
            seq: prior.as_ref().map_or(0, |c| c.seq + 1),
            parent: entry.parent,
            exp,
        };
        g.proposals.insert(h, prop.clone());
        ok(
            if existed { 200 } else { 201 },
            Self::view(g, xid, &h, &prop, now).to_cbor().to_cbor_data(),
        )
    }

    fn r_sign(&mut self, xid: &[u8; 32], h: &[u8; 32], body: &[u8], now: u64) -> Answer {
        let Ok(s) = wire::Signature::from_bytes(body) else {
            return named(400, "malformed");
        };
        let Some(g) = self.registrar.get_mut(xid) else {
            return named(404, "unknown-proposal");
        };
        if let Some(v) = Self::find_settled(g, h) {
            return ok(200, v.to_cbor().to_cbor_data());
        }
        let Some(p) = g.proposals.get(h).cloned() else {
            return named(404, "unknown-proposal");
        };
        match Self::r_status(g, &p, xid, now) {
            Status::Superseded => return with_tip(409, "parent-not-tip", tip_of(&g.chain)),
            Status::Expired => return named(422, "expired"),
            _ => {}
        }
        let Ok(entry) = Entry::decode(&p.proposal.op) else {
            return rejected("entry-core");
        };
        if let Some(i) = p.proposal.keys.iter().position(|k| *k == s.key) {
            return if entry.signatures.get(i) == Some(&s.sig) {
                ok(200, Self::view(g, xid, h, &p, now).to_cbor().to_cbor_data())
            } else {
                named(409, "key-signed")
            };
        }
        let verifies = s
            .key
            .v1()
            .is_ok_and(|vk| identikey_group::key::verify_strict(&vk, &entry.sign_digest, &s.sig));
        if !verifies {
            return rejected("signature-invalid");
        }
        let merged = match flow::merge(&p.proposal, s.sig, s.key.clone()) {
            Ok(m) => m,
            Err(e) => return flow_answer(e),
        };
        let prior = (!g.chain.is_empty()).then(|| current_at(&g.chain, g.chain.len() - 1));
        if let Err(e) = flow::check(xid, prior.as_ref(), &merged) {
            return flow_answer(e);
        }
        let prop = Prop {
            proposal: merged,
            ..p
        };
        g.proposals.insert(*h, prop.clone());
        ok(
            200,
            Self::view(g, xid, h, &prop, now).to_cbor().to_cbor_data(),
        )
    }

    fn r_deliver(&mut self, xid: &[u8; 32], body: &[u8]) -> Answer {
        let Ok(s) = wire::settled_from_bytes(body) else {
            return named(400, "malformed");
        };
        let entry = match Entry::decode(&s.op) {
            Ok(e) => e,
            Err(r) => return rejected(r.name()),
        };
        if entry.parent.is_none() && entry::xid(&entry.entry_bytes) != *xid {
            return rejected("xid-mismatch");
        }
        let g = self.registrar.entry(*xid).or_default();
        if Self::find_settled(g, &entry.entry_hash).is_some() {
            return ok(
                200,
                Placed {
                    tip: tip_of(&g.chain),
                    placed: PlacedAs::Known,
                }
                .to_bytes(),
            );
        }
        let at = match entry.parent {
            None if g.chain.is_empty() => None,
            None => return rejected("xid-mismatch"),
            Some(parent) => match index_of(&g.chain, &parent) {
                Some(i) => Some(i),
                None => return with_tip(409, "parent-unknown", tip_of(&g.chain)),
            },
        };
        let prior = at.map(|i| current_at(&g.chain, i));
        let applied = match flow::check_settled(xid, prior.as_ref(), &s) {
            Ok(a) => a,
            Err(e) => return flow_answer(e),
        };
        let extends = match at {
            None => true,
            Some(i) => i + 1 == g.chain.len(),
        };
        if extends {
            g.chain.push(Link {
                settled: s,
                applied,
            });
            ok(
                201,
                Placed {
                    tip: tip_of(&g.chain),
                    placed: PlacedAs::Chain,
                }
                .to_bytes(),
            )
        } else {
            g.rivals.push(s);
            ok(
                201,
                Placed {
                    tip: tip_of(&g.chain),
                    placed: PlacedAs::Rival,
                }
                .to_bytes(),
            )
        }
    }

    // -----------------------------------------------------------------------
    // Witness
    // -----------------------------------------------------------------------

    fn witness_route(&mut self, m: Method, rest: &[&str], body: Option<&[u8]>, now: u64) -> Answer {
        match (m, rest) {
            (Method::Get, ["service"]) => ok(
                200,
                Service {
                    roles: vec!["witness".into()],
                    keys: self.witness_keys.iter().map(Signer::key).collect(),
                    ..Default::default()
                }
                .to_bytes(),
            ),
            (Method::Post, ["custody"]) => {
                match wire::custody_request_from(body.unwrap_or_default()) {
                    Ok(keys) => ok(
                        200,
                        wire::Custody {
                            held: keys.into_iter().filter(|k| self.held.contains(k)).collect(),
                            time: now,
                        }
                        .to_bytes(),
                    ),
                    Err(_) => named(400, "malformed"),
                }
            }
            (_, ["groups", x, tail @ ..]) => {
                let Some(xid) = xid_of(x) else {
                    return named(400, "malformed");
                };
                match (m, tail) {
                    (Method::Post, ["settle"]) => {
                        self.w_settle(&xid, body.unwrap_or_default(), now)
                    }
                    (Method::Post, ["head"]) => self.w_head(&xid, body.unwrap_or_default(), now),
                    (Method::Post, ["entries"]) => self.w_deliver(&xid, body.unwrap_or_default()),
                    (Method::Get, ["entries", s]) => match seq_of(s) {
                        Some(seq) => self.w_entry(&xid, seq),
                        None => named(400, "malformed"),
                    },
                    _ => named(400, "malformed"),
                }
            }
            _ => named(400, "malformed"),
        }
    }

    fn signer_for(&self, k: &Key) -> Option<&Signer> {
        self.witness_keys.iter().find(|s| s.key() == *k)
    }

    fn w_settle(&mut self, xid: &[u8; 32], body: &[u8], now: u64) -> Answer {
        let Ok(p) = Proposal::from_bytes(body) else {
            return named(400, "malformed");
        };
        let entry = match Entry::decode(&p.op) {
            Ok(e) => e,
            Err(r) => return rejected(r.name()),
        };
        let serves = self.witness.contains_key(xid);
        if !serves && entry.parent.is_some() {
            return named(404, "unknown-group");
        }
        let (seq, prior) = match entry.parent {
            None => (0, None),
            Some(parent) => {
                let g = &self.witness[xid];
                match index_of(&g.chain, &parent) {
                    Some(i) => (i as u64 + 1, Some(current_at(&g.chain, i))),
                    None => return with_tip(409, "parent-unknown", tip_of(&g.chain)),
                }
            }
        };
        if let Some(g) = self.witness.get(xid) {
            if let Some(i) = index_of(&g.chain, &entry.entry_hash) {
                let row = &g.chain[i].settled;
                return if row.by == By::Witness
                    && self
                        .witness_keys
                        .iter()
                        .any(|s| prior_key_ok(s, &g.chain, i))
                {
                    ok(200, wire::settled_to_bytes(row))
                } else {
                    err(
                        409,
                        ErrorBody {
                            seq: Some(i as u64),
                            entry: Some(entry.entry_hash),
                            ..ErrorBody::new("sequence-settled")
                        },
                    )
                };
            }
            if let Some(row) = g.chain.get(seq as usize) {
                return err(
                    409,
                    ErrorBody {
                        seq: Some(seq),
                        entry: Some(*row.applied.entry_hash()),
                        ..ErrorBody::new("sequence-settled")
                    },
                );
            }
        }
        if identikey_group::why_unreadable(&entry).is_some() {
            return named(422, "unreadable");
        }
        let applied = match flow::check(xid, prior.as_ref(), &p) {
            Ok(Check::Approved(a)) => a,
            Ok(Check::Open(r)) => {
                return err(
                    422,
                    ErrorBody {
                        reason: Some(r.name().into()),
                        ..ErrorBody::new("not-approved")
                    },
                );
            }
            Err(e) => return flow_answer(e),
        };
        let office = match &prior {
            Some(c) => c.state.policy.witness.clone(),
            None => applied.state.policy.witness.clone(),
        };
        let Some(signer) = self.signer_for(&office) else {
            return named(409, "not-witness");
        };
        if applied.exp.is_some_and(|e| e < now) {
            return named(422, "expired");
        }
        let receipt = build::receipt(signer, By::Witness, xid, seq, applied.entry_hash(), now);
        let s = Settled {
            op: p.op.clone(),
            keys: p.keys.clone(),
            by: By::Witness,
            time: now,
            receipt,
        };
        self.witness.entry(*xid).or_default().chain.push(Link {
            settled: s.clone(),
            applied,
        });
        ok(200, wire::settled_to_bytes(&s))
    }

    fn w_head(&self, xid: &[u8; 32], body: &[u8], now: u64) -> Answer {
        let Ok(nonce) = wire::head_request_from(body) else {
            return named(400, "malformed");
        };
        let Some(g) = self.witness.get(xid) else {
            return named(404, "unknown-group");
        };
        let Some(last) = g.chain.last() else {
            return named(404, "unknown-group");
        };
        let Some(signer) = self.signer_for(&last.applied.state.policy.witness) else {
            return named(409, "not-witness");
        };
        let h = build::head(
            signer,
            xid,
            last.applied.seq,
            last.applied.entry_hash(),
            now,
            nonce.unwrap_or([0; 32]),
        );
        ok(200, wire::head_to_bytes(&h))
    }

    fn w_deliver(&mut self, xid: &[u8; 32], body: &[u8]) -> Answer {
        let Ok(s) = wire::settled_from_bytes(body) else {
            return named(400, "malformed");
        };
        let entry = match Entry::decode(&s.op) {
            Ok(e) => e,
            Err(r) => return rejected(r.name()),
        };
        let Some(g) = self.witness.get_mut(xid) else {
            return named(404, "unknown-group");
        };
        let at = match entry.parent {
            None => {
                return if g
                    .chain
                    .first()
                    .is_some_and(|l| *l.applied.entry_hash() == entry.entry_hash)
                {
                    ok(
                        200,
                        Placed {
                            tip: tip_of(&g.chain),
                            placed: PlacedAs::Known,
                        }
                        .to_bytes(),
                    )
                } else {
                    rejected("xid-mismatch")
                };
            }
            Some(parent) => match index_of(&g.chain, &parent) {
                Some(i) => i,
                None => return with_tip(409, "parent-unknown", tip_of(&g.chain)),
            },
        };
        if index_of(&g.chain, &entry.entry_hash).is_some() {
            return ok(
                200,
                Placed {
                    tip: tip_of(&g.chain),
                    placed: PlacedAs::Known,
                }
                .to_bytes(),
            );
        }
        let prior = current_at(&g.chain, at);
        let applied = match flow::check_settled(xid, Some(&prior), &s) {
            Ok(a) => a,
            Err(e) => return flow_answer(e),
        };
        if at + 1 == g.chain.len() {
            g.chain.push(Link {
                settled: s,
                applied,
            });
            ok(
                201,
                Placed {
                    tip: tip_of(&g.chain),
                    placed: PlacedAs::Chain,
                }
                .to_bytes(),
            )
        } else {
            ok(
                200,
                Placed {
                    tip: tip_of(&g.chain),
                    placed: PlacedAs::Ignored,
                }
                .to_bytes(),
            )
        }
    }

    fn w_entry(&self, xid: &[u8; 32], seq: u64) -> Answer {
        let Some(g) = self.witness.get(xid) else {
            return named(404, "unknown-group");
        };
        match g.chain.get(seq as usize) {
            Some(l) => ok(200, wire::settled_to_bytes(&l.settled)),
            None => with_tip(404, "unknown-sequence", tip_of(&g.chain)),
        }
    }
}

/// Whether the row at `i` was settled with this witness's own key: the key
/// in office before it (or the founding entry's own).
fn prior_key_ok(s: &Signer, chain: &[Link], i: usize) -> bool {
    let office: &State = if i == 0 {
        &chain[0].applied.state
    } else {
        &chain[i - 1].applied.state
    };
    office.policy.witness == s.key()
}
