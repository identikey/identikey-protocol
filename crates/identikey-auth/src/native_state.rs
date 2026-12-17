//! State chain version 2.
//!
//! The rules are the accepted contract in identikey-core
//! `add-native-identity-authority` (`c7ea352`) and the release evidence
//! named by `update-native-custody-release-policy`. Version 1 stays in
//! [`crate::state`] and is not read as version 2.
//!
//! Signatures are checked with Ed25519 (`ed25519-dalek`), P-256 (`p256`),
//! and ML-DSA-87 (`fips204`). Nothing here accepts a signature because it
//! appears in a fixture table.

use sha2::{Digest, Sha256};

use crate::cbor::Value;
use crate::error::{AuthError, Result};

pub const NATIVE_VERSION: u64 = 2;
pub const NATIVE_DOMAIN: &str = "identikey-state/v2";
pub const HANDOFF_DOMAIN: &str = "identikey-state/v2/handoff";
pub const NEXT_DOMAIN: &str = "identikey-state/v2/next";
/// `40022([2, bstr(32)])` head. SHA-256 of this prefix plus the inception
/// key is the XID.
pub const XID_PREFIX: [u8; 7] = [0xd9, 0x9c, 0x56, 0x82, 0x02, 0x58, 0x20];

const MAX_RECORD: usize = 65_536;
const MAX_OPERATIONAL: usize = 16;
const MAX_PRIVILEGES: usize = 8;
const MAX_NAME: usize = 32;
const MAX_OP_KEY: usize = 4_096;
const MAX_SIGS: usize = 4;
const ED_PK: usize = 32;
const ED_SIG: usize = 64;
const PQ_PK: usize = 2592;
const PQ_SIG: usize = 4627;

#[derive(Clone, Debug)]
struct Rec {
    xid: [u8; 32],
    seq: u64,
    prev: Option<[u8; 32]>,
    classical: [u8; 32],
    pq: Option<Vec<u8>>,
    next: Option<[u8; 32]>,
    operational: Vec<Vec<u8>>,
}

#[derive(Clone, Debug)]
struct Sig {
    alg: String,
    bytes: Vec<u8>,
}

#[derive(Debug)]
struct Reject(&'static str);

/// Durable verifier state for one XID. The caller stores it.
#[derive(Clone, Debug)]
pub struct NativeState {
    chain: Vec<(Vec<u8>, Rec, Vec<Sig>)>,
    handoff: Option<(Vec<u8>, Vec<Sig>)>,
    status: &'static str,
    fork_seq: Option<u64>,
    evidence: Vec<(Vec<u8>, Vec<Sig>)>,
    pin: Option<(u64, [u8; 32])>,
}

impl Default for NativeState {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeState {
    pub fn new() -> Self {
        Self {
            chain: Vec::new(),
            handoff: None,
            status: "active",
            fork_seq: None,
            evidence: Vec::new(),
            pin: None,
        }
    }

    pub fn with_pin(seq: u64, digest: [u8; 32]) -> Self {
        let mut s = Self::new();
        s.pin = Some((seq, digest));
        s
    }

    pub fn install_pin(&mut self, seq: u64, digest: [u8; 32]) -> String {
        let pin = (seq, digest);
        if let Some(have) = self.pin {
            return if have == pin {
                "duplicate".into()
            } else {
                "rejected:pin-immutable".into()
            };
        }
        if !self.chain.is_empty()
            || self.status != "active"
            || self.handoff.is_some()
            || !self.evidence.is_empty()
        {
            return "rejected:pin-install-nonempty".into();
        }
        self.pin = Some(pin);
        "pin-installed".into()
    }

    pub fn observe(&mut self, unsigned: &[u8], sigs: &[RawSig], classical_sound: bool) -> String {
        match self.observe_inner(unsigned, sigs, classical_sound, false) {
            Ok(s) => s,
            Err(Reject(r)) => format!("rejected:{r}"),
        }
    }

    pub fn observe_pinned_run(
        &mut self,
        run: &[(&[u8], &[RawSig])],
        classical_sound: bool,
    ) -> String {
        if self.pin.is_none() || self.status != "active" {
            return "rejected:pin-missing".into();
        }
        let (seq, digest) = self.pin.unwrap();
        let n = self.chain.len() as u64;
        if run.is_empty() || n + run.len() as u64 != seq || sha256(run.last().unwrap().0) != digest
        {
            return "rejected:pin-mismatch".into();
        }
        let mut trial = Self::with_pin(seq, digest);
        trial.chain = self.chain.clone();
        for (unsigned, sigs) in run {
            match trial.observe_inner(unsigned, sigs, classical_sound, true) {
                Ok(s) if s == "accepted" => {}
                Ok(s) => return s,
                Err(Reject(r)) => return format!("rejected:{r}"),
            }
        }
        self.chain = trial.chain;
        "accepted".into()
    }

    pub fn summary(&self, classical_sound: bool) -> Summary {
        let head = self.chain.last();
        let authority = self.authority(classical_sound).map(|h| hex(&sha256(&h.0)));
        Summary {
            status: if self.chain.is_empty() {
                "empty".into()
            } else {
                self.status.into()
            },
            head_seq: self.chain.len() as u64,
            head_digest: head.map(|h| hex(&sha256(&h.0))),
            fork_seq: self.fork_seq,
            evidence: self.evidence.iter().map(|e| hex(&sha256(&e.0))).collect(),
            handoff: self.handoff.as_ref().map(|h| hex(&sha256(&h.0))),
            authority,
        }
    }

    fn authority(&self, classical_sound: bool) -> Option<&(Vec<u8>, Rec, Vec<Sig>)> {
        if self.status != "active" || self.chain.is_empty() {
            return None;
        }
        if self
            .pin
            .is_some_and(|(seq, _)| (self.chain.len() as u64) < seq)
        {
            return None;
        }
        let head = self.chain.last().unwrap();
        if !classical_sound && head.1.pq.is_none() {
            return None;
        }
        Some(head)
    }

    fn digests(&self) -> Vec<[u8; 32]> {
        let mut out: Vec<[u8; 32]> = self.chain.iter().map(|c| sha256(&c.0)).collect();
        if let Some(h) = &self.handoff {
            out.push(sha256(&h.0));
        }
        out.extend(self.evidence.iter().map(|e| sha256(&e.0)));
        out
    }

    fn observe_inner(
        &mut self,
        unsigned: &[u8],
        sigs: &[RawSig],
        classical_sound: bool,
        in_pinned_run: bool,
    ) -> std::result::Result<String, Reject> {
        let sigs = parse_sigs(sigs)?;
        let (rec, handoff) = match parse_record(unsigned) {
            Ok(r) => (r, false),
            Err(Reject("unsupported-version")) => (parse_handoff(unsigned)?, true),
            Err(e) => return Err(e),
        };
        let digest = sha256(unsigned);
        if self.digests().contains(&digest) {
            return Ok("duplicate".into());
        }
        let n = self.chain.len() as u64;
        if self.pin.is_some_and(|(pseq, _)| n < pseq && !in_pinned_run) {
            return Err(Reject("pin-required"));
        }
        if in_pinned_run && rec.seq != n + 1 {
            return Err(Reject("pin-noncontiguous"));
        }
        if self
            .chain
            .first()
            .is_some_and(|first| rec.xid != first.1.xid)
        {
            return Err(Reject("xid-mismatch"));
        }
        let classical = if rec.seq == 1 {
            check_genesis(&rec, unsigned, &sigs)?;
            true
        } else {
            if rec.seq > n + 1
                || self.chain.get(rec.seq as usize - 2).map(|c| sha256(&c.0))
                    != Some(rec.prev.unwrap())
            {
                return Ok("unlinked".into());
            }
            let ancestors: Vec<&Rec> = self.chain[..rec.seq as usize - 1]
                .iter()
                .map(|c| &c.1)
                .collect();
            let parent = ancestors[ancestors.len() - 1];
            if handoff {
                if parent.next.is_some() {
                    return Err(Reject("commitment-violated"));
                }
                let msg = payload(unsigned, HANDOFF_DOMAIN);
                if !parent_keys(parent)
                    .iter()
                    .all(|k| signed_by(k, &msg, &sigs))
                {
                    return Err(Reject("unsupported-version"));
                }
            } else {
                check_successor(&rec, unsigned, &sigs, &ancestors)?;
            }
            parent.pq.is_none()
        };
        let occupied = rec.seq <= n || (rec.seq == n + 1 && self.handoff.is_some());
        if classical && !classical_sound && (!in_pinned_run || occupied) {
            return Err(Reject("classical-unsound"));
        }
        if occupied {
            self.evidence.push((unsigned.to_vec(), sigs));
            self.fork_seq = Some(self.fork_seq.map(|f| f.min(rec.seq)).unwrap_or(rec.seq));
            if self.status == "conflict" {
                return Ok("retained".into());
            }
            self.status = "conflict";
            return Ok("conflict".into());
        }
        if self.status != "active" {
            return Err(Reject("frozen"));
        }
        if self
            .pin
            .is_some_and(|(pseq, pdig)| pseq == rec.seq && pdig != digest)
        {
            return Err(Reject("pin-mismatch"));
        }
        if handoff {
            self.handoff = Some((unsigned.to_vec(), sigs));
            self.status = "superseded";
            return Ok("superseded".into());
        }
        self.chain.push((unsigned.to_vec(), rec, sigs));
        Ok("accepted".into())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub status: String,
    pub head_seq: u64,
    pub head_digest: Option<String>,
    pub fork_seq: Option<u64>,
    pub evidence: Vec<String>,
    pub handoff: Option<String>,
    pub authority: Option<String>,
}

/// One detached signature. `alg` is `ed25519` or `ml-dsa-87`.
#[derive(Clone, Debug)]
pub struct RawSig {
    pub alg: String,
    pub sig: Vec<u8>,
}

pub fn xid_for_ed25519(pk: &[u8; 32]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(38);
    pre.extend_from_slice(&XID_PREFIX);
    pre.extend_from_slice(pk);
    sha256(&pre)
}

/// The head commits to `committed_digest`. These bytes are the current
/// document only when they hash to that digest, `bc-xid` decodes them
/// with signature checking off, and the document XID equals `chain_xid`.
pub fn document_projection(
    chain_xid: &[u8; 32],
    committed_digest: Option<&[u8; 32]>,
    bytes: &[u8],
) -> Result<()> {
    let Some(want) = committed_digest else {
        return Err(AuthError::Cbor("no document on the head".into()));
    };
    if sha256(bytes) != *want {
        return Err(AuthError::Cbor("document digest mismatch".into()));
    }
    let envelope = bc_envelope::Envelope::try_from_cbor_data(bytes.to_vec())
        .map_err(|e| AuthError::Cbor(format!("document cbor: {e}")))?;
    let doc = bc_xid::XIDDocument::from_envelope(&envelope, None, bc_xid::XIDVerifySignature::None)
        .map_err(|e| AuthError::Cbor(format!("document decode: {e}")))?;
    if bc_components::XIDProvider::xid(&doc).data() != chain_xid {
        return Err(AuthError::Cbor("document xid mismatch".into()));
    }
    Ok(())
}

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        s.push(H[(byte >> 4) as usize] as char);
        s.push(H[(byte & 0xf) as usize] as char);
    }
    s
}

fn payload(unsigned: &[u8], domain: &str) -> Vec<u8> {
    Value::Array(vec![
        Value::Text(domain.into()),
        Value::Bytes(unsigned.to_vec()),
    ])
    .to_bytes()
}

fn parse_sigs(raw: &[RawSig]) -> std::result::Result<Vec<Sig>, Reject> {
    if raw.len() > MAX_SIGS {
        return Err(Reject("malformed"));
    }
    let mut out = Vec::new();
    for s in raw {
        let want = match s.alg.as_str() {
            "ed25519" => ED_SIG,
            "ml-dsa-87" => PQ_SIG,
            _ => return Err(Reject("malformed")),
        };
        if s.sig.len() != want {
            return Err(Reject("malformed"));
        }
        out.push(Sig {
            alg: s.alg.clone(),
            bytes: s.sig.clone(),
        });
    }
    Ok(out)
}

fn signed_by(ident: &KeyId, msg: &[u8], sigs: &[Sig]) -> bool {
    sigs.iter().any(|s| {
        if s.alg != ident.alg {
            return false;
        }
        match ident.alg.as_str() {
            "ed25519" => {
                let Ok(pk) = ident.key.as_slice().try_into() else {
                    return false;
                };
                let Ok(sb) = s.bytes.as_slice().try_into() else {
                    return false;
                };
                let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(pk) else {
                    return false;
                };
                vk.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sb))
                    .is_ok()
            }
            "ml-dsa-87" => {
                use fips204::traits::{SerDes as _, Verifier as _};
                let Ok(pk) = <[u8; PQ_PK]>::try_from(ident.key.as_slice()) else {
                    return false;
                };
                let Ok(sb) = <[u8; PQ_SIG]>::try_from(s.bytes.as_slice()) else {
                    return false;
                };
                let Ok(pubk) = fips204::ml_dsa_87::PublicKey::try_from_bytes(pk) else {
                    return false;
                };
                pubk.verify(msg, &sb, &[])
            }
            _ => false,
        }
    })
}

struct KeyId {
    alg: String,
    key: Vec<u8>,
}

fn parent_keys(r: &Rec) -> Vec<KeyId> {
    let mut v = vec![KeyId {
        alg: "ed25519".into(),
        key: r.classical.to_vec(),
    }];
    if let Some(pq) = &r.pq {
        v.push(KeyId {
            alg: "ml-dsa-87".into(),
            key: pq.clone(),
        });
    }
    v
}

fn check_genesis(m: &Rec, unsigned: &[u8], sigs: &[Sig]) -> std::result::Result<(), Reject> {
    if m.xid != xid_for_ed25519(&m.classical) {
        return Err(Reject("xid-mismatch"));
    }
    let msg = payload(unsigned, NATIVE_DOMAIN);
    if !parent_keys(m).iter().all(|k| signed_by(k, &msg, sigs)) {
        return Err(Reject("missing-possession"));
    }
    Ok(())
}

fn keyset_commitment(r: &Rec) -> [u8; 32] {
    let mut entries = vec![(
        "classical".into(),
        Value::Map(vec![
            ("alg".into(), Value::Text("ed25519".into())),
            ("key".into(), Value::Bytes(r.classical.to_vec())),
        ]),
    )];
    if let Some(pq) = &r.pq {
        entries.push((
            "pq".into(),
            Value::Map(vec![
                ("alg".into(), Value::Text("ml-dsa-87".into())),
                ("key".into(), Value::Bytes(pq.clone())),
            ]),
        ));
    }
    let body = Value::Array(vec![Value::Text(NEXT_DOMAIN.into()), Value::Map(entries)]);
    sha256(&body.to_bytes())
}

fn same_keyset(a: &Rec, b: &Rec) -> bool {
    a.classical == b.classical && a.pq == b.pq
}

fn check_successor(
    m: &Rec,
    unsigned: &[u8],
    sigs: &[Sig],
    ancestors: &[&Rec],
) -> std::result::Result<(), Reject> {
    let parent = ancestors[ancestors.len() - 1];
    if parent.pq.is_some() && m.pq.is_none() {
        return Err(Reject("pq-removed"));
    }
    if let Some(next) = parent.next {
        let same = same_keyset(m, parent) && m.next == parent.next;
        if !same && keyset_commitment(m) != next {
            return Err(Reject("commitment-violated"));
        }
    }
    let before_control: Vec<Vec<u8>> = ancestors
        .iter()
        .flat_map(|a| parent_keys(a).into_iter().map(|k| k.key))
        .collect();
    let before_op: Vec<Vec<u8>> = ancestors
        .iter()
        .flat_map(|a| a.operational.iter().cloned())
        .collect();
    let parent_ids = parent_keys(parent);
    let incoming: Vec<KeyId> = parent_keys(m)
        .into_iter()
        .filter(|k| !parent_ids.iter().any(|p| p.alg == k.alg && p.key == k.key))
        .collect();
    for k in &incoming {
        if before_control.iter().any(|b| b == &k.key) || before_op.iter().any(|b| b == &k.key) {
            return Err(Reject("key-reintroduced"));
        }
    }
    for k in &m.operational {
        if before_control.iter().any(|b| b == k) {
            return Err(Reject("key-reintroduced"));
        }
    }
    let msg = payload(unsigned, NATIVE_DOMAIN);
    if !parent_ids.iter().all(|k| signed_by(k, &msg, sigs)) {
        return Err(Reject("missing-authorization"));
    }
    if !incoming.iter().all(|k| signed_by(k, &msg, sigs)) {
        return Err(Reject("missing-possession"));
    }
    Ok(())
}

fn need(cond: bool) -> std::result::Result<(), Reject> {
    cond.then_some(()).ok_or(Reject("malformed"))
}

fn map_of(v: &Value) -> std::result::Result<&[(String, Value)], Reject> {
    match v {
        Value::Map(e) => Ok(e),
        _ => Err(Reject("malformed")),
    }
}

fn only(v: &Value, allowed: &[&str]) -> std::result::Result<(), Reject> {
    let entries = map_of(v)?;
    if entries.iter().any(|(k, _)| !allowed.contains(&k.as_str())) {
        return Err(Reject("malformed"));
    }
    Ok(())
}

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    map_of(v)
        .ok()?
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, x)| x)
}

fn req<'a>(v: &'a Value, key: &str) -> std::result::Result<&'a Value, Reject> {
    get(v, key).ok_or(Reject("malformed"))
}

fn b32(v: &Value) -> std::result::Result<[u8; 32], Reject> {
    let b = v.as_bytes().map_err(|_| Reject("malformed"))?;
    b.try_into().map_err(|_| Reject("malformed"))
}

/// Ed25519 public keys are 32 bytes. Dalek 2.2 `from_bytes` is ZIP-215 and
/// keeps the supplied bytes, so a non-canonical y (`y >= 2^255 - 19`) still
/// decodes. `to_bytes` returns those same bytes and cannot detect that.
/// The 255-bit y (high bit is the x sign) must be strictly below the field
/// prime, and the point must not be small-order.
fn ed25519_y_canonical(pk: &[u8; 32]) -> bool {
    if pk[31] & 0x7f != 0x7f {
        return true;
    }
    if pk[1..31].iter().any(|b| *b != 0xff) {
        return true;
    }
    pk[0] < 0xed
}

fn ed_ok(pk: &[u8]) -> bool {
    let Ok(a) = <[u8; 32]>::try_from(pk) else {
        return false;
    };
    ed25519_y_canonical(&a)
        && ed25519_dalek::VerifyingKey::from_bytes(&a).is_ok_and(|vk| !vk.is_weak())
}

/// Operational P-256 is a 33-byte compressed SEC1 point (`02`/`03` || X).
/// `from_sec1_bytes` also accepts the 65-byte uncompressed form.
fn p256_ok(pk: &[u8]) -> bool {
    pk.len() == 33
        && matches!(pk[0], 0x02 | 0x03)
        && p256::ecdsa::VerifyingKey::from_sec1_bytes(pk).is_ok()
}

fn parse_record(unsigned: &[u8]) -> std::result::Result<Rec, Reject> {
    need(unsigned.len() <= MAX_RECORD)?;
    let m = Value::from_bytes(unsigned).map_err(|_| Reject("malformed"))?;
    need(matches!(m, Value::Map(_)))?;
    let v = req(&m, "v")?.as_uint().map_err(|_| Reject("malformed"))?;
    if v != NATIVE_VERSION {
        return Err(Reject("unsupported-version"));
    }
    only(
        &m,
        &[
            "v",
            "xid",
            "seq",
            "prev",
            "control",
            "operational",
            "document",
        ],
    )?;
    let xid = b32(req(&m, "xid")?)?;
    let seq = req(&m, "seq")?.as_uint().map_err(|_| Reject("malformed"))?;
    need(seq >= 1)?;
    let prev = if seq == 1 {
        need(get(&m, "prev").is_none())?;
        None
    } else {
        Some(b32(req(&m, "prev")?)?)
    };
    let _document = match get(&m, "document") {
        Some(d) => Some(b32(d)?),
        None => None,
    };
    let c = req(&m, "control")?;
    only(c, &["classical", "pq", "next"])?;
    let cl = req(c, "classical")?;
    only(cl, &["alg", "key"])?;
    need(req(cl, "alg")?.as_text().ok() == Some("ed25519"))?;
    let classical_b = req(cl, "key")?
        .as_bytes()
        .map_err(|_| Reject("malformed"))?;
    need(classical_b.len() == ED_PK && ed_ok(classical_b))?;
    let classical: [u8; 32] = classical_b.try_into().unwrap();
    let pq = match get(c, "pq") {
        Some(p) => {
            only(p, &["alg", "key"])?;
            need(req(p, "alg")?.as_text().ok() == Some("ml-dsa-87"))?;
            let k = req(p, "key")?.as_bytes().map_err(|_| Reject("malformed"))?;
            need(k.len() == PQ_PK)?;
            Some(k.to_vec())
        }
        None => None,
    };
    let next = match get(c, "next") {
        Some(n) => Some(b32(n)?),
        None => None,
    };
    let ops_v = req(&m, "operational")?;
    let Value::Array(ops) = ops_v else {
        return Err(Reject("malformed"));
    };
    need(ops.len() <= MAX_OPERATIONAL)?;
    let mut operational = Vec::new();
    let mut order: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for o in ops {
        only(o, &["alg", "key", "privileges", "not_before", "not_after"])?;
        let alg = req(o, "alg")?.as_text().map_err(|_| Reject("malformed"))?;
        need((1..=MAX_NAME).contains(&alg.len()))?;
        let key = req(o, "key")?
            .as_bytes()
            .map_err(|_| Reject("malformed"))?
            .to_vec();
        need((1..=MAX_OP_KEY).contains(&key.len()))?;
        if alg == "ed25519" {
            need(key.len() == ED_PK && ed_ok(&key))?;
        }
        if alg == "p256" {
            need(p256_ok(&key))?;
        }
        if alg == "ml-dsa-87" {
            need(key.len() == PQ_PK)?;
        }
        let Value::Array(privs) = req(o, "privileges")? else {
            return Err(Reject("malformed"));
        };
        need(privs.len() <= MAX_PRIVILEGES)?;
        let mut prev_p: Option<Vec<u8>> = None;
        for p in privs {
            let t = p.as_text().map_err(|_| Reject("malformed"))?;
            let b = t.as_bytes();
            need((1..=MAX_NAME).contains(&b.len()))?;
            if let Some(prev) = &prev_p {
                need(prev.as_slice() < b)?;
            }
            prev_p = Some(b.to_vec());
        }
        let nb = get(o, "not_before")
            .map(|t| t.as_uint().map_err(|_| Reject("malformed")))
            .transpose()?;
        let na = get(o, "not_after")
            .map(|t| t.as_uint().map_err(|_| Reject("malformed")))
            .transpose()?;
        if let (Some(a), Some(b)) = (nb, na) {
            need(a < b)?;
        }
        let pair = (alg.as_bytes().to_vec(), key.clone());
        if let Some(prev) = order.last() {
            need(prev < &pair)?;
        }
        order.push(pair);
        operational.push(key);
    }
    let rec = Rec {
        xid,
        seq,
        prev,
        classical,
        pq,
        next,
        operational,
    };
    for k in parent_keys(&rec) {
        if rec.operational.iter().any(|op| op == &k.key) {
            return Err(Reject("role-overlap"));
        }
    }
    Ok(rec)
}

fn parse_handoff(unsigned: &[u8]) -> std::result::Result<Rec, Reject> {
    need(unsigned.len() <= MAX_RECORD)?;
    let m = Value::from_bytes(unsigned).map_err(|_| Reject("malformed"))?;
    let v = req(&m, "v")?.as_uint().map_err(|_| Reject("malformed"))?;
    if v < NATIVE_VERSION {
        return Err(Reject("unsupported-version"));
    }
    let xid = b32(req(&m, "xid")?)?;
    let seq = req(&m, "seq")?.as_uint().map_err(|_| Reject("malformed"))?;
    need(seq >= 2)?;
    let prev = b32(req(&m, "prev")?)?;
    Ok(Rec {
        xid,
        seq,
        prev: Some(prev),
        classical: [0; 32],
        pq: None,
        next: None,
        operational: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer as _;

    fn load() -> serde_json::Value {
        let raw = include_str!(
            "../../../docs/standards/vectors/native-identity-v2/native-identity-v2.json"
        );
        serde_json::from_str(raw).unwrap()
    }

    fn sigs_of(rec: &serde_json::Value) -> Vec<RawSig> {
        rec["signatures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| RawSig {
                alg: s["alg"].as_str().unwrap().into(),
                sig: hex_to(s["sig"].as_str().unwrap()),
            })
            .collect()
    }

    fn hex_to(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn unhex32(s: &str) -> [u8; 32] {
        hex_to(s).try_into().unwrap()
    }

    #[test]
    fn vectors_match_real_signatures() {
        let doc = load();
        let records = &doc["records"];
        let scenarios = doc["scenarios"].as_array().unwrap();
        assert_eq!(scenarios.len(), 52);
        assert_eq!(records.as_object().unwrap().len(), 42);
        for sc in scenarios {
            let mut state = if let Some(pin) = sc.get("pin") {
                NativeState::with_pin(
                    pin["seq"].as_u64().unwrap(),
                    unhex32(pin["digest"].as_str().unwrap()),
                )
            } else {
                NativeState::new()
            };
            let mut sound = true;
            for step in sc["steps"].as_array().unwrap() {
                sound = step
                    .get("classical_sound")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(sound);
                let outcome = if let Some(name) = step.get("install_pin") {
                    let u = hex_to(
                        records[name.as_str().unwrap()]["unsigned"]
                            .as_str()
                            .unwrap(),
                    );
                    let parsed = parse_record(&u).unwrap();
                    state.install_pin(parsed.seq, sha256(&u))
                } else if let Some(run) = step.get("run") {
                    let owned: Vec<(Vec<u8>, Vec<RawSig>)> = run
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|n| {
                            let r = &records[n.as_str().unwrap()];
                            (hex_to(r["unsigned"].as_str().unwrap()), sigs_of(r))
                        })
                        .collect();
                    let view: Vec<(&[u8], &[RawSig])> = owned
                        .iter()
                        .map(|(u, s)| (u.as_slice(), s.as_slice()))
                        .collect();
                    state.observe_pinned_run(&view, sound)
                } else {
                    let r = &records[step["record"].as_str().unwrap()];
                    let u = hex_to(r["unsigned"].as_str().unwrap());
                    let s = sigs_of(r);
                    state.observe(&u, &s, sound)
                };
                assert_eq!(outcome, step["outcome"].as_str().unwrap(), "{}", sc["name"]);
            }
            let got = state.summary(sound);
            let fin = &sc["final"];
            assert_eq!(
                got.status,
                fin["status"].as_str().unwrap(),
                "{}",
                sc["name"]
            );
            assert_eq!(
                got.head_seq,
                fin["head_seq"].as_u64().unwrap(),
                "{}",
                sc["name"]
            );
            assert_eq!(
                got.head_digest.as_deref(),
                fin["head_digest"].as_str(),
                "{}",
                sc["name"]
            );
            assert_eq!(got.fork_seq, fin["fork_seq"].as_u64(), "{}", sc["name"]);
            assert_eq!(
                got.handoff.as_deref(),
                fin["handoff"].as_str(),
                "{}",
                sc["name"]
            );
            assert_eq!(
                got.authority.as_deref(),
                fin["authority"].as_str(),
                "{}",
                sc["name"]
            );
            let ev: Vec<String> = fin["evidence"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();
            assert_eq!(got.evidence, ev, "{}", sc["name"]);
        }
    }

    #[test]
    fn malformed_cases_match() {
        let doc = load();
        for case in doc["malformed"].as_array().unwrap() {
            let bytes = hex_to(case["bytes"].as_str().unwrap());
            let outcome = match parse_record(&bytes) {
                Ok(_) => "accepted".into(),
                Err(Reject(r)) => format!("rejected:{r}"),
            };
            assert_eq!(
                outcome,
                case["outcome"].as_str().unwrap(),
                "{}",
                case["name"]
            );
        }
    }

    #[test]
    fn a_flipped_signature_is_not_accepted() {
        let doc = load();
        let r = &doc["records"]["g1"];
        let mut u = hex_to(r["unsigned"].as_str().unwrap());
        let mut sigs = sigs_of(r);
        sigs[0].sig[0] ^= 0xff;
        let mut state = NativeState::new();
        assert_eq!(
            state.observe(&u, &sigs, true),
            "rejected:missing-possession"
        );
        u[10] ^= 0x01;
        let _ = u;
    }

    #[test]
    fn same_record_alias_is_role_overlap() {
        let doc = load();
        let g1 = hex_to(doc["records"]["g1"]["unsigned"].as_str().unwrap());
        let parsed = Value::from_bytes(&g1).unwrap();
        let control_key = req(req(&parsed, "control").unwrap(), "classical").unwrap();
        let key = req(control_key, "key")
            .unwrap()
            .as_bytes()
            .unwrap()
            .to_vec();
        let mut map = match parsed {
            Value::Map(m) => m,
            _ => panic!(),
        };
        let op = Value::Map(vec![
            ("alg".into(), Value::Text("x-alias".into())),
            ("key".into(), Value::Bytes(key)),
            (
                "privileges".into(),
                Value::Array(vec![Value::Text("auth".into())]),
            ),
        ]);
        for (k, v) in &mut map {
            if k == "operational" {
                *v = Value::Array(vec![op]);
                break;
            }
        }
        let bytes = Value::Map(map).to_bytes();
        assert!(matches!(parse_record(&bytes), Err(Reject("role-overlap"))));
    }

    fn sign(secret: &[u8; 32], msg: &[u8]) -> Vec<u8> {
        let sk = ed25519_dalek::SigningKey::from_bytes(secret);
        sk.sign(msg).to_bytes().to_vec()
    }

    fn genesis(secret: &[u8; 32], next: Option<[u8; 32]>) -> (Vec<u8>, Vec<RawSig>, [u8; 32]) {
        let pk = ed25519_dalek::SigningKey::from_bytes(secret)
            .verifying_key()
            .to_bytes();
        let xid = xid_for_ed25519(&pk);
        let mut control = vec![(
            "classical".into(),
            Value::Map(vec![
                ("alg".into(), Value::Text("ed25519".into())),
                ("key".into(), Value::Bytes(pk.to_vec())),
            ]),
        )];
        if let Some(n) = next {
            control.push(("next".into(), Value::Bytes(n.to_vec())));
        }
        let rec = Value::Map(vec![
            ("v".into(), Value::Uint(2)),
            ("seq".into(), Value::Uint(1)),
            ("xid".into(), Value::Bytes(xid.to_vec())),
            ("control".into(), Value::Map(control)),
            ("operational".into(), Value::Array(vec![])),
        ]);
        let unsigned = rec.to_bytes();
        let msg = payload(&unsigned, NATIVE_DOMAIN);
        let sig = sign(secret, &msg);
        (
            unsigned,
            vec![RawSig {
                alg: "ed25519".into(),
                sig,
            }],
            xid,
        )
    }

    #[test]
    fn release_policy_extra_fixtures() {
        let s1 = [1u8; 32];
        let s2 = [2u8; 32];
        let pk2 = ed25519_dalek::SigningKey::from_bytes(&s2)
            .verifying_key()
            .to_bytes();
        let commit_to_2 = {
            let body = Value::Array(vec![
                Value::Text(NEXT_DOMAIN.into()),
                Value::Map(vec![(
                    "classical".into(),
                    Value::Map(vec![
                        ("alg".into(), Value::Text("ed25519".into())),
                        ("key".into(), Value::Bytes(pk2.to_vec())),
                    ]),
                )]),
            ]);
            sha256(&body.to_bytes())
        };
        // next at genesis, handoff at sequence 2 signed by the current key.
        let (g, gs, xid) = genesis(&s1, Some(commit_to_2));
        let mut state = NativeState::new();
        assert_eq!(state.observe(&g, &gs, true), "accepted");
        let prev = sha256(&g);
        let hand = Value::Map(vec![
            ("v".into(), Value::Uint(3)),
            ("seq".into(), Value::Uint(2)),
            ("xid".into(), Value::Bytes(xid.to_vec())),
            ("prev".into(), Value::Bytes(prev.to_vec())),
        ])
        .to_bytes();
        let hmsg = payload(&hand, HANDOFF_DOMAIN);
        let hsig = vec![RawSig {
            alg: "ed25519".into(),
            sig: sign(&s1, &hmsg),
        }];
        assert_eq!(
            state.observe(&hand, &hsig, true),
            "rejected:commitment-violated"
        );
        assert_eq!(state.summary(true).status, "active");
        assert!(state.summary(true).evidence.is_empty());

        // Rotation to the committed keys without the incoming signature.
        let pk1 = ed25519_dalek::SigningKey::from_bytes(&s1)
            .verifying_key()
            .to_bytes();
        let rot = Value::Map(vec![
            ("v".into(), Value::Uint(2)),
            ("seq".into(), Value::Uint(2)),
            ("xid".into(), Value::Bytes(xid.to_vec())),
            ("prev".into(), Value::Bytes(prev.to_vec())),
            (
                "control".into(),
                Value::Map(vec![(
                    "classical".into(),
                    Value::Map(vec![
                        ("alg".into(), Value::Text("ed25519".into())),
                        ("key".into(), Value::Bytes(pk2.to_vec())),
                    ]),
                )]),
            ),
            ("operational".into(), Value::Array(vec![])),
        ])
        .to_bytes();
        let rmsg = payload(&rot, NATIVE_DOMAIN);
        let only_old = vec![RawSig {
            alg: "ed25519".into(),
            sig: sign(&s1, &rmsg),
        }];
        assert_eq!(
            state.observe(&rot, &only_old, true),
            "rejected:missing-possession"
        );

        // Genesis that commits to its own key set accepts a successor that drops it.
        let self_next = {
            let body = Value::Array(vec![
                Value::Text(NEXT_DOMAIN.into()),
                Value::Map(vec![(
                    "classical".into(),
                    Value::Map(vec![
                        ("alg".into(), Value::Text("ed25519".into())),
                        ("key".into(), Value::Bytes(pk1.to_vec())),
                    ]),
                )]),
            ]);
            sha256(&body.to_bytes())
        };
        let (sg, sgs, sxid) = genesis(&s1, Some(self_next));
        let mut state = NativeState::new();
        assert_eq!(state.observe(&sg, &sgs, true), "accepted");
        let sprev = sha256(&sg);
        let drop = Value::Map(vec![
            ("v".into(), Value::Uint(2)),
            ("seq".into(), Value::Uint(2)),
            ("xid".into(), Value::Bytes(sxid.to_vec())),
            ("prev".into(), Value::Bytes(sprev.to_vec())),
            (
                "control".into(),
                Value::Map(vec![(
                    "classical".into(),
                    Value::Map(vec![
                        ("alg".into(), Value::Text("ed25519".into())),
                        ("key".into(), Value::Bytes(pk1.to_vec())),
                    ]),
                )]),
            ),
            ("operational".into(), Value::Array(vec![])),
        ])
        .to_bytes();
        let dmsg = payload(&drop, NATIVE_DOMAIN);
        let dsig = vec![RawSig {
            alg: "ed25519".into(),
            sig: sign(&s1, &dmsg),
        }];
        assert_eq!(state.observe(&drop, &dsig, true), "accepted");
    }

    fn with_operational(secret: &[u8; 32], alg: &str, key: Vec<u8>) -> (Vec<u8>, Vec<RawSig>) {
        let pk = ed25519_dalek::SigningKey::from_bytes(secret)
            .verifying_key()
            .to_bytes();
        let xid = xid_for_ed25519(&pk);
        let rec = Value::Map(vec![
            ("v".into(), Value::Uint(2)),
            ("seq".into(), Value::Uint(1)),
            ("xid".into(), Value::Bytes(xid.to_vec())),
            (
                "control".into(),
                Value::Map(vec![(
                    "classical".into(),
                    Value::Map(vec![
                        ("alg".into(), Value::Text("ed25519".into())),
                        ("key".into(), Value::Bytes(pk.to_vec())),
                    ]),
                )]),
            ),
            (
                "operational".into(),
                Value::Array(vec![Value::Map(vec![
                    ("alg".into(), Value::Text(alg.into())),
                    ("key".into(), Value::Bytes(key)),
                    (
                        "privileges".into(),
                        Value::Array(vec![Value::Text("auth".into())]),
                    ),
                ])]),
            ),
        ]);
        let unsigned = rec.to_bytes();
        let msg = payload(&unsigned, NATIVE_DOMAIN);
        (
            unsigned,
            vec![RawSig {
                alg: "ed25519".into(),
                sig: sign(secret, &msg),
            }],
        )
    }

    #[test]
    fn p256_must_be_compressed_and_ed25519_y_must_be_canonical() {
        let secret = [9u8; 32];
        let sk = p256::ecdsa::SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
        let vk = sk.verifying_key();
        let compressed = vk.to_encoded_point(true).as_bytes().to_vec();
        let uncompressed = vk.to_encoded_point(false).as_bytes().to_vec();
        assert_eq!(compressed.len(), 33);
        assert_eq!(uncompressed.len(), 65);

        let (ok_bytes, ok_sigs) = with_operational(&secret, "p256", compressed);
        let mut state = NativeState::new();
        assert_eq!(state.observe(&ok_bytes, &ok_sigs, true), "accepted");

        let (bad_p, _) = with_operational(&secret, "p256", uncompressed);
        assert!(matches!(parse_record(&bad_p), Err(Reject("malformed"))));

        // y = p + 3, which reduces to 3. Dalek accepts it; the canonical check must not.
        let noncanonical =
            hex_to("f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        let decoded =
            ed25519_dalek::VerifyingKey::from_bytes(noncanonical.as_slice().try_into().unwrap())
                .unwrap();
        assert!(!decoded.is_weak());
        let (bad_ed, _) = with_operational(&secret, "ed25519", noncanonical.clone());
        assert!(matches!(parse_record(&bad_ed), Err(Reject("malformed"))));

        let mut control = match Value::from_bytes(&ok_bytes).unwrap() {
            Value::Map(m) => m,
            _ => panic!(),
        };
        for (k, v) in &mut control {
            if k == "control" {
                *v = Value::Map(vec![(
                    "classical".into(),
                    Value::Map(vec![
                        ("alg".into(), Value::Text("ed25519".into())),
                        ("key".into(), Value::Bytes(noncanonical.clone())),
                    ]),
                )]);
            }
        }
        assert!(matches!(
            parse_record(&Value::Map(control).to_bytes()),
            Err(Reject("malformed"))
        ));
    }

    #[test]
    fn document_projection_checks_digest_decode_and_xid() {
        use bc_xid::{XIDDocument, XIDGenesisMarkOptions, XIDInceptionKeyOptions};
        let doc = XIDDocument::new(XIDInceptionKeyOptions::Default, XIDGenesisMarkOptions::None);
        use dcbor::CBOREncodable;
        let bytes = bc_envelope::Envelope::from(doc.clone()).to_cbor_data();
        let digest = sha256(&bytes);
        let xid = *bc_components::XIDProvider::xid(&doc).data();
        document_projection(&xid, Some(&digest), &bytes).unwrap();
        let mut bad = bytes.clone();
        bad.push(0);
        assert!(document_projection(&xid, Some(&digest), &bad).is_err());
        let other = [0u8; 32];
        assert!(document_projection(&other, Some(&digest), &bytes).is_err());
        assert!(document_projection(&xid, None, &bytes).is_err());
    }
}
