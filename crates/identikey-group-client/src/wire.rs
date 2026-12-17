//! The shapes of `identikey-group-service-v1` (section 2.3, 5, 6, 7, 10.2),
//! and reading the group standard's `Settled`, head, and bundle members out
//! of bytes a server sent.
//!
//! Every body is one item of deterministic CBOR. A request map is closed; a
//! response map is open, so a reader here ignores keys it does not know,
//! except in `Settled` and the head, which are the group standard's closed
//! shapes (§13).

use dcbor::{CBOR, CBORCase, Map};
use identikey_group::{By, Head, Key, Settled};

/// The profile name a `Service` map carries.
pub const PROFILE: &str = "identikey-group-service-v1";
/// The largest request body a server accepts (profile 2.1).
pub const MAX_REQUEST: usize = 131_072;
/// The most keys a custody request may carry (profile 10.2).
pub const MAX_CUSTODY_KEYS: usize = 2_049;
/// Nesting bound for anything read from a server. The group standard's
/// payloads nest at most 16 deep (§5.4); a response map adds a few levels.
const MAX_DEPTH: usize = 24;

/// Bytes that are not the shape a route answers with.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("malformed {0}")]
pub struct WireError(pub &'static str);

type Result<T> = std::result::Result<T, WireError>;

/// Decode one deterministic CBOR item. The walk before `dcbor` bounds
/// nesting and lengths without recursion, so a hostile server cannot
/// exhaust the client's stack.
pub fn decode(bytes: &[u8]) -> Result<CBOR> {
    if !shallow(bytes) {
        return Err(WireError("cbor"));
    }
    let cbor = CBOR::try_from_data(bytes).map_err(|_| WireError("cbor"))?;
    if cbor.to_cbor_data() != bytes {
        return Err(WireError("cbor"));
    }
    Ok(cbor)
}

fn shallow(data: &[u8]) -> bool {
    let mut open: Vec<u64> = Vec::new();
    let mut pos = 0usize;
    let mut top = false;
    loop {
        match open.last_mut() {
            None if top => break,
            None => top = true,
            Some(0) => {
                open.pop();
                continue;
            }
            Some(n) => *n -= 1,
        }
        let Some(&initial) = data.get(pos) else {
            return false;
        };
        let (major, info) = (initial >> 5, initial & 0x1f);
        let width = match info {
            0..=23 => 0,
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => return false,
        };
        let start = pos + 1;
        let Some(arg_bytes) = data.get(start..start + width) else {
            return false;
        };
        let arg = if width == 0 {
            u64::from(info)
        } else {
            arg_bytes
                .iter()
                .fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
        };
        pos = start + width;
        match major {
            2 | 3 => {
                let Ok(len) = usize::try_from(arg) else {
                    return false;
                };
                let Some(next) = pos.checked_add(len) else {
                    return false;
                };
                if next > data.len() {
                    return false;
                }
                pos = next;
            }
            4 => open.push(arg),
            5 => match arg.checked_mul(2) {
                Some(n) => open.push(n),
                None => return false,
            },
            6 => open.push(1),
            _ => {}
        }
        let left = (data.len() - pos) as u64;
        if open.len() > MAX_DEPTH || open.iter().any(|n| *n > left) {
            return false;
        }
    }
    pos == data.len()
}

// ---------------------------------------------------------------------------
// Field access
// ---------------------------------------------------------------------------

struct Fields<'a>(Vec<(&'a str, &'a CBOR)>);

impl<'a> Fields<'a> {
    fn of(cbor: &'a CBOR, what: &'static str) -> Result<Self> {
        let map = cbor.as_map().ok_or(WireError(what))?;
        let mut out = Vec::with_capacity(map.len());
        for (k, v) in map.iter() {
            out.push((k.as_text().ok_or(WireError(what))?, v));
        }
        Ok(Fields(out))
    }

    fn get(&self, name: &str) -> Option<&'a CBOR> {
        self.0.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
    }

    fn req(&self, name: &str, what: &'static str) -> Result<&'a CBOR> {
        self.get(name).ok_or(WireError(what))
    }

    fn closed(&self, allowed: &[&str], what: &'static str) -> Result<()> {
        if self.0.iter().all(|(k, _)| allowed.contains(k)) {
            Ok(())
        } else {
            Err(WireError(what))
        }
    }
}

fn uint(c: &CBOR, what: &'static str) -> Result<u64> {
    match c.as_case() {
        CBORCase::Unsigned(n) => Ok(*n),
        _ => Err(WireError(what)),
    }
}

fn bytes<'a>(c: &'a CBOR, what: &'static str) -> Result<&'a [u8]> {
    c.as_byte_string().ok_or(WireError(what))
}

fn fixed<const N: usize>(c: &CBOR, what: &'static str) -> Result<[u8; N]> {
    bytes(c, what)?.try_into().map_err(|_| WireError(what))
}

fn text<'a>(c: &'a CBOR, what: &'static str) -> Result<&'a str> {
    c.as_text().ok_or(WireError(what))
}

fn array<'a>(c: &'a CBOR, what: &'static str) -> Result<&'a [CBOR]> {
    c.as_array().ok_or(WireError(what))
}

fn keys_of(c: &CBOR, what: &'static str) -> Result<Vec<Key>> {
    array(c, what)?
        .iter()
        .map(|k| Key::from_cbor(k).map_err(|_| WireError(what)))
        .collect()
}

fn keys_cbor(keys: &[Key]) -> CBOR {
    CBOR::from(keys.iter().map(Key::to_cbor).collect::<Vec<_>>())
}

// ---------------------------------------------------------------------------
// Shapes
// ---------------------------------------------------------------------------

/// `Tip` (profile 2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tip {
    pub seq: u64,
    pub entry: [u8; 32],
}

impl Tip {
    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        m.insert("seq", self.seq);
        m.insert("entry", CBOR::to_byte_string(self.entry));
        CBOR::from(m)
    }

    fn from_cbor(c: &CBOR) -> Result<Tip> {
        let f = Fields::of(c, "tip")?;
        Ok(Tip {
            seq: uint(f.req("seq", "tip")?, "tip")?,
            entry: fixed(f.req("entry", "tip")?, "tip")?,
        })
    }
}

/// `Proposal` (profile 2.3): a signed entry and one key per signature, in
/// wire order. Also the file a proposal travels in between people.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub op: Vec<u8>,
    pub keys: Vec<Key>,
}

impl Proposal {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut m = Map::new();
        m.insert("op", CBOR::to_byte_string(&self.op));
        m.insert("keys", keys_cbor(&self.keys));
        CBOR::from(m).to_cbor_data()
    }

    /// Read a proposal, closed as a request is.
    pub fn from_bytes(b: &[u8]) -> Result<Proposal> {
        let c = decode(b)?;
        let f = Fields::of(&c, "proposal")?;
        f.closed(&["op", "keys"], "proposal")?;
        let keys = keys_of(f.req("keys", "proposal")?, "proposal")?;
        if keys.is_empty() {
            return Err(WireError("proposal"));
        }
        Ok(Proposal {
            op: bytes(f.req("op", "proposal")?, "proposal")?.to_vec(),
            keys,
        })
    }
}

/// `Signature` (profile 2.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub key: Key,
    pub sig: [u8; 64],
}

impl Signature {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut m = Map::new();
        m.insert("key", self.key.to_cbor());
        m.insert("sig", CBOR::to_byte_string(self.sig));
        CBOR::from(m).to_cbor_data()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Signature> {
        let c = decode(b)?;
        let f = Fields::of(&c, "signature")?;
        f.closed(&["key", "sig"], "signature")?;
        let key = Key::from_cbor(f.req("key", "signature")?).map_err(|_| WireError("signature"))?;
        Ok(Signature {
            key,
            sig: fixed(f.req("sig", "signature")?, "signature")?,
        })
    }
}

/// Where a delivered settled entry went (profile 2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlacedAs {
    Chain,
    Rival,
    Known,
    Ignored,
}

impl PlacedAs {
    pub fn as_str(self) -> &'static str {
        match self {
            PlacedAs::Chain => "chain",
            PlacedAs::Rival => "rival",
            PlacedAs::Known => "known",
            PlacedAs::Ignored => "ignored",
        }
    }

    fn from_str(s: &str) -> Option<PlacedAs> {
        Some(match s {
            "chain" => PlacedAs::Chain,
            "rival" => PlacedAs::Rival,
            "known" => PlacedAs::Known,
            "ignored" => PlacedAs::Ignored,
            _ => return None,
        })
    }
}

/// `Placed` (profile 2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placed {
    pub tip: Option<Tip>,
    pub placed: PlacedAs,
}

impl Placed {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut m = Map::new();
        if let Some(t) = &self.tip {
            m.insert("tip", t.to_cbor());
        }
        m.insert("placed", self.placed.as_str());
        CBOR::from(m).to_cbor_data()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Placed> {
        let c = decode(b)?;
        let f = Fields::of(&c, "placed")?;
        let placed = PlacedAs::from_str(text(f.req("placed", "placed")?, "placed")?)
            .ok_or(WireError("placed"))?;
        Ok(Placed {
            tip: f.get("tip").map(Tip::from_cbor).transpose()?,
            placed,
        })
    }
}

/// `Service` (profile 2.3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Service {
    pub roles: Vec<String>,
    pub keys: Vec<Key>,
    pub witnesses: Vec<(Key, String)>,
}

impl Service {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut m = Map::new();
        m.insert("profile", PROFILE);
        m.insert(
            "roles",
            CBOR::from(
                self.roles
                    .iter()
                    .map(|r| CBOR::from(r.as_str()))
                    .collect::<Vec<_>>(),
            ),
        );
        if !self.keys.is_empty() {
            m.insert("keys", keys_cbor(&self.keys));
        }
        if !self.witnesses.is_empty() {
            let w: Vec<CBOR> = self
                .witnesses
                .iter()
                .map(|(k, u)| {
                    let mut e = Map::new();
                    e.insert("key", k.to_cbor());
                    e.insert("url", u.as_str());
                    CBOR::from(e)
                })
                .collect();
            m.insert("witnesses", w);
        }
        CBOR::from(m).to_cbor_data()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Service> {
        let c = decode(b)?;
        let f = Fields::of(&c, "service")?;
        if text(f.req("profile", "service")?, "service")? != PROFILE {
            return Err(WireError("service profile"));
        }
        let roles = array(f.req("roles", "service")?, "service")?
            .iter()
            .map(|r| text(r, "service").map(str::to_owned))
            .collect::<Result<Vec<_>>>()?;
        let keys = f
            .get("keys")
            .map(|k| keys_of(k, "service"))
            .transpose()?
            .unwrap_or_default();
        let mut witnesses = Vec::new();
        if let Some(w) = f.get("witnesses") {
            for e in array(w, "service")? {
                let ef = Fields::of(e, "service")?;
                let key =
                    Key::from_cbor(ef.req("key", "service")?).map_err(|_| WireError("service"))?;
                witnesses.push((key, text(ef.req("url", "service")?, "service")?.to_owned()));
            }
        }
        Ok(Service {
            roles,
            keys,
            witnesses,
        })
    }
}

/// A proposal's status at a registrar (profile 5.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Open,
    Approved,
    Settled,
    Superseded,
    Expired,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Open => "open",
            Status::Approved => "approved",
            Status::Settled => "settled",
            Status::Superseded => "superseded",
            Status::Expired => "expired",
        }
    }

    fn from_str(s: &str) -> Option<Status> {
        Some(match s {
            "open" => Status::Open,
            "approved" => Status::Approved,
            "settled" => Status::Settled,
            "superseded" => Status::Superseded,
            "expired" => Status::Expired,
            _ => return None,
        })
    }
}

/// `ProposalView` (profile 5.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalView {
    pub entry: [u8; 32],
    pub seq: u64,
    pub op: Vec<u8>,
    pub keys: Vec<Key>,
    pub exp: Option<u64>,
    pub status: Status,
}

impl ProposalView {
    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        m.insert("entry", CBOR::to_byte_string(self.entry));
        m.insert("seq", self.seq);
        m.insert("op", CBOR::to_byte_string(&self.op));
        m.insert("keys", keys_cbor(&self.keys));
        if let Some(e) = self.exp {
            m.insert("exp", e);
        }
        m.insert("status", self.status.as_str());
        CBOR::from(m)
    }

    fn from_cbor(c: &CBOR) -> Result<ProposalView> {
        let w = "proposal view";
        let f = Fields::of(c, w)?;
        Ok(ProposalView {
            entry: fixed(f.req("entry", w)?, w)?,
            seq: uint(f.req("seq", w)?, w)?,
            op: bytes(f.req("op", w)?, w)?.to_vec(),
            keys: keys_of(f.req("keys", w)?, w)?,
            exp: f.get("exp").map(|e| uint(e, w)).transpose()?,
            status: Status::from_str(text(f.req("status", w)?, w)?).ok_or(WireError(w))?,
        })
    }

    pub fn from_bytes(b: &[u8]) -> Result<ProposalView> {
        Self::from_cbor(&decode(b)?)
    }

    pub fn proposal(&self) -> Proposal {
        Proposal {
            op: self.op.clone(),
            keys: self.keys.clone(),
        }
    }
}

/// The list of proposals at the tip (profile 5.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalList {
    pub tip: Option<Tip>,
    pub proposals: Vec<ProposalView>,
}

impl ProposalList {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut m = Map::new();
        if let Some(t) = &self.tip {
            m.insert("tip", t.to_cbor());
        }
        m.insert(
            "proposals",
            self.proposals
                .iter()
                .map(ProposalView::to_cbor)
                .collect::<Vec<_>>(),
        );
        CBOR::from(m).to_cbor_data()
    }

    pub fn from_bytes(b: &[u8]) -> Result<ProposalList> {
        let c = decode(b)?;
        let f = Fields::of(&c, "proposal list")?;
        let proposals = array(f.req("proposals", "proposal list")?, "proposal list")?
            .iter()
            .map(ProposalView::from_cbor)
            .collect::<Result<Vec<_>>>()?;
        Ok(ProposalList {
            tip: f.get("tip").map(Tip::from_cbor).transpose()?,
            proposals,
        })
    }
}

/// `GET R/groups/{xid}` (profile 5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupView {
    pub xid: [u8; 32],
    pub tip: Option<Tip>,
    pub proposals: u64,
}

impl GroupView {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut m = Map::new();
        m.insert("xid", CBOR::to_byte_string(self.xid));
        if let Some(t) = &self.tip {
            m.insert("tip", t.to_cbor());
        }
        m.insert("proposals", self.proposals);
        CBOR::from(m).to_cbor_data()
    }

    pub fn from_bytes(b: &[u8]) -> Result<GroupView> {
        let c = decode(b)?;
        let f = Fields::of(&c, "group view")?;
        Ok(GroupView {
            xid: fixed(f.req("xid", "group view")?, "group view")?,
            tip: f.get("tip").map(Tip::from_cbor).transpose()?,
            proposals: uint(f.req("proposals", "group view")?, "group view")?,
        })
    }
}

/// The `Error` map (profile section 7).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ErrorBody {
    pub error: String,
    pub reason: Option<String>,
    pub seq: Option<u64>,
    pub entry: Option<[u8; 32]>,
    pub tip: Option<Tip>,
    pub detail: Option<String>,
}

impl ErrorBody {
    pub fn new(error: &str) -> ErrorBody {
        ErrorBody {
            error: error.to_owned(),
            ..Default::default()
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut m = Map::new();
        m.insert("error", self.error.as_str());
        if let Some(r) = &self.reason {
            m.insert("reason", r.as_str());
        }
        if let Some(s) = self.seq {
            m.insert("seq", s);
        }
        if let Some(e) = &self.entry {
            m.insert("entry", CBOR::to_byte_string(e));
        }
        if let Some(t) = &self.tip {
            m.insert("tip", t.to_cbor());
        }
        if let Some(d) = &self.detail {
            m.insert("detail", d.as_str());
        }
        CBOR::from(m).to_cbor_data()
    }

    /// `None` when the body is not an `Error` map: something between the
    /// client and the server answered (profile 2.1).
    pub fn from_bytes(b: &[u8]) -> Option<ErrorBody> {
        let c = decode(b).ok()?;
        let f = Fields::of(&c, "error").ok()?;
        Some(ErrorBody {
            error: f.get("error")?.as_text()?.to_owned(),
            reason: f.get("reason").and_then(|r| r.as_text()).map(str::to_owned),
            seq: f.get("seq").and_then(|s| uint(s, "error").ok()),
            entry: f.get("entry").and_then(|e| fixed(e, "error").ok()),
            tip: f.get("tip").and_then(|t| Tip::from_cbor(t).ok()),
            detail: f.get("detail").and_then(|d| d.as_text()).map(str::to_owned),
        })
    }
}

/// `POST W/custody` request (profile 10.2).
pub fn custody_request(keys: &[Key]) -> Vec<u8> {
    let mut m = Map::new();
    m.insert("keys", keys_cbor(keys));
    CBOR::from(m).to_cbor_data()
}

pub fn custody_request_from(b: &[u8]) -> Result<Vec<Key>> {
    let c = decode(b)?;
    let f = Fields::of(&c, "custody")?;
    f.closed(&["keys"], "custody")?;
    let keys = keys_of(f.req("keys", "custody")?, "custody")?;
    if keys.is_empty() || keys.len() > MAX_CUSTODY_KEYS {
        return Err(WireError("custody"));
    }
    Ok(keys)
}

/// `POST W/custody` answer (profile 10.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Custody {
    pub held: Vec<Key>,
    pub time: u64,
}

impl Custody {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut m = Map::new();
        m.insert("held", keys_cbor(&self.held));
        m.insert("time", self.time);
        CBOR::from(m).to_cbor_data()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Custody> {
        let c = decode(b)?;
        let f = Fields::of(&c, "custody")?;
        Ok(Custody {
            held: keys_of(f.req("held", "custody")?, "custody")?,
            time: uint(f.req("time", "custody")?, "custody")?,
        })
    }
}

/// `POST W/groups/{xid}/head` request (profile 6.6).
pub fn head_request(nonce: Option<[u8; 32]>) -> Vec<u8> {
    let mut m = Map::new();
    if let Some(n) = nonce {
        m.insert("nonce", CBOR::to_byte_string(n));
    }
    CBOR::from(m).to_cbor_data()
}

pub fn head_request_from(b: &[u8]) -> Result<Option<[u8; 32]>> {
    let c = decode(b)?;
    let f = Fields::of(&c, "head request")?;
    f.closed(&["nonce"], "head request")?;
    f.get("nonce").map(|n| fixed(n, "head request")).transpose()
}

// ---------------------------------------------------------------------------
// The group standard's payloads (§13)
// ---------------------------------------------------------------------------

pub fn head_cbor(h: &Head) -> CBOR {
    let mut m = Map::new();
    m.insert("seq", h.seq);
    m.insert("entry", CBOR::to_byte_string(h.entry));
    m.insert("time", h.time);
    m.insert("nonce", CBOR::to_byte_string(h.nonce));
    m.insert("sig", CBOR::to_byte_string(h.sig));
    CBOR::from(m)
}

fn head_from_cbor(c: &CBOR) -> Result<Head> {
    let w = "head";
    let f = Fields::of(c, w)?;
    f.closed(&["seq", "entry", "time", "nonce", "sig"], w)?;
    Ok(Head {
        seq: uint(f.req("seq", w)?, w)?,
        entry: fixed(f.req("entry", w)?, w)?,
        time: uint(f.req("time", w)?, w)?,
        nonce: fixed(f.req("nonce", w)?, w)?,
        sig: fixed(f.req("sig", w)?, w)?,
    })
}

pub fn head_from_bytes(b: &[u8]) -> Result<Head> {
    head_from_cbor(&decode(b)?)
}

pub fn head_to_bytes(h: &Head) -> Vec<u8> {
    head_cbor(h).to_cbor_data()
}

fn settled_from_cbor(c: &CBOR) -> Result<Settled> {
    let w = "settled";
    let f = Fields::of(c, w)?;
    f.closed(&["op", "keys", "by", "time", "receipt"], w)?;
    let keys = keys_of(f.req("keys", w)?, w)?;
    if keys.is_empty() {
        return Err(WireError(w));
    }
    Ok(Settled {
        op: bytes(f.req("op", w)?, w)?.to_vec(),
        keys,
        by: By::from_text(text(f.req("by", w)?, w)?).ok_or(WireError(w))?,
        time: uint(f.req("time", w)?, w)?,
        receipt: fixed(f.req("receipt", w)?, w)?,
    })
}

/// Read a `Settled` by its closed shape (§13).
pub fn settled_from_bytes(b: &[u8]) -> Result<Settled> {
    settled_from_cbor(&decode(b)?)
}

pub fn settled_to_bytes(s: &Settled) -> Vec<u8> {
    s.to_cbor().to_cbor_data()
}

/// The settled entries of a bundle's chain and its rivals. The client reads a
/// bundle this way only to relay entries it already gave its verifier.
pub fn bundle_members(b: &[u8]) -> Result<(Vec<Settled>, Vec<Settled>)> {
    let c = decode(b)?;
    let f = Fields::of(&c, "bundle")?;
    let entries = array(f.req("entries", "bundle")?, "bundle")?
        .iter()
        .map(settled_from_cbor)
        .collect::<Result<Vec<_>>>()?;
    let rival = match f.get("rival") {
        Some(r) => array(r, "bundle")?
            .iter()
            .map(settled_from_cbor)
            .collect::<Result<Vec<_>>>()?,
        None => Vec::new(),
    };
    Ok((entries, rival))
}

/// The bundle with its `head` member replaced (profile 8.2): the head is
/// signed, and the bundle as a whole is not.
pub fn with_head(bundle: &[u8], head: &Head) -> Result<Vec<u8>> {
    let c = decode(bundle)?;
    let map = c.as_map().ok_or(WireError("bundle"))?;
    let mut out = Map::new();
    for (k, v) in map.iter() {
        if k.as_text() != Some("head") {
            out.insert(k.clone(), v.clone());
        }
    }
    out.insert("head", head_cbor(head));
    Ok(CBOR::from(out).to_cbor_data())
}

/// The bundle without a head.
pub fn without_head(bundle: &[u8]) -> Result<Vec<u8>> {
    let c = decode(bundle)?;
    let map = c.as_map().ok_or(WireError("bundle"))?;
    let mut out = Map::new();
    for (k, v) in map.iter() {
        if k.as_text() != Some("head") {
            out.insert(k.clone(), v.clone());
        }
    }
    Ok(CBOR::from(out).to_cbor_data())
}

/// The sequence of the last entry of a bundle's chain.
pub fn bundle_last_seq(b: &[u8]) -> Result<u64> {
    let (entries, _) = bundle_members(b)?;
    (entries.len() as u64)
        .checked_sub(1)
        .ok_or(WireError("bundle"))
}

// ---------------------------------------------------------------------------
// Text forms (encoding-conventions.md)
// ---------------------------------------------------------------------------

pub fn b58(bytes: &[u8]) -> String {
    bs58::encode(bytes).into_string()
}

/// Base58 of exactly 32 bytes, with one text per value (profile 2.2).
pub fn from_b58_32(s: &str) -> Option<[u8; 32]> {
    let v = bs58::decode(s).into_vec().ok()?;
    let a: [u8; 32] = v.try_into().ok()?;
    (b58(&a) == s).then_some(a)
}

pub fn key_b58(k: &Key) -> String {
    match k {
        Key::Ed25519(b) => b58(b),
        Key::Tagged { alg, key } => format!("{alg}:{}", b58(key)),
    }
}

pub fn key_from_b58(s: &str) -> Option<Key> {
    from_b58_32(s).map(Key::Ed25519)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deep_nesting_is_refused() {
        let mut deep = vec![0x81u8; 100_000];
        deep.push(0);
        assert!(decode(&deep).is_err());
    }

    #[test]
    fn shapes_round_trip() {
        let p = Proposal {
            op: vec![1, 2, 3],
            keys: vec![Key::Ed25519([7; 32])],
        };
        assert_eq!(Proposal::from_bytes(&p.to_bytes()).unwrap(), p);
        let pl = Placed {
            tip: Some(Tip {
                seq: 3,
                entry: [9; 32],
            }),
            placed: PlacedAs::Chain,
        };
        assert_eq!(Placed::from_bytes(&pl.to_bytes()).unwrap(), pl);
        let e = ErrorBody {
            error: "tip".into(),
            seq: Some(2),
            ..Default::default()
        };
        assert_eq!(ErrorBody::from_bytes(&e.to_bytes()).unwrap(), e);
    }

    #[test]
    fn base58_has_one_text() {
        let x = [5u8; 32];
        assert_eq!(from_b58_32(&b58(&x)), Some(x));
        assert_eq!(from_b58_32(&format!("1{}", b58(&x))), None);
    }
}
