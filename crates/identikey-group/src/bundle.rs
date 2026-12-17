//! Transport (§13): `Settled` and `LogBundle`.
//!
//! ```text
//! Settled   := { "op": bstr, "keys": [+ Key], "by": "witness" / "exit",
//!                "time": uint, "receipt": bstr }          ; 64 bytes
//! LogBundle := { "v": 1, "entries": [+ Settled], ? "rival": [+ Settled],
//!                ? "head": { "seq": uint, "entry": bstr, "time": uint,
//!                            "nonce": bstr, "sig": bstr } }
//! ```
//!
//! A bundle is one dCBOR item. Its maps are closed. `keys` is in wire order
//! and `entries` in sequence order; neither is sorted. The types here write a
//! bundle as they hold it, so a builder can also write a broken one.

use dcbor::{Map, CBOR};

use crate::{
    cbor::{self, Fields},
    head::Head,
    key::Key,
    reason::Reason,
    settle::{By, Receipt},
};

/// One settled entry as transported (§13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settled {
    /// The signed entry (§4.3).
    pub op: Vec<u8>,
    /// One key per signature, in wire order.
    pub keys: Vec<Key>,
    pub by: By,
    pub time: u64,
    pub receipt: [u8; 64],
}

impl Settled {
    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        m.insert("op", CBOR::to_byte_string(&self.op));
        m.insert("keys", self.keys.iter().map(Key::to_cbor).collect::<Vec<_>>());
        m.insert("by", self.by.as_str());
        m.insert("time", self.time);
        m.insert("receipt", CBOR::to_byte_string(self.receipt));
        CBOR::from(m)
    }
}

/// `LogBundle` (§13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    pub entries: Vec<Settled>,
    /// Written only when not empty.
    pub rival: Vec<Settled>,
    pub head: Option<Head>,
}

impl Bundle {
    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        m.insert("v", 1u64);
        m.insert("entries", self.entries.iter().map(Settled::to_cbor).collect::<Vec<_>>());
        if !self.rival.is_empty() {
            m.insert("rival", self.rival.iter().map(Settled::to_cbor).collect::<Vec<_>>());
        }
        if let Some(h) = &self.head {
            let mut hm = Map::new();
            hm.insert("seq", h.seq);
            hm.insert("entry", CBOR::to_byte_string(h.entry));
            hm.insert("time", h.time);
            hm.insert("nonce", CBOR::to_byte_string(h.nonce));
            hm.insert("sig", CBOR::to_byte_string(h.sig));
            m.insert("head", CBOR::from(hm));
        }
        CBOR::from(m)
    }

    /// The bundle's bytes.
    pub fn to_bytes(&self) -> Vec<u8> { self.to_cbor().to_cbor_data() }
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// A settled entry as read: its keys are still CBOR, so a key that is not a
/// `Key` is reported against the entry that carries it, not the bundle.
pub(crate) struct RawSettled {
    pub op: Vec<u8>,
    pub keys: Vec<CBOR>,
    pub receipt: Receipt,
}

impl RawSettled {
    /// The keys as `Key` values (§2.2). The first that is not one rejects the
    /// entry as presented.
    pub fn keys(&self) -> Result<Vec<Key>, Reason> {
        self.keys.iter().map(Key::from_cbor).collect()
    }
}

pub(crate) struct RawBundle {
    pub entries: Vec<RawSettled>,
    pub rival: Vec<RawSettled>,
    pub head: Option<Head>,
}

/// Read a bundle: canonical dCBOR ([`Reason::BundleEncoding`]), then the
/// shape of §13 ([`Reason::BundleShape`]).
pub(crate) fn decode(bytes: &[u8]) -> Result<RawBundle, Reason> {
    let value = cbor::decode(bytes).ok_or(Reason::BundleEncoding)?;
    read(&value).ok_or(Reason::BundleShape)
}

fn read(value: &CBOR) -> Option<RawBundle> {
    let f = Fields::of(value).ok()?;
    f.closed(&["v", "entries", "rival", "head"]).ok()?;
    if cbor::as_unsigned(f.get("v")?)? != 1 {
        return None;
    }
    let entries = settled_list(f.get("entries")?)?;
    let rival = match f.get("rival") {
        None => Vec::new(),
        Some(r) => settled_list(r)?,
    };
    let head = match f.get("head") {
        None => None,
        Some(h) => Some(read_head(h)?),
    };
    Some(RawBundle { entries, rival, head })
}

/// `[+ Settled]`: present means not empty.
fn settled_list(value: &CBOR) -> Option<Vec<RawSettled>> {
    let items = value.as_array()?;
    if items.is_empty() {
        return None;
    }
    items.iter().map(read_settled).collect()
}

fn read_settled(value: &CBOR) -> Option<RawSettled> {
    let f = Fields::of(value).ok()?;
    f.closed(&["op", "keys", "by", "time", "receipt"]).ok()?;
    let op = f.get("op")?.as_byte_string()?.to_vec();
    let keys = f.get("keys")?.as_array()?.to_vec();
    if keys.is_empty() {
        return None;
    }
    let by = By::from_text(f.get("by")?.as_text()?)?;
    let time = cbor::as_unsigned(f.get("time")?)?;
    let sig: [u8; 64] = f.get("receipt")?.as_byte_string()?.try_into().ok()?;
    Some(RawSettled { op, keys, receipt: Receipt { by, time, sig } })
}

fn read_head(value: &CBOR) -> Option<Head> {
    let f = Fields::of(value).ok()?;
    f.closed(&["seq", "entry", "time", "nonce", "sig"]).ok()?;
    Some(Head {
        seq: cbor::as_unsigned(f.get("seq")?)?,
        entry: cbor::bytes32(f.get("entry")?).ok()?,
        time: cbor::as_unsigned(f.get("time")?)?,
        nonce: cbor::bytes32(f.get("nonce")?).ok()?,
        sig: f.get("sig")?.as_byte_string()?.try_into().ok()?,
    })
}
