//! What a verifier stores per group XID (§14), and its canonical bytes.
//!
//! The record has four parts, all kept with the same durability: the highest
//! head accepted, the tip (the last settled entry of the longest chain
//! verified, §10), a conflict verified (§9.3), and a sequence that could not
//! be read (§15). The caller persists [`Outcome::stored`] before acting on
//! the verdict.
//!
//! **One record per XID.** The bytes do not carry the XID (§14). The caller
//! keeps one record per group XID and passes back to [`verify`] only the
//! record it got for the same XID. A record passed for another XID is not
//! detected, and its head, tip, conflict, or unsupported finding would be
//! applied to the wrong group. A record that fails [`Stored::decode`] is
//! damaged storage: do not treat it as "no record", which would silently
//! make the call a first contact.
//!
//! [`verify`]: crate::verify()
//!
//! The bytes are one dCBOR map, closed, with the optional parts omitted when
//! absent:
//!
//! ```text
//! Stored := { "v": 1,
//!             ? "head": { "seq": uint, "entry": bstr, "time": uint },
//!             ? "tip": { "seq": uint, "entry": bstr },
//!             ? "conflict": { "seq": uint, "entries": [bstr, bstr] },
//!             ? "unsupported": uint }
//! ```
//!
//! Each `entry` and each of `entries` is 32 bytes. `entries` holds the two entry
//! hashes in ascending byte order, distinct.
//!
//! [`Outcome::stored`]: crate::verify::Outcome::stored

use dcbor::{Map, CBOR};

use crate::cbor::{self, Fields};

/// The highest head accepted for the group (§10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StoredHead {
    pub seq: u64,
    pub entry_hash: [u8; 32],
    pub time: u64,
}

/// The tip (§10): the sequence and entry hash of the last settled entry of
/// the longest chain verified for the group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StoredTip {
    pub seq: u64,
    pub entry_hash: [u8; 32],
}

/// A verified conflict (§9.3): the sequence and both entry hashes, ascending.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StoredConflict {
    pub seq: u64,
    pub entries: [[u8; 32]; 2],
}

impl StoredConflict {
    /// The conflict with its two hashes in ascending order.
    pub fn new(seq: u64, a: [u8; 32], b: [u8; 32]) -> StoredConflict {
        let entries = if a <= b { [a, b] } else { [b, a] };
        StoredConflict { seq, entries }
    }
}

/// The verifier's record for one group XID.
///
/// Persist it before acting on the verdict it came with. A stored conflict or
/// unsupported finding governs every later verdict for the group, whatever
/// bundle arrives.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Stored {
    pub head: Option<StoredHead>,
    pub tip: Option<StoredTip>,
    pub conflict: Option<StoredConflict>,
    pub unsupported: Option<u64>,
}

/// The record's bytes are not the canonical encoding of a `Stored`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("not a canonical stored record")]
pub struct StoredError;

impl Stored {
    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        m.insert("v", 1u64);
        if let Some(h) = &self.head {
            let mut hm = Map::new();
            hm.insert("seq", h.seq);
            hm.insert("entry", CBOR::to_byte_string(h.entry_hash));
            hm.insert("time", h.time);
            m.insert("head", CBOR::from(hm));
        }
        if let Some(t) = &self.tip {
            let mut tm = Map::new();
            tm.insert("seq", t.seq);
            tm.insert("entry", CBOR::to_byte_string(t.entry_hash));
            m.insert("tip", CBOR::from(tm));
        }
        if let Some(c) = &self.conflict {
            let mut cm = Map::new();
            cm.insert("seq", c.seq);
            cm.insert("entries", c.entries.iter().map(CBOR::to_byte_string).collect::<Vec<_>>());
            m.insert("conflict", CBOR::from(cm));
        }
        if let Some(u) = self.unsupported {
            m.insert("unsupported", u);
        }
        CBOR::from(m)
    }

    /// The canonical bytes.
    pub fn encode(&self) -> Vec<u8> { self.to_cbor().to_cbor_data() }

    /// Read a record from its canonical bytes. Anything else is refused.
    pub fn decode(bytes: &[u8]) -> Result<Stored, StoredError> {
        let value = cbor::decode(bytes).ok_or(StoredError)?;
        read(&value).ok_or(StoredError)
    }
}

fn read(value: &CBOR) -> Option<Stored> {
    let f = Fields::of(value).ok()?;
    f.closed(&["v", "head", "tip", "conflict", "unsupported"]).ok()?;
    if cbor::as_unsigned(f.get("v")?)? != 1 {
        return None;
    }
    let head = match f.get("head") {
        None => None,
        Some(h) => {
            let h = Fields::of(h).ok()?;
            h.closed(&["seq", "entry", "time"]).ok()?;
            Some(StoredHead {
                seq: cbor::as_unsigned(h.get("seq")?)?,
                entry_hash: cbor::bytes32(h.get("entry")?).ok()?,
                time: cbor::as_unsigned(h.get("time")?)?,
            })
        }
    };
    let tip = match f.get("tip") {
        None => None,
        Some(t) => {
            let t = Fields::of(t).ok()?;
            t.closed(&["seq", "entry"]).ok()?;
            Some(StoredTip {
                seq: cbor::as_unsigned(t.get("seq")?)?,
                entry_hash: cbor::bytes32(t.get("entry")?).ok()?,
            })
        }
    };
    let conflict = match f.get("conflict") {
        None => None,
        Some(c) => {
            let c = Fields::of(c).ok()?;
            c.closed(&["seq", "entries"]).ok()?;
            let seq = cbor::as_unsigned(c.get("seq")?)?;
            let [a, b] = c.get("entries")?.as_array()? else { return None };
            let (a, b) = (cbor::bytes32(a).ok()?, cbor::bytes32(b).ok()?);
            if a >= b {
                return None;
            }
            Some(StoredConflict { seq, entries: [a, b] })
        }
    };
    let unsupported = match f.get("unsupported") {
        None => None,
        Some(u) => Some(cbor::as_unsigned(u)?),
    };
    Some(Stored { head, tip, conflict, unsupported })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_record_round_trips_and_refuses_other_encodings() {
        let empty = Stored::default();
        assert_eq!(empty.encode(), vec![0xa1, 0x61, 0x76, 0x01]);
        assert_eq!(Stored::decode(&empty.encode()), Ok(empty));
        let full = Stored {
            head: Some(StoredHead { seq: 9, entry_hash: [1; 32], time: 5 }),
            tip: Some(StoredTip { seq: 10, entry_hash: [4; 32] }),
            conflict: Some(StoredConflict::new(3, [9; 32], [2; 32])),
            unsupported: Some(4),
        };
        assert_eq!(full.conflict.map(|c| c.entries), Some([[2; 32], [9; 32]]));
        assert_eq!(Stored::decode(&full.encode()), Ok(full));
        // Entries out of order, or equal, are refused.
        let mut swapped = full;
        swapped.conflict = Some(StoredConflict { seq: 3, entries: [[9; 32], [2; 32]] });
        assert_eq!(Stored::decode(&swapped.encode()), Err(StoredError));
        swapped.conflict = Some(StoredConflict { seq: 3, entries: [[2; 32], [2; 32]] });
        assert_eq!(Stored::decode(&swapped.encode()), Err(StoredError));
        assert_eq!(Stored::decode(&[0xa0]), Err(StoredError));
        assert_eq!(Stored::decode(&[]), Err(StoredError));
    }
}
