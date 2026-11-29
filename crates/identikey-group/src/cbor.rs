//! Strict reading of dCBOR values.
//!
//! `dcbor` decodes recursively and has no depth limit, so a 64 KB input of
//! nested arrays would exhaust the stack. [`decode`] first walks the item
//! without recursion, checks that every length fits in the input and that
//! nesting stays shallow, and only then hands the bytes to `dcbor`.

use dcbor::{CBORCase, Map, CBOR};

use crate::reason::Reason;

/// The nesting limit of §5.4, for a body, a grant body, and a bundle. Depth
/// is counted as §5.4 says: a scalar is 0, an array or map is 1 plus its
/// deepest element (1 when empty), and a tag is 1 plus what it tags. The walk
/// below keeps one open entry per enclosing array, map, or tag, so the number
/// of open entries while an item is read is that item's depth contribution.
pub(crate) const MAX_DEPTH: usize = 16;

/// Decode one deterministic CBOR item, refusing deep nesting, lengths past
/// the end of the input, trailing bytes, and anything `dcbor` refuses.
pub(crate) fn decode(data: &[u8]) -> Option<CBOR> {
    if !shallow_and_complete(data) {
        return None;
    }
    let cbor = CBOR::try_from_data(data).ok()?;
    // dcbor already refuses non-deterministic input. Re-encoding is the rule
    // the standard states, so it is checked rather than assumed.
    if cbor.to_cbor_data() != data {
        return None;
    }
    Some(cbor)
}

/// Walk one CBOR item without recursion. True when the item is well formed as
/// far as lengths go, ends exactly at the end of `data`, and nests no deeper
/// than [`MAX_DEPTH`].
fn shallow_and_complete(data: &[u8]) -> bool {
    // Items still owed by each open container.
    let mut open: Vec<u64> = Vec::new();
    let mut pos: usize = 0;
    let mut top_read = false;
    loop {
        match open.last_mut() {
            None if top_read => break,
            None => top_read = true,
            Some(0) => {
                open.pop();
                continue;
            }
            Some(n) => *n = n.saturating_sub(1),
        }
        let Some(&initial) = data.get(pos) else { return false };
        let major = initial >> 5;
        let info = initial & 0x1f;
        let width: usize = match info {
            0..=23 => 0,
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => return false,
        };
        let Some(start) = pos.checked_add(1) else { return false };
        let Some(end) = start.checked_add(width) else { return false };
        let arg = if width == 0 {
            u64::from(info)
        } else {
            let Some(bytes) = data.get(start..end) else { return false };
            bytes.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
        };
        pos = end;
        match major {
            2 | 3 => {
                let Ok(len) = usize::try_from(arg) else { return false };
                let Some(next) = pos.checked_add(len) else { return false };
                if next > data.len() {
                    return false;
                }
                pos = next;
            }
            4 => open.push(arg),
            5 => {
                let Some(items) = arg.checked_mul(2) else { return false };
                open.push(items);
            }
            6 => open.push(1),
            _ => {}
        }
        if open.len() > MAX_DEPTH {
            return false;
        }
        // Each owed item takes at least one byte, so a count larger than what
        // is left can never be satisfied.
        let left = data.len().saturating_sub(pos);
        if open.iter().any(|n| *n > left as u64) {
            return false;
        }
    }
    pos == data.len()
}

pub(crate) fn as_unsigned(cbor: &CBOR) -> Option<u64> {
    match cbor.as_case() {
        CBORCase::Unsigned(n) => Some(*n),
        _ => None,
    }
}

pub(crate) fn as_tagged(cbor: &CBOR) -> Option<(u64, &CBOR)> {
    match cbor.as_case() {
        CBORCase::Tagged(tag, item) => Some((tag.value(), item)),
        _ => None,
    }
}

/// A closed map with text keys, read field by field.
pub(crate) struct Fields<'a> {
    entries: Vec<(&'a str, &'a CBOR)>,
}

impl<'a> Fields<'a> {
    /// The map's pairs. A value that is not a map is [`Reason::ShapeType`]. A
    /// key that is not text is a key the shape does not name.
    pub(crate) fn of(cbor: &'a CBOR) -> Result<Self, Reason> {
        let map: &Map = cbor.as_map().ok_or(Reason::ShapeType)?;
        let mut entries = Vec::with_capacity(map.len());
        for (k, v) in map.iter() {
            let key = k.as_text().ok_or(Reason::ShapeUnknownKey)?;
            entries.push((key, v));
        }
        Ok(Fields { entries })
    }

    pub(crate) fn get(&self, name: &str) -> Option<&'a CBOR> {
        self.entries.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
    }

    pub(crate) fn req(&self, name: &str) -> Result<&'a CBOR, Reason> {
        self.get(name).ok_or(Reason::ShapeMissingKey)
    }

    /// Every key is one of `allowed`.
    pub(crate) fn closed(&self, allowed: &[&str]) -> Result<(), Reason> {
        if self.entries.iter().all(|(k, _)| allowed.contains(k)) {
            Ok(())
        } else {
            Err(Reason::ShapeUnknownKey)
        }
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.entries.iter().map(|(k, _)| *k)
    }
}

pub(crate) fn text(cbor: &CBOR) -> Result<&str, Reason> { cbor.as_text().ok_or(Reason::ShapeType) }

pub(crate) fn uint(cbor: &CBOR) -> Result<u64, Reason> {
    as_unsigned(cbor).ok_or(Reason::ShapeType)
}

pub(crate) fn array(cbor: &CBOR) -> Result<&[CBOR], Reason> {
    cbor.as_array().ok_or(Reason::ShapeType)
}

pub(crate) fn bytes(cbor: &CBOR) -> Result<&[u8], Reason> {
    cbor.as_byte_string().ok_or(Reason::ShapeType)
}

/// A byte string of exactly 32 bytes.
pub(crate) fn bytes32(cbor: &CBOR) -> Result<[u8; 32], Reason> {
    bytes(cbor)?.try_into().map_err(|_| Reason::ShapeLength)
}

/// Strictly ascending: sorted with no duplicate.
pub(crate) fn strictly_ascending<T: Ord>(items: &[T]) -> Result<(), Reason> {
    for pair in items.windows(2) {
        if let [a, b] = pair {
            match a.cmp(b) {
                core::cmp::Ordering::Less => {}
                core::cmp::Ordering::Equal => return Err(Reason::ShapeDuplicate),
                core::cmp::Ordering::Greater => return Err(Reason::ShapeUnsorted),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deep_nesting_is_refused_without_recursion() {
        let mut deep = vec![0x81u8; 60_000];
        deep.push(0x00);
        assert!(decode(&deep).is_none());
        let mut ok = vec![0x81u8; 5];
        ok.push(0x00);
        assert!(decode(&ok).is_some());
    }

    #[test]
    fn depth_is_counted_as_section_5_4_counts_it() {
        // An integer inside 16 arrays has depth 16 and is within the limit;
        // inside 17 it has depth 17.
        let inside = |n: usize| [vec![0x81u8; n], vec![0x00]].concat();
        assert!(decode(&inside(16)).is_some());
        assert!(decode(&inside(17)).is_none());
        // An empty array has depth 1: 15 arrays around one empty array is 16.
        assert!(decode(&[vec![0x81u8; 15], vec![0x80]].concat()).is_some());
        assert!(decode(&[vec![0x81u8; 16], vec![0x80]].concat()).is_none());
        // {"a": [[1]]} has depth 3; a tag counts 1.
        assert!(decode(&[0xa1, 0x61, 0x61, 0x81, 0x81, 0x01]).is_some());
        let tagged = |n: usize| [vec![0xc1u8; n], vec![0x00]].concat();
        assert!(decode(&[vec![0x81u8; 15], tagged(1)].concat()).is_some());
        assert!(decode(&[vec![0x81u8; 16], tagged(1)].concat()).is_none());
        // A map's keys count as elements: 15 arrays around {[0]: 0} is 17.
        assert!(decode(&[vec![0x81u8; 14], vec![0xa1, 0x81, 0x00, 0x00]].concat()).is_some());
        assert!(decode(&[vec![0x81u8; 15], vec![0xa1, 0x81, 0x00, 0x00]].concat()).is_none());
    }

    #[test]
    fn lengths_past_the_end_are_refused() {
        // A byte string claiming 2^63 bytes, an array claiming 2^32 items.
        assert!(decode(&[0x5b, 0x80, 0, 0, 0, 0, 0, 0, 0]).is_none());
        assert!(decode(&[0x9b, 0, 0, 0, 1, 0, 0, 0, 0]).is_none());
        assert!(decode(&[0xbb, 0x80, 0, 0, 0, 0, 0, 0, 0]).is_none());
        assert!(decode(&[]).is_none());
        assert!(decode(&[0x00, 0x00]).is_none());
        // Indefinite length is not dCBOR.
        assert!(decode(&[0x9f, 0xff]).is_none());
    }
}
