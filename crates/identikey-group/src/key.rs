//! Keys (§2.2) and the Ed25519 profile (§2.1).

use core::cmp::Ordering;

use dcbor::{Map, CBOR};
use ed25519_dalek::{Signature, VerifyingKey};

use crate::{cbor, reason::Reason};

/// A key in either form of §2.2.
///
/// Two keys are the same key when their dCBOR encodings are the same bytes,
/// and keys sort by that encoding. For two keys in the default form that is
/// the order of their 32 bytes.
///
/// Decoding accepts both forms. Under the v1 mechanisms only the default form
/// is valid: [`Key::v1`] refuses the tagged form whatever its tag.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Key {
    /// The default form: a bare 32-byte string, an Ed25519 key.
    Ed25519([u8; 32]),
    /// The tagged form: `{ "alg": tstr, "key": bstr }` with `alg` other than
    /// `ed25519`.
    Tagged { alg: String, key: Vec<u8> },
}

impl Key {
    /// Read a key from its CBOR value.
    ///
    /// A bare string that is not 32 bytes is [`Reason::KeyLength`]. A map
    /// that is not exactly `{alg: tstr, key: bstr}`, or any other value, is
    /// [`Reason::KeyShape`]. A map whose `alg` is `ed25519` is
    /// [`Reason::KeyEd25519Map`].
    pub fn from_cbor(value: &CBOR) -> Result<Key, Reason> {
        if let Some(bytes) = value.as_byte_string() {
            let bytes: [u8; 32] = bytes.try_into().map_err(|_| Reason::KeyLength)?;
            return Ok(Key::Ed25519(bytes));
        }
        let Ok(fields) = cbor::Fields::of(value) else { return Err(Reason::KeyShape) };
        fields.closed(&["alg", "key"]).map_err(|_| Reason::KeyShape)?;
        let alg = fields.get("alg").and_then(CBOR::as_text).ok_or(Reason::KeyShape)?;
        let key = fields.get("key").and_then(CBOR::as_byte_string).ok_or(Reason::KeyShape)?;
        if alg == "ed25519" {
            return Err(Reason::KeyEd25519Map);
        }
        Ok(Key::Tagged { alg: alg.to_owned(), key: key.to_vec() })
    }

    /// Read a key from its dCBOR bytes.
    pub fn decode(bytes: &[u8]) -> Result<Key, Reason> {
        let value = cbor::decode(bytes).ok_or(Reason::KeyShape)?;
        Key::from_cbor(&value)
    }

    pub fn to_cbor(&self) -> CBOR {
        match self {
            Key::Ed25519(bytes) => CBOR::to_byte_string(bytes),
            Key::Tagged { alg, key } => {
                let mut map = Map::new();
                map.insert("alg", alg.as_str());
                map.insert("key", CBOR::to_byte_string(key));
                CBOR::from(map)
            }
        }
    }

    /// The dCBOR encoding: the bytes keys are compared and sorted by.
    pub fn encoded(&self) -> Vec<u8> { self.to_cbor().to_cbor_data() }

    /// The 32 bytes of a key in the default form.
    pub fn ed25519_bytes(&self) -> Option<&[u8; 32]> {
        match self {
            Key::Ed25519(bytes) => Some(bytes),
            Key::Tagged { .. } => None,
        }
    }

    /// The key as `quorum-v1` and `witness-v1` accept it: the default form,
    /// and a valid, non-weak Ed25519 point (§2.1, §2.2).
    pub fn v1(&self) -> Result<VerifyingKey, Reason> {
        match self {
            Key::Ed25519(bytes) => ed25519_key(bytes),
            Key::Tagged { .. } => Err(Reason::KeyTaggedForm),
        }
    }
}

impl Ord for Key {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            // Same length, same header: the encodings compare as the bytes.
            (Key::Ed25519(a), Key::Ed25519(b)) => a.cmp(b),
            _ => self.encoded().cmp(&other.encoded()),
        }
    }
}

impl PartialOrd for Key {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
}

/// The one check of §2.1 that 32 bytes are a usable Ed25519 key.
///
/// Decodes the point, re-encodes it and requires the same bytes (dalek 2.x
/// alone accepts a `y` at or above the field prime, and a zero `x` with the
/// sign bit set), then refuses a point of small order.
pub fn ed25519_key(bytes: &[u8; 32]) -> Result<VerifyingKey, Reason> {
    let key = VerifyingKey::from_bytes(bytes).map_err(|_| Reason::KeyNotAPoint)?;
    if key.to_edwards().compress().to_bytes() != *bytes {
        return Err(Reason::KeyNonCanonical);
    }
    if key.is_weak() {
        return Err(Reason::KeyWeak);
    }
    Ok(key)
}

/// Strict Ed25519 verification (§2.1): `verify_strict` in dalek 2.x.
pub fn verify_strict(key: &VerifyingKey, message: &[u8], signature: &[u8; 64]) -> bool {
    key.verify_strict(message, &Signature::from_bytes(signature)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_forms_decode_and_refuse_as_the_standard_says() {
        let bare = CBOR::to_byte_string([7u8; 32]);
        assert_eq!(Key::from_cbor(&bare), Ok(Key::Ed25519([7u8; 32])));
        assert_eq!(Key::from_cbor(&CBOR::to_byte_string([7u8; 33])), Err(Reason::KeyLength));
        let tagged = Key::Tagged { alg: "p256".into(), key: vec![2u8; 33] };
        assert_eq!(Key::from_cbor(&tagged.to_cbor()), Ok(tagged.clone()));
        assert_eq!(tagged.v1(), Err(Reason::KeyTaggedForm));
        let mut map = Map::new();
        map.insert("alg", "ed25519");
        map.insert("key", CBOR::to_byte_string([7u8; 32]));
        assert_eq!(Key::from_cbor(&CBOR::from(map.clone())), Err(Reason::KeyEd25519Map));
        map.insert("x", 1u64);
        assert_eq!(Key::from_cbor(&CBOR::from(map)), Err(Reason::KeyShape));
        assert_eq!(Key::from_cbor(&CBOR::from(1u64)), Err(Reason::KeyShape));
    }

    #[test]
    fn default_keys_sort_by_their_bytes() {
        let a = Key::Ed25519([1u8; 32]);
        let b = Key::Ed25519([2u8; 32]);
        assert!(a < b);
        assert_eq!(a.encoded().cmp(&b.encoded()), Ordering::Less);
        // A bare string sorts before any map (major type 2 before 5).
        assert!(b < Key::Tagged { alg: "a".into(), key: vec![] });
    }
}
