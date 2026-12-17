//! Grants (§11): the body a holder presents, its digest, and why a grant is
//! not live.

use core::fmt;

use dcbor::{Map, CBOR};

use crate::{
    cbor::{self, Fields},
    entry::sha256,
};

/// Domain label of a grant digest (§11).
pub const GRANT_LABEL: &[u8] = b"identikey/group/grant/v1";

/// `Grant` (§11). Closed at the top level; `holder` and `scope` are open maps
/// with text keys, typed by profiles this crate does not interpret.
///
/// `to_cbor` writes what it holds, so a builder can write a broken body on
/// purpose. [`read`] is the verifier's: it applies every rule of §11.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub v: u64,
    pub group: [u8; 32],
    /// A map with text keys.
    pub holder: CBOR,
    /// A map with text keys, one of which is `kind` with a text value.
    pub scope: CBOR,
    pub nbf: u64,
    pub exp: u64,
    pub head_age: u64,
    pub salt: [u8; 16],
}

impl Grant {
    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        m.insert("v", self.v);
        m.insert("group", CBOR::to_byte_string(self.group));
        m.insert("holder", self.holder.clone());
        m.insert("scope", self.scope.clone());
        m.insert("nbf", self.nbf);
        m.insert("exp", self.exp);
        m.insert("head_age", self.head_age);
        m.insert("salt", CBOR::to_byte_string(self.salt));
        CBOR::from(m)
    }

    /// `dCBOR(Grant)`: the bytes a holder presents.
    pub fn encoded(&self) -> Vec<u8> { self.to_cbor().to_cbor_data() }

    /// The digest of these bytes.
    pub fn digest(&self) -> [u8; 32] { digest(&self.encoded()) }
}

/// `SHA-256("identikey/group/grant/v1" 0x00 || body)` (§11), over the bytes
/// as presented.
pub fn digest(body: &[u8]) -> [u8; 32] { sha256(&preimage(body)) }

/// What the grant digest hashes.
pub fn preimage(body: &[u8]) -> Vec<u8> { [GRANT_LABEL, &[0u8], body].concat() }

/// Why a presented grant is not live (§11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Refusal {
    /// The log was rejected as evidence: no state, nothing live.
    LogRejected,
    /// The log is pending (an approved entry has no settlement record).
    LogPending,
    /// A conflict is stored or found for the group (§9.3).
    GroupConflict,
    /// An unsupported finding is stored or found for the group (§15).
    GroupUnsupported,
    /// Not canonical dCBOR (§11).
    GrantEncoding,
    /// A value of the wrong type, a required key missing, `holder` or `scope`
    /// not a map with text keys, or `scope.kind` missing or not text.
    GrantShape,
    /// A top-level key §11 does not name.
    GrantUnknownKey,
    /// `v` is not 1.
    GrantVersion,
    /// `group` not 32 bytes, or `salt` not 16.
    GrantLength,
    /// `head_age` is zero.
    GrantHeadAgeZero,
    /// `group` is not the XID.
    GrantGroup,
    /// The bundle carries no head.
    GrantNoHead,
    /// The head is not over the last entry of the chain (§10).
    GrantHeadBehind,
    /// The digest is not standing in the state at the head.
    GrantNotStanding,
    /// `nbf > exp`, or `now` outside `[nbf, exp]`.
    GrantWindow,
    /// The head's age is greater than `head_age`.
    GrantHeadTooOld,
}

impl Refusal {
    pub const ALL: &'static [Refusal] = &[
        Refusal::LogRejected,
        Refusal::LogPending,
        Refusal::GroupConflict,
        Refusal::GroupUnsupported,
        Refusal::GrantEncoding,
        Refusal::GrantShape,
        Refusal::GrantUnknownKey,
        Refusal::GrantVersion,
        Refusal::GrantLength,
        Refusal::GrantHeadAgeZero,
        Refusal::GrantGroup,
        Refusal::GrantNoHead,
        Refusal::GrantHeadBehind,
        Refusal::GrantNotStanding,
        Refusal::GrantWindow,
        Refusal::GrantHeadTooOld,
    ];

    /// The stable name a vector file uses.
    pub const fn name(self) -> &'static str {
        match self {
            Refusal::LogRejected => "log-rejected",
            Refusal::LogPending => "log-pending",
            Refusal::GroupConflict => "group-conflict",
            Refusal::GroupUnsupported => "group-unsupported",
            Refusal::GrantEncoding => "grant-encoding",
            Refusal::GrantShape => "grant-shape",
            Refusal::GrantUnknownKey => "grant-unknown-key",
            Refusal::GrantVersion => "grant-version",
            Refusal::GrantLength => "grant-length",
            Refusal::GrantHeadAgeZero => "grant-head-age-zero",
            Refusal::GrantGroup => "grant-group",
            Refusal::GrantNoHead => "grant-no-head",
            Refusal::GrantHeadBehind => "grant-head-behind",
            Refusal::GrantNotStanding => "grant-not-standing",
            Refusal::GrantWindow => "grant-window",
            Refusal::GrantHeadTooOld => "grant-head-too-old",
        }
    }

    pub fn from_name(name: &str) -> Option<Refusal> {
        Refusal::ALL.iter().copied().find(|r| r.name() == name)
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.name()) }
}

/// The result of checking a presented grant body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GrantCheck {
    /// Every condition of §11 holds.
    Live {
        digest: [u8; 32],
    },
    Refused(Refusal),
}

/// Read a presented grant body under every shape rule of §11.
///
/// Order: canonical dCBOR, the closed top level, the types and required keys,
/// `v`, the lengths, `head_age` at least 1.
pub fn read(body: &[u8]) -> Result<Grant, Refusal> {
    let value = cbor::decode(body).ok_or(Refusal::GrantEncoding)?;
    // A top-level key that is not text is a key §11 does not name.
    let f = Fields::of(&value).map_err(|r| match r {
        crate::reason::Reason::ShapeUnknownKey => Refusal::GrantUnknownKey,
        _ => Refusal::GrantShape,
    })?;
    f.closed(&["v", "group", "holder", "scope", "nbf", "exp", "head_age", "salt"])
        .map_err(|_| Refusal::GrantUnknownKey)?;
    let req = |name: &str| f.req(name).map_err(|_| Refusal::GrantShape);
    let uint = |name: &str| req(name).and_then(|v| cbor::uint(v).map_err(|_| Refusal::GrantShape));
    let bytes =
        |name: &str| req(name).and_then(|v| cbor::bytes(v).map_err(|_| Refusal::GrantShape));
    let v = uint("v")?;
    let group = bytes("group")?;
    let holder = req("holder")?;
    open_map(holder)?;
    let scope = req("scope")?;
    let scope_fields = open_map(scope)?;
    if scope_fields.get("kind").and_then(CBOR::as_text).is_none() {
        return Err(Refusal::GrantShape);
    }
    let nbf = uint("nbf")?;
    let exp = uint("exp")?;
    let head_age = uint("head_age")?;
    let salt = bytes("salt")?;
    if v != 1 {
        return Err(Refusal::GrantVersion);
    }
    let group: [u8; 32] = group.try_into().map_err(|_| Refusal::GrantLength)?;
    let salt: [u8; 16] = salt.try_into().map_err(|_| Refusal::GrantLength)?;
    if head_age == 0 {
        return Err(Refusal::GrantHeadAgeZero);
    }
    Ok(Grant { v, group, holder: holder.clone(), scope: scope.clone(), nbf, exp, head_age, salt })
}

/// A map whose keys are all text. Its values may be anything.
fn open_map(value: &CBOR) -> Result<Fields<'_>, Refusal> {
    Fields::of(value).map_err(|_| Refusal::GrantShape)
}

/// Whether the window of §11 holds: `nbf <= exp` and `nbf <= now <= exp`.
pub fn in_window(grant: &Grant, now: u64) -> bool {
    grant.nbf <= grant.exp && grant.nbf <= now && now <= grant.exp
}
