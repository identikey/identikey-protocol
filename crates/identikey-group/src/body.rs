//! Bodies and their shape rules (§5, §5.2, §5.3).
//!
//! The types here are what an entry carries. `to_cbor` writes a value exactly
//! as it is held, arrays in the order given, so a builder can also write a
//! malformed body on purpose. The `read` functions are the verifier's: they
//! apply every shape rule and refuse what breaks one.

use dcbor::{CBORCase, Map, CBOR};

use crate::{
    cbor::{self, Fields},
    key::Key,
    reason::{Reason, Unreadable},
};

/// The v1 value of each mechanism slot, and of `visibility` (§5.3).
pub const MECH_AUTH: &str = "quorum-v1";
pub const MECH_SETTLE: &str = "witness-v1";
pub const MECH_ANCHOR: &str = "none";
pub const MECH_RELEASE: &str = "none";
pub const VISIBILITY: &str = "public";

/// A role: 1 to 32 bytes from `a-z`, `0-9`, and `-`.
pub fn valid_role(role: &str) -> bool {
    (1..=32).contains(&role.len())
        && role.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `k` of a rule.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Threshold {
    Number(u64),
    Majority,
    All,
}

impl Threshold {
    pub fn to_cbor(&self) -> CBOR {
        match self {
            Threshold::Number(n) => CBOR::from(*n),
            Threshold::Majority => CBOR::from("majority"),
            Threshold::All => CBOR::from("all"),
        }
    }

    /// How many distinct holders the rule needs when the role has `holders`.
    pub fn needed(&self, holders: usize) -> u64 {
        let n = holders as u64;
        match self {
            Threshold::Number(k) => *k,
            Threshold::Majority => (n / 2).saturating_add(1),
            Threshold::All => n,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Rule {
    pub k: Threshold,
    pub role: String,
}

impl Rule {
    pub fn new(k: Threshold, role: &str) -> Rule { Rule { k, role: role.to_owned() } }

    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        m.insert("k", self.k.to_cbor());
        m.insert("role", self.role.as_str());
        CBOR::from(m)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Rules {
    pub roster: Rule,
    pub policy: Rule,
    pub delegate: Option<Rule>,
    pub revoke: Option<Rule>,
}

impl Rules {
    /// The rules that are present, with their names.
    pub fn iter(&self) -> impl Iterator<Item = (&'static str, &Rule)> {
        [
            Some(("roster", &self.roster)),
            Some(("policy", &self.policy)),
            self.delegate.as_ref().map(|r| ("delegate", r)),
            self.revoke.as_ref().map(|r| ("revoke", r)),
        ]
        .into_iter()
        .flatten()
    }

    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        for (name, rule) in self.iter() {
            m.insert(name, rule.to_cbor());
        }
        CBOR::from(m)
    }
}

/// The four mechanism slots. A verifier only ever reads the v1 values; other
/// values exist so a builder can write a later version's policy.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Mech {
    pub auth: String,
    pub settle: String,
    pub anchor: String,
    pub release: String,
}

impl Mech {
    pub fn v1() -> Mech {
        Mech {
            auth: MECH_AUTH.into(),
            settle: MECH_SETTLE.into(),
            anchor: MECH_ANCHOR.into(),
            release: MECH_RELEASE.into(),
        }
    }

    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        m.insert("auth", self.auth.as_str());
        m.insert("settle", self.settle.as_str());
        m.insert("anchor", self.anchor.as_str());
        m.insert("release", self.release.as_str());
        CBOR::from(m)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Policy {
    pub mech: Mech,
    pub rules: Rules,
    pub witness: Key,
    pub exit: Option<Key>,
    pub visibility: String,
}

impl Policy {
    /// A policy under the v1 mechanisms.
    pub fn v1(rules: Rules, witness: Key, exit: Option<Key>) -> Policy {
        Policy { mech: Mech::v1(), rules, witness, exit, visibility: VISIBILITY.into() }
    }

    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        m.insert("mech", self.mech.to_cbor());
        m.insert("rules", self.rules.to_cbor());
        let mut w = Map::new();
        w.insert("key", self.witness.to_cbor());
        m.insert("witness", CBOR::from(w));
        if let Some(exit) = &self.exit {
            m.insert("exit", exit.to_cbor());
        }
        m.insert("visibility", self.visibility.as_str());
        CBOR::from(m)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Member {
    pub xid: [u8; 32],
    pub keys: Vec<Key>,
    pub roles: Vec<String>,
}

impl Member {
    pub fn holds(&self, role: &str) -> bool { self.roles.iter().any(|r| r == role) }

    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        m.insert("xid", CBOR::to_byte_string(self.xid));
        m.insert("keys", self.keys.iter().map(Key::to_cbor).collect::<Vec<_>>());
        m.insert("roles", self.roles.iter().map(|r| CBOR::from(r.as_str())).collect::<Vec<_>>());
        CBOR::from(m)
    }
}

pub(crate) fn members_cbor(members: &[Member]) -> CBOR {
    CBOR::from(members.iter().map(Member::to_cbor).collect::<Vec<_>>())
}

pub(crate) fn digests_cbor(digests: &[[u8; 32]]) -> CBOR {
    CBOR::from(digests.iter().map(CBOR::to_byte_string).collect::<Vec<_>>())
}

/// `FoundBody` (§5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundBody {
    pub v: u64,
    pub salt: [u8; 16],
    pub roster: Vec<Member>,
    pub policy: Policy,
    pub state: [u8; 32],
}

/// `RosterBody` (§5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterBody {
    pub group: [u8; 32],
    pub seq: u64,
    pub exp: u64,
    pub set: Option<Vec<Member>>,
    pub drop: Option<Vec<[u8; 32]>>,
    pub state: [u8; 32],
}

/// `PolicyBody` (§5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyBody {
    pub group: [u8; 32],
    pub seq: u64,
    pub exp: u64,
    pub policy: Policy,
    pub keep: Option<Vec<[u8; 32]>>,
    pub state: [u8; 32],
}

/// `DelegateBody` and `RevokeBody` (§5), which have one shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantBody {
    pub group: [u8; 32],
    pub seq: u64,
    pub exp: u64,
    pub grant: [u8; 32],
    pub state: [u8; 32],
}

impl FoundBody {
    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        m.insert("v", self.v);
        m.insert("salt", CBOR::to_byte_string(self.salt));
        m.insert("roster", members_cbor(&self.roster));
        m.insert("policy", self.policy.to_cbor());
        m.insert("state", CBOR::to_byte_string(self.state));
        CBOR::from(m)
    }
}

fn common(m: &mut Map, group: &[u8; 32], seq: u64, exp: u64, state: &[u8; 32]) {
    m.insert("group", CBOR::to_byte_string(group));
    m.insert("seq", seq);
    m.insert("exp", exp);
    m.insert("state", CBOR::to_byte_string(state));
}

impl RosterBody {
    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        common(&mut m, &self.group, self.seq, self.exp, &self.state);
        if let Some(set) = &self.set {
            m.insert("set", members_cbor(set));
        }
        if let Some(drop) = &self.drop {
            m.insert("drop", digests_cbor(drop));
        }
        CBOR::from(m)
    }
}

impl PolicyBody {
    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        common(&mut m, &self.group, self.seq, self.exp, &self.state);
        m.insert("policy", self.policy.to_cbor());
        if let Some(keep) = &self.keep {
            m.insert("keep", digests_cbor(keep));
        }
        CBOR::from(m)
    }
}

impl GrantBody {
    pub fn to_cbor(&self) -> CBOR {
        let mut m = Map::new();
        common(&mut m, &self.group, self.seq, self.exp, &self.state);
        m.insert("grant", CBOR::to_byte_string(self.grant));
        CBOR::from(m)
    }
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// A body that could not be applied: rejected, or unreadable (§15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    Reject(Reason),
    Unreadable(Unreadable),
}

impl From<Reason> for Fault {
    fn from(r: Reason) -> Fault { Fault::Reject(r) }
}

/// The dCBOR of the v1 `mech` map, 59 bytes (§15).
pub const V1_MECH_BYTES: [u8; 59] = [
    0xa4, 0x64, 0x61, 0x75, 0x74, 0x68, 0x69, 0x71, 0x75, 0x6f, 0x72, 0x75, 0x6d, 0x2d, 0x76, 0x31,
    0x66, 0x61, 0x6e, 0x63, 0x68, 0x6f, 0x72, 0x64, 0x6e, 0x6f, 0x6e, 0x65, 0x66, 0x73, 0x65, 0x74,
    0x74, 0x6c, 0x65, 0x6a, 0x77, 0x69, 0x74, 0x6e, 0x65, 0x73, 0x73, 0x2d, 0x76, 0x31, 0x67, 0x72,
    0x65, 0x6c, 0x65, 0x61, 0x73, 0x65, 0x64, 0x6e, 0x6f, 0x6e, 0x65,
];

/// The value under a text key of a map, ignoring every other key, a key
/// that is not text included.
fn lookup<'a>(map: &'a Map, key: &str) -> Option<&'a CBOR> {
    map.iter().find(|(k, _)| k.as_text() == Some(key)).map(|(_, v)| v)
}

/// §15: whether a `group.policy` (or founding) body is malformed,
/// unreadable, or readable, decided before any other shape rule.
///
/// The verifier looks up `policy` in the body, then `mech` and `visibility`
/// in it, each by its text key, and looks at nothing else. In order:
///
/// 1. The body is not a map, has no `policy`, or `policy` is not a map:
///    malformed.
/// 2. `mech` is present and its encoding is not [`V1_MECH_BYTES`], or
///    `visibility` is present and is not the text `"public"`: unreadable.
/// 3. `mech` or `visibility` is absent: malformed.
/// 4. Otherwise readable.
pub(crate) fn classify_body(body: &CBOR) -> Result<(), Fault> {
    let body = body.as_map().ok_or(Reason::ShapeType)?;
    let policy = lookup(body, "policy").ok_or(Reason::ShapeMissingKey)?;
    let policy = policy.as_map().ok_or(Reason::ShapeType)?;
    let mech = lookup(policy, "mech");
    let visibility = lookup(policy, "visibility");
    if mech.is_some_and(|m| m.to_cbor_data() != V1_MECH_BYTES) {
        return Err(Fault::Unreadable(Unreadable::Mechanism));
    }
    if visibility.is_some_and(|v| v.as_text() != Some(VISIBILITY)) {
        return Err(Fault::Unreadable(Unreadable::Visibility));
    }
    if mech.is_none() || visibility.is_none() {
        return Err(Fault::Reject(Reason::ShapeMissingKey));
    }
    Ok(())
}

/// The policy under v1 rules. Call [`classify_body`] first.
fn read_policy(policy: &CBOR) -> Result<Policy, Reason> {
    let f = Fields::of(policy)?;
    f.closed(&["mech", "rules", "witness", "exit", "visibility"])?;
    let mech = Fields::of(f.req("mech")?)?;
    for slot in ["auth", "settle", "anchor", "release"] {
        mech.req(slot)?;
    }
    f.req("visibility")?;

    let r = Fields::of(f.req("rules")?)?;
    r.closed(&["roster", "policy", "delegate", "revoke"])?;
    let rules = Rules {
        roster: read_rule(r.req("roster")?)?,
        policy: read_rule(r.req("policy")?)?,
        delegate: r.get("delegate").map(read_rule).transpose()?,
        revoke: r.get("revoke").map(read_rule).transpose()?,
    };

    let w = Fields::of(f.req("witness")?)?;
    w.closed(&["key"])?;
    let witness = read_key(w.req("key")?)?;
    let exit = f.get("exit").map(read_key).transpose()?;
    Ok(Policy::v1(rules, witness, exit))
}

fn read_rule(rule: &CBOR) -> Result<Rule, Reason> {
    let f = Fields::of(rule)?;
    f.closed(&["k", "role"])?;
    let k = match f.req("k")?.as_case() {
        CBORCase::Unsigned(n) => Threshold::Number(*n),
        CBORCase::Text(t) if t == "majority" => Threshold::Majority,
        CBORCase::Text(t) if t == "all" => Threshold::All,
        _ => return Err(Reason::ThresholdForm),
    };
    Ok(Rule { k, role: read_role(f.req("role")?)? })
}

fn read_role(role: &CBOR) -> Result<String, Reason> {
    let role = cbor::text(role)?;
    if !valid_role(role) {
        return Err(Reason::ShapeRole);
    }
    Ok(role.to_owned())
}

/// A key as the v1 mechanisms accept it (§2.1, §2.2).
fn read_key(key: &CBOR) -> Result<Key, Reason> {
    let key = Key::from_cbor(key)?;
    key.v1()?;
    Ok(key)
}

fn read_member(member: &CBOR) -> Result<Member, Reason> {
    let f = Fields::of(member)?;
    f.closed(&["xid", "keys", "roles"])?;
    let xid = cbor::bytes32(f.req("xid")?)?;
    let keys = cbor::array(f.req("keys")?)?.iter().map(read_key).collect::<Result<Vec<_>, _>>()?;
    if keys.is_empty() {
        return Err(Reason::ShapeEmptyRequired);
    }
    cbor::strictly_ascending(&keys)?;
    let roles =
        cbor::array(f.req("roles")?)?.iter().map(read_role).collect::<Result<Vec<_>, _>>()?;
    if roles.is_empty() {
        return Err(Reason::ShapeEmptyRequired);
    }
    cbor::strictly_ascending(&roles)?;
    Ok(Member { xid, keys, roles })
}

/// Members sorted by `xid` with no duplicate. `required` says whether an
/// empty array is a required one left empty or an optional one present empty.
fn read_members(members: &CBOR, required: bool) -> Result<Vec<Member>, Reason> {
    let members = cbor::array(members)?.iter().map(read_member).collect::<Result<Vec<_>, _>>()?;
    if members.is_empty() {
        return Err(if required { Reason::ShapeEmptyRequired } else { Reason::ShapeEmptyOptional });
    }
    let xids: Vec<[u8; 32]> = members.iter().map(|m| m.xid).collect();
    cbor::strictly_ascending(&xids)?;
    Ok(members)
}

/// An optional array of 32-byte strings: sorted, no duplicate, not empty.
fn read_digests(digests: &CBOR) -> Result<Vec<[u8; 32]>, Reason> {
    let digests = cbor::array(digests)?.iter().map(cbor::bytes32).collect::<Result<Vec<_>, _>>()?;
    if digests.is_empty() {
        return Err(Reason::ShapeEmptyOptional);
    }
    cbor::strictly_ascending(&digests)?;
    Ok(digests)
}

/// The founding body. A policy naming another mechanism or visibility is
/// [`Reason::MechanismUnknown`]: a founding entry that is unreadable is a
/// group the verifier rejects (§5.3, §15).
pub(crate) fn read_found(body: &CBOR) -> Result<FoundBody, Reason> {
    match classify_body(body) {
        Ok(()) => {}
        Err(Fault::Unreadable(_)) => return Err(Reason::MechanismUnknown),
        Err(Fault::Reject(r)) => return Err(r),
    }
    let f = Fields::of(body)?;
    let policy = f.req("policy")?;
    f.closed(&["v", "salt", "roster", "policy", "state"])?;
    if cbor::uint(f.req("v")?)? != 1 {
        return Err(Reason::ShapeVersion);
    }
    let salt: [u8; 16] =
        cbor::bytes(f.req("salt")?)?.try_into().map_err(|_| Reason::ShapeLength)?;
    Ok(FoundBody {
        v: 1,
        salt,
        roster: read_members(f.req("roster")?, true)?,
        policy: read_policy(policy)?,
        state: cbor::bytes32(f.req("state")?)?,
    })
}

/// `group` and `seq` where they can be read, for §14 step 2 before step 3.
///
/// Each is looked up by its text key and read on its own: `group` when its
/// value is a 32-byte string, `seq` when its value is an unsigned integer.
/// Nothing else in the map suppresses either, a key that is not text
/// included. A field that is absent or not that shape is left to step 3.
pub(crate) fn peek_group_seq(body: &CBOR) -> (Option<[u8; 32]>, Option<u64>) {
    let Some(map) = body.as_map() else { return (None, None) };
    (
        lookup(map, "group").and_then(|g| cbor::bytes32(g).ok()),
        lookup(map, "seq").and_then(cbor::as_unsigned),
    )
}

struct Common {
    group: [u8; 32],
    seq: u64,
    exp: u64,
    state: [u8; 32],
}

fn read_common(f: &Fields<'_>) -> Result<Common, Reason> {
    Ok(Common {
        group: cbor::bytes32(f.req("group")?)?,
        seq: cbor::uint(f.req("seq")?)?,
        exp: cbor::uint(f.req("exp")?)?,
        state: cbor::bytes32(f.req("state")?)?,
    })
}

pub(crate) fn read_roster(body: &CBOR) -> Result<RosterBody, Reason> {
    let f = Fields::of(body)?;
    f.closed(&["group", "seq", "exp", "set", "drop", "state"])?;
    let c = read_common(&f)?;
    Ok(RosterBody {
        group: c.group,
        seq: c.seq,
        exp: c.exp,
        set: f.get("set").map(|s| read_members(s, false)).transpose()?,
        drop: f.get("drop").map(read_digests).transpose()?,
        state: c.state,
    })
}

/// The policy body, mechanism first (§15).
pub(crate) fn read_policy_body(body: &CBOR) -> Result<PolicyBody, Fault> {
    classify_body(body)?;
    let f = Fields::of(body)?;
    let policy = f.req("policy")?;
    f.closed(&["group", "seq", "exp", "policy", "keep", "state"])?;
    let c = read_common(&f)?;
    Ok(PolicyBody {
        group: c.group,
        seq: c.seq,
        exp: c.exp,
        policy: read_policy(policy)?,
        keep: f.get("keep").map(read_digests).transpose()?,
        state: c.state,
    })
}

pub(crate) fn read_grant(body: &CBOR) -> Result<GrantBody, Reason> {
    let f = Fields::of(body)?;
    f.closed(&["group", "seq", "exp", "grant", "state"])?;
    let c = read_common(&f)?;
    Ok(GrantBody {
        group: c.group,
        seq: c.seq,
        exp: c.exp,
        grant: cbor::bytes32(f.req("grant")?)?,
        state: c.state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_v1_mech_bytes_are_the_encoding_of_the_v1_map() {
        assert_eq!(Mech::v1().to_cbor().to_cbor_data(), V1_MECH_BYTES.to_vec());
        assert_eq!(
            CBOR::from(VISIBILITY).to_cbor_data(),
            vec![0x66, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63]
        );
    }
}
