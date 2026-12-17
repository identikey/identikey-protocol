//! Reading a body and computing the state after it.
//!
//! `identikey-group` keeps its body readers and its transitions private. A
//! client needs both: to write a body's `state` it needs the state after the
//! entry, and to show an open proposal it needs to read the body. So this
//! module reads bodies into the crate's public types and applies the
//! transitions of §6. It decides nothing about validity: every entry the
//! client signs is checked by the crate, whose step 7 compares the state
//! digest it computes with the one in the body.
//!
//! A body read here is encoded again with the crate's own `to_cbor` and must
//! give the same bytes. Deterministic CBOR has one encoding for a value, so
//! equal bytes mean this reader read exactly what the body says. A body that
//! fails that is one the client does not show and does not sign.

use dcbor::{CBOR, CBORCase};
use identikey_group::{
    FoundBody, GrantBody, Key, Kind, Mech, Member, Policy, PolicyBody, RosterBody, Rule, Rules,
    State, Threshold, entry::Entry,
};

use crate::wire;

/// A body this module cannot read exactly.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("cannot read the {0} body exactly")]
pub struct Unread(pub &'static str);

type Result<T> = std::result::Result<T, Unread>;

/// A body, read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    Found(FoundBody),
    Roster(RosterBody),
    Policy(PolicyBody),
    Delegate(GrantBody),
    Revoke(GrantBody),
}

fn map_get<'a>(c: &'a CBOR, k: &str) -> Option<&'a CBOR> {
    c.as_map()?
        .iter()
        .find(|(key, _)| key.as_text() == Some(k))
        .map(|(_, v)| v)
}

fn u(c: Option<&CBOR>) -> Option<u64> {
    match c?.as_case() {
        CBORCase::Unsigned(n) => Some(*n),
        _ => None,
    }
}

fn b32(c: Option<&CBOR>) -> Option<[u8; 32]> {
    c?.as_byte_string()?.try_into().ok()
}

fn t(c: Option<&CBOR>) -> Option<String> {
    c?.as_text().map(str::to_owned)
}

fn rule(c: Option<&CBOR>) -> Option<Rule> {
    let c = c?;
    let k = match map_get(c, "k")?.as_case() {
        CBORCase::Unsigned(n) => Threshold::Number(*n),
        CBORCase::Text(s) if s == "majority" => Threshold::Majority,
        CBORCase::Text(s) if s == "all" => Threshold::All,
        _ => return None,
    };
    Some(Rule {
        k,
        role: t(map_get(c, "role"))?,
    })
}

fn key(c: &CBOR) -> Option<Key> {
    Key::from_cbor(c).ok()
}

fn policy(c: Option<&CBOR>) -> Option<Policy> {
    let c = c?;
    let m = map_get(c, "mech")?;
    let r = map_get(c, "rules")?;
    Some(Policy {
        mech: Mech {
            auth: t(map_get(m, "auth"))?,
            settle: t(map_get(m, "settle"))?,
            anchor: t(map_get(m, "anchor"))?,
            release: t(map_get(m, "release"))?,
        },
        rules: Rules {
            roster: rule(map_get(r, "roster"))?,
            policy: rule(map_get(r, "policy"))?,
            delegate: map_get(r, "delegate")
                .map(|x| rule(Some(x)))
                .map_or(Some(None), |x| x.map(Some))?,
            revoke: map_get(r, "revoke")
                .map(|x| rule(Some(x)))
                .map_or(Some(None), |x| x.map(Some))?,
        },
        witness: key(map_get(map_get(c, "witness")?, "key")?)?,
        exit: match map_get(c, "exit") {
            Some(e) => Some(key(e)?),
            None => None,
        },
        visibility: t(map_get(c, "visibility"))?,
    })
}

fn members(c: Option<&CBOR>) -> Option<Vec<Member>> {
    c?.as_array()?
        .iter()
        .map(|m| {
            Some(Member {
                xid: b32(map_get(m, "xid"))?,
                keys: map_get(m, "keys")?
                    .as_array()?
                    .iter()
                    .map(key)
                    .collect::<Option<Vec<_>>>()?,
                roles: map_get(m, "roles")?
                    .as_array()?
                    .iter()
                    .map(|r| r.as_text().map(str::to_owned))
                    .collect::<Option<Vec<_>>>()?,
            })
        })
        .collect()
}

fn digests(c: Option<&CBOR>) -> Option<Vec<[u8; 32]>> {
    c?.as_array()?.iter().map(|d| b32(Some(d))).collect()
}

/// Read an entry's body, exactly.
pub fn read_body(entry: &Entry) -> Result<Body> {
    let kind = entry.known_kind().ok_or(Unread("unknown kind"))?;
    let c = wire::decode(&entry.body).map_err(|_| Unread(kind.as_str()))?;
    let body = (|| -> Option<Body> {
        let common = || {
            Some((
                b32(map_get(&c, "group"))?,
                u(map_get(&c, "seq"))?,
                u(map_get(&c, "exp"))?,
                b32(map_get(&c, "state"))?,
            ))
        };
        Some(match kind {
            Kind::Found => Body::Found(FoundBody {
                v: u(map_get(&c, "v"))?,
                salt: c
                    .as_map()
                    .and_then(|_| map_get(&c, "salt"))?
                    .as_byte_string()?
                    .try_into()
                    .ok()?,
                roster: members(map_get(&c, "roster"))?,
                policy: policy(map_get(&c, "policy"))?,
                state: b32(map_get(&c, "state"))?,
            }),
            Kind::Roster => {
                let (group, seq, exp, state) = common()?;
                Body::Roster(RosterBody {
                    group,
                    seq,
                    exp,
                    set: map_get(&c, "set")
                        .map(|s| members(Some(s)))
                        .map_or(Some(None), |x| x.map(Some))?,
                    drop: map_get(&c, "drop")
                        .map(|s| digests(Some(s)))
                        .map_or(Some(None), |x| x.map(Some))?,
                    state,
                })
            }
            Kind::Policy => {
                let (group, seq, exp, state) = common()?;
                Body::Policy(PolicyBody {
                    group,
                    seq,
                    exp,
                    policy: policy(map_get(&c, "policy"))?,
                    keep: map_get(&c, "keep")
                        .map(|s| digests(Some(s)))
                        .map_or(Some(None), |x| x.map(Some))?,
                    state,
                })
            }
            Kind::Delegate | Kind::Revoke => {
                let (group, seq, exp, state) = common()?;
                let g = GrantBody {
                    group,
                    seq,
                    exp,
                    grant: b32(map_get(&c, "grant"))?,
                    state,
                };
                if kind == Kind::Delegate {
                    Body::Delegate(g)
                } else {
                    Body::Revoke(g)
                }
            }
        })
    })()
    .ok_or(Unread(kind.as_str()))?;
    if body_bytes(&body) != entry.body {
        return Err(Unread(kind.as_str()));
    }
    Ok(body)
}

pub fn body_bytes(b: &Body) -> Vec<u8> {
    match b {
        Body::Found(x) => x.to_cbor(),
        Body::Roster(x) => x.to_cbor(),
        Body::Policy(x) => x.to_cbor(),
        Body::Delegate(x) | Body::Revoke(x) => x.to_cbor(),
    }
    .to_cbor_data()
}

impl Body {
    pub fn exp(&self) -> Option<u64> {
        match self {
            Body::Found(_) => None,
            Body::Roster(b) => Some(b.exp),
            Body::Policy(b) => Some(b.exp),
            Body::Delegate(b) | Body::Revoke(b) => Some(b.exp),
        }
    }

    pub fn grant(&self) -> Option<[u8; 32]> {
        match self {
            Body::Delegate(b) | Body::Revoke(b) => Some(b.grant),
            _ => None,
        }
    }
}

/// The founding state (§6).
pub fn found_state(roster: &[Member], policy: &Policy) -> State {
    State {
        seq: 0,
        roster: roster.to_vec(),
        policy: policy.clone(),
        grants: Vec::new(),
    }
}

/// The state after a roster entry (§6): `drop` removed, `set` replacing or
/// added, sorted by `xid`.
pub fn roster_state(prior: &State, set: &[Member], drop: &[[u8; 32]]) -> State {
    let mut roster: Vec<Member> = prior
        .roster
        .iter()
        .filter(|m| !drop.contains(&m.xid) && !set.iter().any(|s| s.xid == m.xid))
        .cloned()
        .collect();
    roster.extend(set.iter().cloned());
    roster.sort_by_key(|m| m.xid);
    State {
        seq: prior.seq + 1,
        roster,
        policy: prior.policy.clone(),
        grants: prior.grants.clone(),
    }
}

/// The state after a policy entry (§6): the grants in `keep` stand.
pub fn policy_state(prior: &State, policy: &Policy, keep: &[[u8; 32]]) -> State {
    let mut grants = keep.to_vec();
    grants.sort_unstable();
    State {
        seq: prior.seq + 1,
        roster: prior.roster.clone(),
        policy: policy.clone(),
        grants,
    }
}

/// The state after a delegate (`add`) or revoke entry (§6).
pub fn grant_state(prior: &State, grant: [u8; 32], add: bool) -> State {
    let mut grants: Vec<[u8; 32]> = prior
        .grants
        .iter()
        .copied()
        .filter(|g| *g != grant)
        .collect();
    if add {
        grants.push(grant);
    }
    grants.sort_unstable();
    State {
        seq: prior.seq + 1,
        roster: prior.roster.clone(),
        policy: prior.policy.clone(),
        grants,
    }
}

/// The state a body says it leads to, from the state before it.
pub fn next_state(prior: Option<&State>, body: &Body) -> Option<State> {
    Some(match (body, prior) {
        (Body::Found(b), None) => found_state(&b.roster, &b.policy),
        (Body::Roster(b), Some(p)) => roster_state(
            p,
            b.set.as_deref().unwrap_or(&[]),
            b.drop.as_deref().unwrap_or(&[]),
        ),
        (Body::Policy(b), Some(p)) => policy_state(p, &b.policy, b.keep.as_deref().unwrap_or(&[])),
        (Body::Delegate(b), Some(p)) => grant_state(p, b.grant, true),
        (Body::Revoke(b), Some(p)) => grant_state(p, b.grant, false),
        _ => return None,
    })
}

/// A member in canonical form: keys and roles sorted, no duplicate.
pub fn member(xid: [u8; 32], mut keys: Vec<Key>, mut roles: Vec<String>) -> Member {
    keys.sort();
    keys.dedup();
    roles.sort();
    roles.dedup();
    Member { xid, keys, roles }
}

/// Whether the change from `prior` to `next` touches what the independence
/// test looks at: the roster, the `policy` rule, the witness, or the exit
/// key (profile 10.4).
pub fn touches_independence(prior: &State, next: &State) -> bool {
    prior.roster != next.roster
        || prior.policy.rules.policy != next.policy.rules.policy
        || prior.policy.witness != next.policy.witness
        || prior.policy.exit != next.policy.exit
}

pub fn rule_text(r: &Rule) -> String {
    let k = match &r.k {
        Threshold::Number(n) => n.to_string(),
        Threshold::Majority => "majority".into(),
        Threshold::All => "all".into(),
    };
    format!("{k} of {}", r.role)
}

/// What an entry changes, one line each, for the person who approves.
pub fn changes(prior: Option<&State>, next: &State, body: &Body) -> Vec<String> {
    let mut out = Vec::new();
    let keys = |m: &Member| {
        m.keys
            .iter()
            .map(wire::key_b58)
            .collect::<Vec<_>>()
            .join(",")
    };
    match prior {
        None => {
            out.push(format!("found a group with {} members", next.roster.len()));
            for m in &next.roster {
                out.push(format!(
                    "member {} roles {} keys {}",
                    wire::b58(&m.xid),
                    m.roles.join(","),
                    keys(m)
                ));
            }
        }
        Some(p) => {
            for m in &next.roster {
                match p.member(&m.xid) {
                    None => out.push(format!(
                        "add member {} roles {} keys {}",
                        wire::b58(&m.xid),
                        m.roles.join(","),
                        keys(m)
                    )),
                    Some(old) if old != m => {
                        for k in m.keys.iter().filter(|k| !old.keys.contains(k)) {
                            out.push(format!(
                                "add key {} to member {}",
                                wire::key_b58(k),
                                wire::b58(&m.xid)
                            ));
                        }
                        for k in old.keys.iter().filter(|k| !m.keys.contains(k)) {
                            out.push(format!(
                                "remove key {} from member {}",
                                wire::key_b58(k),
                                wire::b58(&m.xid)
                            ));
                        }
                        if old.roles != m.roles {
                            out.push(format!(
                                "member {} roles {} -> {}",
                                wire::b58(&m.xid),
                                old.roles.join(","),
                                m.roles.join(",")
                            ));
                        }
                    }
                    _ => {}
                }
            }
            for m in &p.roster {
                if next.member(&m.xid).is_none() {
                    out.push(format!("drop member {}", wire::b58(&m.xid)));
                }
            }
        }
    }
    let empty = prior.is_none();
    let pp = prior.map(|p| &p.policy);
    for (name, r) in next.policy.rules.iter() {
        let before = pp.and_then(|p| p.rules.iter().find(|(n, _)| *n == name).map(|(_, r)| r));
        if empty || before != Some(r) {
            out.push(format!("rule {name}: {}", rule_text(r)));
        }
    }
    if let Some(p) = pp {
        for (name, _) in p.rules.iter() {
            if !next.policy.rules.iter().any(|(n, _)| n == name) {
                out.push(format!("rule {name}: removed"));
            }
        }
    }
    if empty || pp.map(|p| &p.witness) != Some(&next.policy.witness) {
        out.push(format!(
            "witness key {}",
            wire::key_b58(&next.policy.witness)
        ));
    }
    if empty || pp.map(|p| &p.exit) != Some(&next.policy.exit) {
        out.push(match &next.policy.exit {
            Some(e) => format!("exit key {}", wire::key_b58(e)),
            None => "no exit key".into(),
        });
    }
    if let Some(p) = prior
        && let Body::Policy(_) = body
    {
        let voided: Vec<_> = p
            .grants
            .iter()
            .filter(|g| !next.grants.contains(g))
            .collect();
        if !voided.is_empty() {
            out.push(format!("voids {} standing grant(s)", voided.len()));
        }
    }
    match body {
        Body::Delegate(b) => out.push(format!("delegate grant {}", wire::b58(&b.grant))),
        Body::Revoke(b) => out.push(format!("revoke grant {}", wire::b58(&b.grant))),
        _ => {}
    }
    out
}
