//! The independence test of profile 10.4: can the group's `policy` rule be
//! met using only keys that the witness's operator does not hold?
//!
//! A pure function of a state and the person's three key sets. It reads no
//! server: an operator's custody answer reaches it only by having been added
//! to `H` first.

use identikey_group::{Key, State};

use crate::{store::KeySets, wire};

/// The result (profile 10.4). Only `Independent` is a pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    Independent,
    Dependent,
    OnWord,
    NotShown,
}

impl Standing {
    pub fn as_str(self) -> &'static str {
        match self {
            Standing::Independent => "independent",
            Standing::Dependent => "dependent",
            Standing::OnWord => "on-word",
            Standing::NotShown => "not-shown",
        }
    }
}

/// The exit line (profile 10.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitLine {
    None,
    Held,
    Outside,
    Unknown,
}

impl ExitLine {
    pub fn as_str(self) -> &'static str {
        match self {
            ExitLine::None => "none",
            ExitLine::Held => "held",
            ExitLine::Outside => "outside",
            ExitLine::Unknown => "unknown",
        }
    }
}

/// How one member holding the rule's role is classed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seat {
    Inside,
    Outside,
    Vouched,
    Unknown,
}

impl Seat {
    pub fn as_str(self) -> &'static str {
        match self {
            Seat::Inside => "inside",
            Seat::Outside => "outside",
            Seat::Vouched => "vouched",
            Seat::Unknown => "unknown",
        }
    }
}

/// One seat of the rule's role.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatReport {
    pub xid: [u8; 32],
    pub seat: Seat,
    /// For a vouched seat: whose word each vouched key rests on.
    pub word_of: Vec<String>,
}

/// The whole report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub result: Standing,
    pub exit: ExitLine,
    /// The rule's role and the number of members it needs.
    pub role: String,
    pub needed: u64,
    pub seats: Vec<SeatReport>,
    /// Keys the person put in `O` or `V` that are also in `H`: one of the
    /// two statements is wrong (profile 10.4).
    pub contradictions: Vec<Key>,
}

impl Report {
    /// The group can leave its witness without the operator, as far as the
    /// person can know (profile 10.4).
    pub fn can_leave(&self) -> bool {
        self.result == Standing::Independent && self.exit == ExitLine::Outside
    }

    /// The lines a person reads. `on-word` and `not-shown` are never shown
    /// as a pass.
    pub fn lines(&self) -> Vec<String> {
        let mut out = vec![format!(
            "independence: {} (policy rule needs {} of the members holding {})",
            self.result.as_str(),
            self.needed,
            self.role
        )];
        for s in &self.seats {
            let word = if s.word_of.is_empty() {
                String::new()
            } else {
                format!(" on the word of {}", s.word_of.join(", "))
            };
            out.push(format!(
                "  seat {}: {}{}",
                wire::b58(&s.xid),
                s.seat.as_str(),
                word
            ));
        }
        out.push(format!("exit: {}", self.exit.as_str()));
        out.push(match self.result {
            Standing::Independent => "The policy rule can be met with keys you hold outside the operator.".into(),
            Standing::Dependent => "The policy rule cannot be met without the operator.".into(),
            Standing::OnWord => "Not shown: the rule could be met without the operator only if what other members said is true.".into(),
            Standing::NotShown => "Not shown: nobody has shown you enough keys outside the operator.".into(),
        });
        out.push(match self.exit {
            ExitLine::None => "The policy has no exit key: the group depends on its witness to leave its witness. While that witness is in recovery the group cannot leave it or make any change.".into(),
            ExitLine::Held => "The operator holds the exit key.".into(),
            ExitLine::Outside => "You hold the exit key outside the operator.".into(),
            ExitLine::Unknown => "Nobody has shown you that the exit key is outside the operator.".into(),
        });
        if self.can_leave() {
            out.push(
                "The group can leave this witness without the operator, as far as you can know."
                    .into(),
            );
        } else {
            out.push(
                "The group cannot be shown to leave this witness without the operator.".into(),
            );
        }
        for k in &self.contradictions {
            out.push(format!(
                "contradiction: you said key {} is outside, and the operator holds it. One of the two statements is wrong.",
                wire::key_b58(k)
            ));
        }
        out
    }
}

/// Run the test on `state` with the person's key sets for its witness's
/// operator.
pub fn test(state: &State, sets: &KeySets) -> Report {
    let rule = &state.policy.rules.policy;
    let holders: Vec<_> = state.holders(&rule.role).collect();
    let needed = rule.k.needed(holders.len());
    let mut seats = Vec::new();
    let (mut outside, mut vouched, mut not_inside) = (0u64, 0u64, 0u64);
    for m in &holders {
        let inside = m.keys.iter().all(|k| sets.is_held(k));
        let is_out = m.keys.iter().any(|k| sets.is_own(k) && !sets.is_held(k));
        let words: Vec<String> = m
            .keys
            .iter()
            .filter(|k| !sets.is_held(k))
            .filter_map(|k| sets.vouched_by(k).map(str::to_owned))
            .collect();
        let seat = if inside {
            Seat::Inside
        } else if is_out {
            Seat::Outside
        } else if !words.is_empty() {
            Seat::Vouched
        } else {
            Seat::Unknown
        };
        match seat {
            Seat::Outside => outside += 1,
            Seat::Vouched => vouched += 1,
            _ => {}
        }
        if seat != Seat::Inside {
            not_inside += 1;
        }
        seats.push(SeatReport {
            xid: m.xid,
            seat,
            word_of: if seat == Seat::Vouched {
                words
            } else {
                Vec::new()
            },
        });
    }
    let result = if outside >= needed {
        Standing::Independent
    } else if not_inside < needed {
        Standing::Dependent
    } else if outside + vouched >= needed {
        Standing::OnWord
    } else {
        Standing::NotShown
    };
    let exit = match &state.policy.exit {
        None => ExitLine::None,
        Some(k) if sets.is_held(k) => ExitLine::Held,
        Some(k) if sets.is_own(k) => ExitLine::Outside,
        Some(_) => ExitLine::Unknown,
    };
    let mut contradictions: Vec<Key> = state
        .keys()
        .chain(state.policy.exit.iter())
        .filter(|k| sets.is_held(k) && (sets.is_own(k) || sets.vouched_by(k).is_some()))
        .cloned()
        .collect();
    contradictions.sort();
    contradictions.dedup();
    Report {
        result,
        exit,
        role: rule.role.clone(),
        needed,
        seats,
        contradictions,
    }
}

/// The keys to ask an operator about for a state: every member key and the
/// exit key.
pub fn custody_keys(state: &State) -> Vec<Key> {
    let mut keys: Vec<Key> = state
        .keys()
        .cloned()
        .chain(state.policy.exit.iter().cloned())
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

#[cfg(test)]
mod tests {
    //! The client cases of profile section 11 for the independence test.
    use super::*;
    use crate::model;
    use identikey_group::{Policy, Rule, Rules, Threshold};

    fn k(n: u8) -> Key {
        Key::Ed25519([n; 32])
    }

    fn state(owners: &[(u8, &[u8])], k_needed: u64, exit: Option<u8>) -> State {
        let roster = owners
            .iter()
            .map(|(x, keys)| {
                model::member(
                    [*x; 32],
                    keys.iter().map(|n| k(*n)).collect(),
                    vec!["owner".into()],
                )
            })
            .collect::<Vec<_>>();
        let rule = Rule::new(Threshold::Number(k_needed), "owner");
        let policy = Policy::v1(
            Rules {
                roster: rule.clone(),
                policy: rule,
                delegate: None,
                revoke: None,
            },
            k(200),
            exit.map(k),
        );
        model::found_state(&roster, &policy)
    }

    #[test]
    fn independence_under_report() {
        let s = state(&[(1, &[11])], 1, Some(99));
        assert_eq!(test(&s, &KeySets::default()).result, Standing::NotShown);
    }

    #[test]
    fn independence_own_key() {
        // A managed key 11 and a self-held key 12.
        let s = state(&[(1, &[11, 12])], 1, Some(99));
        let mut sets = KeySets::default();
        sets.own.insert([12; 32]);
        assert_eq!(test(&s, &sets).result, Standing::Independent);
        sets.add_held([&k(11)]);
        assert_eq!(test(&s, &sets).result, Standing::Independent);
    }

    #[test]
    fn independence_on_word() {
        let s = state(&[(1, &[11]), (2, &[21])], 2, Some(99));
        let mut sets = KeySets::default();
        sets.own.insert([11; 32]);
        sets.vouched.insert([21; 32], "bob".into());
        let r = test(&s, &sets);
        assert_eq!(r.result, Standing::OnWord);
        assert!(!r.can_leave());
        assert_eq!(r.seats[1].word_of, vec!["bob".to_string()]);
        // The word was mistaken: the operator reports that key.
        sets.add_held([&k(21)]);
        let r = test(&s, &sets);
        assert_eq!(r.result, Standing::Dependent);
        assert_eq!(r.contradictions, vec![k(21)]);
    }

    #[test]
    fn independence_held_is_kept() {
        let s = state(&[(1, &[11])], 1, Some(99));
        let mut sets = KeySets::default();
        sets.add_held([&k(11)]);
        assert_eq!(test(&s, &sets).result, Standing::Dependent);
        // A later answer that omits it adds nothing and removes nothing.
        sets.add_held([]);
        assert!(sets.is_held(&k(11)));
        assert_eq!(test(&s, &sets).result, Standing::Dependent);
    }

    #[test]
    fn independence_dependent() {
        let s = state(&[(1, &[11]), (2, &[21])], 2, Some(99));
        let mut sets = KeySets::default();
        sets.add_held([&k(11)]);
        assert_eq!(test(&s, &sets).result, Standing::Dependent);
    }

    #[test]
    fn independence_held_wins() {
        let s = state(&[(1, &[11])], 1, Some(99));
        let mut sets = KeySets::default();
        sets.own.insert([11; 32]);
        sets.add_held([&k(11)]);
        let r = test(&s, &sets);
        assert_eq!(r.seats[0].seat, Seat::Inside);
        assert_ne!(r.result, Standing::Independent);
        assert_eq!(r.contradictions, vec![k(11)]);
    }

    #[test]
    fn independence_exit() {
        let mut sets = KeySets::default();
        sets.own.insert([12; 32]);
        let none = test(&state(&[(1, &[12])], 1, None), &sets);
        assert_eq!(
            (none.result, none.exit),
            (Standing::Independent, ExitLine::None)
        );
        assert!(!none.can_leave());
        assert!(
            none.lines()
                .iter()
                .any(|l| l.contains("depends on its witness to leave its witness"))
        );
        sets.add_held([&k(99)]);
        let held = test(&state(&[(1, &[12])], 1, Some(99)), &sets);
        assert_eq!(held.exit, ExitLine::Held);
        assert!(!held.can_leave());
    }
}
