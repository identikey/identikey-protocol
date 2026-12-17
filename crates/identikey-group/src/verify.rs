//! The verifier (§14): one pure function from a bundle, the stored record,
//! the time, and optionally a nonce, a grant body, and a size cap, to a
//! verdict and the record to store.
//!
//! [`verify`] reads nothing but its input: no clock, no I/O, no global state.
//! The caller persists [`Outcome::stored`] before it acts on the verdict, and
//! asks [`Outcome::may_proceed`] whether a new action may go ahead. An
//! `Accept` verdict alone does not answer that (§14).
//!
//! The order of evaluation is §14.1, "Order for a bundle". The steps of §14
//! are taken in order for every entry, and the first that fails is
//! reported.
//!
//! 1. A bundle over the caller's cap is rejected before it is read, and a
//!    bundle that does not decode shows nothing (§13).
//! 2. Walk `entries` from sequence 0 (§14 steps 1 to 8, §15). The walk stops
//!    at the first entry that is rejected, pending, or unreadable; entries
//!    after it are not read. Each rival is checked against the state at its
//!    parent as soon as the chain's entry at the rival's sequence is known
//!    (§13). A rejected chain shows nothing, whatever its rivals hold.
//! 3. Which evidence counts (§9.2). The chain reaches the record when it has
//!    the stored tip among its settled entries (with no tip, the stored
//!    head's entry; with neither, always). A chain that does not reach the
//!    record shows no finding. In one that does, each rival below the end of
//!    the chain gets the second check against the end state, and one that is
//!    retired evidence is ignored.
//! 4. New conflict and unsupported findings are merged into the stored
//!    record, both kinds kept, each replacing the stored one only when
//!    lower.
//! 5. If the record then holds either, it governs the verdict (§9.3, §15) and
//!    nothing later runs. Bytes that are over the cap or not a bundle, and a
//!    chain rejected at an entry, come here with the record as it was.
//! 6. A settled rival where the chain is pending rejects the chain (§13).
//! 7. The bundle must have the stored tip, in its chain or as the rival that
//!    extends it (§10); with no stored tip, it must extend the stored head.
//! 8. The bundle's head is checked.
//! 9. The verdict; on accept or pending the head and the tip are stored when
//!    higher; a grant body is checked only on accept (§11).
//!
//! The verifier keeps one state at a time, plus a small summary per entry
//! (its entry hash and the witness key in force after it), the states at the
//! few sequences a verdict reports, and for each rival that passed its first
//! check what the second check needs (§9.2): the key that settled it, per
//! rule the approvals that counted, the proposer, for a readable roster
//! rival each member's consent to a role it gains, and for a readable rival
//! each key it adds. It also keeps the set of keys the chain has named
//! (§9.2, part 4): every member key, witness key, and exit key of a settled
//! state, and nothing else about them.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    body::Rule,
    bundle::{self, RawSettled},
    check::{check_entry, check_founding, Applied, Checked, UnreadableEntry},
    entry::{Entry, Kind},
    grant::{self, GrantCheck, Refusal},
    head::{self, Head},
    key::{self, Key},
    quorum,
    reason::{Reason, Rejected},
    settle::{self, By, Receipt, SettleFault},
    state::State,
    stored::{Stored, StoredConflict, StoredHead, StoredTip},
};

/// Everything the verifier takes (§14).
#[derive(Clone, Copy, Debug)]
pub struct Input<'a> {
    /// The group XID the caller is verifying.
    pub xid: [u8; 32],
    /// The `LogBundle` bytes (§13).
    pub bundle: &'a [u8],
    /// The record stored for this XID by earlier calls, if any.
    pub stored: Option<&'a Stored>,
    /// The verifier's clock, Unix seconds.
    pub now: u64,
    /// The nonce the caller sent the witness, if it sent one (§10).
    pub nonce: Option<[u8; 32]>,
    /// A presented grant body, if the caller is checking one (§11).
    pub grant: Option<&'a [u8]>,
    /// The most bundle bytes the caller will read, or `None` for no cap.
    /// A bundle over it is rejected as evidence (`bundle-too-large`, §13).
    ///
    /// Set a cap for every bundle from a source you do not control. The
    /// bundle is decoded before its shape is checked, and decoding can take
    /// about 75 bytes of memory for each byte of input: 8 MB of junk measured
    /// 598 MB. With a cap, an oversized bundle is refused before it is read.
    pub cap: Option<u64>,
}

/// What the verifier returns.
///
/// Persist `stored` (under the XID it was verified for) before acting on
/// anything here. To decide whether a new action may proceed, call
/// [`Outcome::may_proceed`]: an `Accept` verdict means the log verifies, not
/// that it is current (§14).
#[must_use = "persist `stored`, then ask `may_proceed` before acting"]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub verdict: Verdict,
    /// `Some` exactly when a grant body was given.
    pub grant: Option<GrantCheck>,
    /// The record after this call.
    pub stored: Stored,
}

impl Outcome {
    /// Whether a new action may proceed on this outcome (§10, §14): the
    /// verdict is accept, the bundle carried a head, the head is current
    /// (over the last entry, with no settled rival past it), and its age is
    /// at most `max_head_age` seconds, the action's own freshness rule.
    ///
    /// Every other outcome authorizes nothing new: pending, conflict,
    /// reject, and an accept with no head, a head over an earlier entry, or
    /// a settled rival past the chain. For a grant in use, the grant's own
    /// result ([`Outcome::grant`]) applies its `head_age` and its other
    /// conditions; this method does not look at the grant.
    #[must_use]
    pub fn may_proceed(&self, max_head_age: u64) -> bool {
        match &self.verdict {
            Verdict::Accept(a) => a.head.is_some_and(|h| h.current && h.age <= max_head_age),
            _ => false,
        }
    }
}

/// The four verdicts of §14.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accept(Accepted),
    Pending(Pending),
    Conflict(Conflict),
    Reject(Rejection),
}

impl Verdict {
    /// `accept`, `pending`, `conflict`, or `reject`.
    pub const fn name(&self) -> &'static str {
        match self {
            Verdict::Accept(_) => "accept",
            Verdict::Pending(_) => "pending",
            Verdict::Conflict(_) => "conflict",
            Verdict::Reject(_) => "reject",
        }
    }
}

/// A head that verified, as the verdict reports it.
///
/// Use [`Outcome::may_proceed`] rather than reading these fields to decide
/// on an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HeadView {
    pub seq: u64,
    pub entry_hash: [u8; 32],
    pub time: u64,
    /// `now` minus `time`, and zero when the head's time is ahead.
    pub age: u64,
    /// The head is current (§10): the verdict is accept, the head is over the
    /// last entry of the chain, and no settled rival extends the chain.
    /// Always `false` under pending.
    pub current: bool,
}

/// The log verifies: every entry of the chain is valid, approved, and
/// settled. This is **not** permission to act; see [`Outcome::may_proceed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// The sequence of the last entry.
    pub seq: u64,
    pub entry_hash: [u8; 32],
    /// The state after the last entry.
    pub state: State,
    pub state_digest: [u8; 32],
    /// `None` when the bundle carries no head: the log verifies and
    /// authorizes no new action (§10).
    pub head: Option<HeadView>,
}

/// An approved entry has no settlement record. State stays at the
/// predecessor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    /// The sequence of the entry that has no settlement record.
    pub seq: u64,
    pub cause: SettleFault,
    /// The state at the predecessor; `None` when the founding entry is the
    /// one pending.
    pub state: Option<State>,
    pub state_digest: Option<[u8; 32]>,
    pub head: Option<HeadView>,
}

/// Two settlement records at one sequence (§9.3). The group is frozen at the
/// predecessor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    pub seq: u64,
    /// The two entry hashes, ascending.
    pub entries: [[u8; 32]; 2],
    /// The state at the predecessor, when this bundle's chain reaches it.
    pub state: Option<State>,
    pub state_digest: Option<[u8; 32]>,
}

/// The evidence is rejected, or the group is unsupported (§15).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rejection {
    /// The sequence of the entry rejected, of the unreadable entry for
    /// [`Reason::Unsupported`], or of the chain's entry for
    /// [`Reason::SiblingSettled`]. `None` for a bundle or head rejection.
    pub seq: Option<u64>,
    pub reason: Reason,
    /// For [`Reason::Unsupported`] only: the state at the predecessor, as
    /// history (§15), when this bundle's chain reaches it. It is not current
    /// and authorizes nothing.
    pub history: Option<State>,
    pub history_digest: Option<[u8; 32]>,
}

impl Rejection {
    /// A rejection with no history.
    pub fn new(seq: Option<u64>, reason: Reason) -> Rejection {
        Rejection { seq, reason, history: None, history_digest: None }
    }
}

/// Verify a group log bundle (§14). Total: every input gives an outcome.
#[must_use = "persist `stored`, then ask `may_proceed` before acting"]
pub fn verify(input: &Input<'_>) -> Outcome {
    let stored_in = input.stored.copied().unwrap_or_default();
    let none = Captures::new();
    let size = u64::try_from(input.bundle.len()).unwrap_or(u64::MAX);
    if input.cap.is_some_and(|cap| size > cap) {
        return rejected(input, stored_in, &none, Rejection::new(None, Reason::BundleTooLarge));
    }
    let bundle = match bundle::decode(input.bundle) {
        Ok(b) => b,
        Err(reason) => return rejected(input, stored_in, &none, Rejection::new(None, reason)),
    };

    // Step 2: the chain, and the rivals beside it.
    let want = [
        stored_in.conflict.and_then(|c| c.seq.checked_sub(1)),
        stored_in.unsupported.and_then(|u| u.checked_sub(1)),
    ];
    let w = walk(&input.xid, &bundle.entries, &bundle.rival, want);
    if let Stop::Reject { seq, reason } = w.stop {
        return rejected(input, stored_in, &w.captures, Rejection::new(Some(seq), reason));
    }

    // Step 3: which evidence counts (§9.2). The chain reaches the record when
    // it has the stored tip among its settled entries, or with no tip the
    // stored head's entry; a record with neither is reached by every chain.
    let hash_at = |seq: u64| link_at(&w.links, seq).map(|l| l.entry_hash);
    let reaches = match (stored_in.tip, stored_in.head) {
        (Some(t), _) => hash_at(t.seq) == Some(t.entry_hash),
        (None, Some(h)) => hash_at(h.seq) == Some(h.entry_hash),
        (None, None) => true,
    };
    let f = findings(&w, reaches);

    // Step 4: merge. The bundle's conflict is the one at the lowest sequence,
    // its pair the two lowest entry hashes there; it is kept whatever the
    // unsupported sequence. It replaces a stored conflict only when lower.
    // The lowest unsupported sequence likewise.
    let conflict = f.conflicts.iter().copied().min_by_key(|c| (c.seq, c.entries));
    let mut stored = stored_in;
    if let Some(c) = conflict
        && stored.conflict.is_none_or(|s| c.seq < s.seq)
    {
        stored.conflict = Some(c);
    }
    if let Some(u) = f.unsupported {
        stored.unsupported = min_opt(stored.unsupported, u);
    }
    // Step 5.
    if let Some((verdict, refusal)) = governed(&stored, &w.captures) {
        return Outcome {
            verdict,
            grant: input.grant.map(|_| GrantCheck::Refused(refusal)),
            stored,
        };
    }

    // Step 6.
    if let Some(seq) = f.sibling {
        let r = Rejection::new(Some(seq), Reason::SiblingSettled);
        return rejected(input, stored, &w.captures, r);
    }

    // Step 7: the stored tip, or with no tip the stored head (§10).
    if let Some(t) = stored.tip {
        let has = hash_at(t.seq) == Some(t.entry_hash) || f.ext.contains(&(t.seq, t.entry_hash));
        if !has {
            let r = Rejection::new(None, Reason::TipRollback);
            return rejected(input, stored, &w.captures, r);
        }
    } else if let Some(h) = stored.head
        && hash_at(h.seq) != Some(h.entry_hash)
    {
        let r = Rejection::new(None, Reason::HeadRollback);
        return rejected(input, stored, &w.captures, r);
    }
    // Step 8.
    let accepting = matches!(w.stop, Stop::End);
    let head = match &bundle.head {
        None => None,
        Some(h) => match check_head(input, &w.links, h, accepting && f.ext.is_empty()) {
            Ok(view) => Some(view),
            Err(reason) => {
                return rejected(input, stored, &w.captures, Rejection::new(None, reason));
            }
        },
    };

    // Step 9: the verdict; the head and tip are stored when higher.
    if let Some(v) = head {
        let new = StoredHead { seq: v.seq, entry_hash: v.entry_hash, time: v.time };
        if stored.head.is_none_or(|s| (new.seq, new.time) > (s.seq, s.time)) {
            stored.head = Some(new);
        }
    }
    let last_link = w.links.last().map(|l| StoredTip {
        seq: u64::try_from(w.links.len().saturating_sub(1)).unwrap_or(u64::MAX),
        entry_hash: l.entry_hash,
    });
    let tip = match w.stop {
        Stop::End => match f.ext.as_slice() {
            [(seq, entry_hash)] => Some(StoredTip { seq: *seq, entry_hash: *entry_hash }),
            _ => last_link,
        },
        _ => last_link,
    };
    if let Some(t) = tip
        && stored.tip.is_none_or(|s| t.seq > s.seq)
    {
        stored.tip = Some(t);
    }

    match (w.stop, w.last) {
        (Stop::End, Some(last)) => {
            let grant = input.grant.map(|g| grant_check(input, g, &last.state, head));
            let verdict = Verdict::Accept(Accepted {
                seq: last.state.seq,
                entry_hash: last.entry_hash,
                state: last.state,
                state_digest: last.digest,
                head,
            });
            Outcome { verdict, grant, stored }
        }
        (Stop::Pending { seq, cause }, last) => {
            let state_digest = last.as_ref().map(|l| l.digest);
            let verdict = Verdict::Pending(Pending {
                seq,
                cause,
                state: last.map(|l| l.state),
                state_digest,
                head,
            });
            Outcome { verdict, grant: input.grant.map(|_| refused(Refusal::LogPending)), stored }
        }
        // Not reachable: `entries` is never empty, an ended walk has a last
        // entry, a rejected walk returned early, and an unsupported stop
        // either made a finding that governs (step 5) or belongs to a chain
        // that does not reach the record, which step 7 refused: its chain
        // lacks the tip, and a rival beside an unreadable entry does not
        // extend the chain. Refuse rather than assume.
        _ => {
            let r = Rejection::new(None, Reason::BundleShape);
            rejected(input, stored_in, &none, r)
        }
    }
}

// ---------------------------------------------------------------------------

/// What the verifier keeps per settled entry of the chain.
struct Link {
    entry_hash: [u8; 32],
    /// The witness key of the state after this entry: the signer of a head
    /// over it (§10).
    witness: Key,
}

/// A state the verifier kept: the last one, or one a verdict reports.
struct Snap {
    state: State,
    digest: [u8; 32],
    entry_hash: [u8; 32],
}

impl Snap {
    fn of(a: Applied) -> Snap {
        Snap { digest: a.state_digest, entry_hash: a.entry.entry_hash, state: a.state }
    }

    fn copy(&self) -> Snap {
        Snap { state: self.state.clone(), digest: self.digest, entry_hash: self.entry_hash }
    }
}

/// States kept by the sequence they are the state after.
type Captures = BTreeMap<u64, Snap>;

/// Where the walk of `entries` stopped.
#[derive(Clone, Copy)]
enum Stop {
    /// Every entry settled.
    End,
    /// The entry at `seq` is valid and approved and has no settlement record.
    Pending { seq: u64, cause: SettleFault },
    /// The entry at `seq` is unreadable and established (§15).
    Unsupported,
    /// The entry at `seq` is rejected as evidence.
    Reject { seq: u64, reason: Reason },
}

/// What the walk found.
struct Walked {
    links: Vec<Link>,
    /// The state after the last settled entry: the end state (§9.2).
    last: Option<Snap>,
    stop: Stop,
    captures: Captures,
    /// The sequence of the chain's own unreadable entry, when the walk
    /// stopped at one that passed the four checks of §15.
    unsupported: Option<u64>,
    /// The rivals that passed their first check, by sequence.
    rivals: Vec<RivalsAt>,
    /// Every key the chain names in a settled state, from the founding entry
    /// to the end state: a member's key, the witness key, or the exit key
    /// (§9.2, part 4). Keys only; not when, nor for whom.
    named: Named,
}

/// The keys the chain has named (§9.2, part 4).
type Named = BTreeSet<Key>;

/// Add the keys `state` names to `named`. A key already there is not copied.
fn name_keys(named: &mut Named, state: &State) {
    let policy = &state.policy;
    let keys = state.keys().chain(std::iter::once(&policy.witness)).chain(policy.exit.as_ref());
    for k in keys {
        if !named.contains(k) {
            named.insert(k.clone());
        }
    }
}

/// The rivals at one sequence that passed every check against the state at
/// their parent (§13, §15). The second check (§9.2) waits for the end state.
struct RivalsAt {
    seq: u64,
    /// What the chain has at `seq`.
    at: At,
    /// Settled readable rivals.
    settled: Vec<Evidence>,
    /// Unreadable rivals that pass the four checks of §15.
    unreadable: Vec<Evidence>,
}

/// What the second check of §9.2 needs from a rival that passed its first.
struct Evidence {
    entry_hash: [u8; 32],
    /// The receipt's label and the key it verified under.
    by: By,
    settled_by: Key,
    /// Every rule the rival had to meet at its parent.
    rules: Vec<Recheck>,
    /// The proposer: the member that held the `actor` key before the rival,
    /// and that key (§4.4, §15 check 2).
    proposer: ([u8; 32], Key),
    /// For a readable `group.roster` rival, each member that gains a role
    /// (§8.5). Empty for any other rival.
    consents: Vec<Consent>,
    /// For a readable rival, each key it adds (§4.4) and the member the
    /// rival gives it to. Empty for an unreadable rival, to which the fourth
    /// part of the second check does not apply.
    added: Vec<([u8; 32], Key)>,
}

/// A member's consent to a role it gains in a roster rival, as the third
/// part of the second check (§9.2) counts it again.
struct Consent {
    xid: [u8; 32],
    /// A key the entry adds signed for the member. The consent test does not
    /// ask that such a key be held in the end state. The fourth part tests
    /// every added key on its own.
    by_added: bool,
    /// The old keys that signed and that the entry leaves with the member.
    /// Each counts when the member still holds it in the end state.
    by_old: Vec<Key>,
}

impl Consent {
    /// The consents of the members that gain a role from `prior` to `after`,
    /// signed by `keys`. A key the entry removes from the member is not its
    /// consent (§8.5), and is not recorded.
    fn of(prior: &State, after: &State, keys: &[Key]) -> Vec<Consent> {
        let mut out = Vec::new();
        for m in &after.roster {
            let before = prior.member(&m.xid);
            if !m.roles.iter().any(|r| !before.is_some_and(|b| b.holds(r))) {
                continue;
            }
            let signed = || keys.iter().filter(|k| m.keys.contains(k));
            let by_added = signed().any(|k| prior.member_of(k).is_none());
            let by_old = signed().filter(|k| prior.member_of(k).is_some()).cloned().collect();
            out.push(Consent { xid: m.xid, by_added, by_old });
        }
        out
    }

    /// Given again in `end`: by a key the entry added, or by an old key it
    /// left with the member that the member still holds.
    fn holds_at(&self, end: &State) -> bool {
        self.by_added
            || end.member(&self.xid).is_some_and(|m| self.by_old.iter().any(|k| m.keys.contains(k)))
    }
}

/// One rule a rival met, as the second check counts it again.
struct Recheck {
    role: String,
    /// The members the rule needs, from the state before the rival.
    needed: u64,
    /// The approvals that counted for the rule: a member that held the role
    /// before the rival, and the key it signed with.
    approvals: Vec<([u8; 32], Key)>,
}

impl Recheck {
    fn new(prior: &State, rule: &Rule, keys: &[Key]) -> Recheck {
        let needed = rule.k.needed(prior.holders(&rule.role).count());
        let approvals = keys
            .iter()
            .filter_map(|k| {
                prior.member_of(k).filter(|m| m.holds(&rule.role)).map(|m| (m.xid, k.clone()))
            })
            .collect();
        Recheck { role: rule.role.clone(), needed, approvals }
    }

    /// Met again in `end` counting only live approvals: the member is still
    /// a member, holds the key that signed, and holds the role. A member
    /// counts once.
    fn live(&self, end: &State) -> bool {
        let mut live: Vec<[u8; 32]> = self
            .approvals
            .iter()
            .filter(|(xid, k)| {
                end.member(xid).is_some_and(|m| m.keys.contains(k) && m.holds(&self.role))
            })
            .map(|(xid, _)| *xid)
            .collect();
        live.sort_unstable();
        live.dedup();
        u64::try_from(live.len()).unwrap_or(u64::MAX) >= self.needed
    }
}

impl Evidence {
    /// The second check (§9.2): the settling key is in office in the end
    /// state, every rule is met again by live approvals, the proposer's
    /// member still holds the `actor` key, each consent to a gained role is
    /// given again, and each key the rival adds that the chain has named is,
    /// in the end state, a key of the member the rival gives it to. A key the
    /// chain never named is not tested. `false` is retired evidence.
    fn holds_at(&self, end: &State, named: &Named) -> bool {
        let in_office = match self.by {
            By::Witness => end.policy.witness == self.settled_by,
            By::Exit => end.policy.exit.as_ref() == Some(&self.settled_by),
        };
        let (who, actor) = &self.proposer;
        let proposer = end.member(who).is_some_and(|m| m.keys.contains(actor));
        in_office
            && self.rules.iter().all(|r| r.live(end))
            && proposer
            && self.consents.iter().all(|c| c.holds_at(end))
            && self.added.iter().all(|(who, k)| {
                !named.contains(k) || end.member(who).is_some_and(|m| m.keys.contains(k))
            })
    }
}

/// What the bundle shows once step 3 has decided which evidence counts.
struct Findings {
    conflicts: Vec<StoredConflict>,
    /// The lowest sequence found unsupported, in `entries` or in `rival`.
    unsupported: Option<u64>,
    /// The lowest sequence where a settled rival sits beside a pending entry.
    sibling: Option<u64>,
    /// Settled rivals that extend the chain: sequence and entry hash.
    ext: Vec<(u64, [u8; 32])>,
}

/// §14.1 step 3 and what follows from it. `reaches` is whether the chain
/// reaches the stored record; without it the bundle shows no finding, and
/// its rivals still count for `sibling-settled` and the tip.
fn findings(w: &Walked, reaches: bool) -> Findings {
    let mut f =
        Findings { conflicts: Vec::new(), unsupported: None, sibling: None, ext: Vec::new() };
    if reaches && let Some(u) = w.unsupported {
        f.unsupported = Some(u);
    }
    let end = w.last.as_ref().map(|l| &l.state);
    for set in &w.rivals {
        // Below the end: the rival's sequence is not past the last settled
        // entry. Only such a rival gets the second check, and only in a
        // chain that reaches the record (a chain that does not shows no
        // finding, and a rival that is not below the end needs none).
        let below = end.filter(|e| reaches && set.seq <= e.seq);
        let counts = |e: &&Evidence| below.is_none_or(|end| e.holds_at(end, &w.named));
        let mut settled: Vec<[u8; 32]> =
            set.settled.iter().filter(counts).map(|e| e.entry_hash).collect();
        if let At::Settled(h) = set.at {
            settled.push(h);
        }
        settled.sort_unstable();
        settled.dedup();
        if reaches {
            if set.unreadable.iter().any(|e| counts(&e)) {
                f.unsupported = Some(f.unsupported.map_or(set.seq, |u| u.min(set.seq)));
            }
            if let [a, b, ..] = settled.as_slice() {
                f.conflicts.push(StoredConflict::new(set.seq, *a, *b));
                continue;
            }
        }
        match (set.at, settled.is_empty()) {
            (At::Pending(_), false) => {
                f.sibling = Some(f.sibling.map_or(set.seq, |s| s.min(set.seq)));
            }
            (At::Nothing, false) => f.ext.extend(settled.iter().map(|h| (set.seq, *h))),
            _ => {}
        }
    }
    f
}

fn link_at(links: &[Link], seq: u64) -> Option<&Link> {
    usize::try_from(seq).ok().and_then(|i| links.get(i))
}

fn min_opt(a: Option<u64>, b: u64) -> Option<u64> { Some(a.map_or(b, |a| a.min(b))) }

fn refused(r: Refusal) -> GrantCheck { GrantCheck::Refused(r) }

fn rejection(r: Rejected) -> Stop { Stop::Reject { seq: r.seq, reason: r.reason } }

/// A rival as indexed: the settled entry and its entry hash.
type Rivals<'a> = BTreeMap<[u8; 32], Vec<(&'a RawSettled, [u8; 32])>>;

/// Rivals by their parent's entry hash. A rival that is not a signed entry,
/// or has no parent, can never verify here and is dropped (§13).
fn index_rivals(rivals: &[RawSettled]) -> Rivals<'_> {
    let mut out: Rivals<'_> = BTreeMap::new();
    for r in rivals {
        if let Ok(e) = Entry::decode(&r.op)
            && let Some(parent) = e.parent
        {
            out.entry(parent).or_default().push((r, e.entry_hash));
        }
    }
    out
}

/// §14 steps 1 to 8 for each entry, in order, §15 for an unreadable one, and
/// §13 for the rivals at each sequence.
fn walk(
    xid: &[u8; 32],
    entries: &[RawSettled],
    rival: &[RawSettled],
    want: [Option<u64>; 2],
) -> Walked {
    let rivals = index_rivals(rival);
    let mut w = Walked {
        links: Vec::with_capacity(entries.len()),
        last: None,
        stop: Stop::End,
        captures: Captures::new(),
        unsupported: None,
        rivals: Vec::new(),
        named: Named::new(),
    };
    for (i, s) in entries.iter().enumerate() {
        let seq = u64::try_from(i).unwrap_or(u64::MAX);
        let keys = match s.keys() {
            Ok(k) => k,
            Err(reason) => {
                w.stop = Stop::Reject { seq, reason: key_fault(xid, w.last.as_ref(), s, reason) };
                return w;
            }
        };
        let Some(prev) = w.last.take() else {
            // The founding entry.
            match check_founding(xid, &s.op, &keys) {
                Err(r) => w.stop = rejection(r),
                Ok(a) => match settle::settles(xid, None, &a, &s.receipt) {
                    Ok(()) => {
                        push(&mut w, a, want);
                        continue;
                    }
                    Err(cause) => w.stop = Stop::Pending { seq: 0, cause },
                },
            }
            return w;
        };
        let checked = check_entry(xid, &prev.state, &prev.entry_hash, &s.op, &keys);
        let (at, next) = match checked {
            Err(r) => {
                w.stop = rejection(r);
                return w;
            }
            Ok(Checked::Applied(a)) => {
                let h = a.entry.entry_hash;
                match settle::settles(xid, Some(&prev.state), &a, &s.receipt) {
                    Ok(()) => (At::Settled(h), Some(a)),
                    Err(cause) => {
                        w.stop = Stop::Pending { seq: a.seq, cause };
                        (At::Pending(h), None)
                    }
                }
            }
            Ok(Checked::Unreadable(u)) => {
                if !established(xid, &prev.state, &u, &s.receipt) {
                    w.stop = Stop::Reject { seq: u.seq, reason: Reason::UnreadableUnsettled };
                    return w;
                }
                w.stop = Stop::Unsupported;
                w.unsupported = Some(u.seq);
                capture(&mut w.captures, &prev);
                (At::Unsupported(u.entry.entry_hash), None)
            }
        };
        rivals_at(&mut w, xid, &prev, seq, at, rivals.get(&prev.entry_hash));
        match next {
            Some(a) => push(&mut w, a, want),
            None => {
                w.last = Some(prev);
                return w;
            }
        }
    }
    // Every entry settled: rivals that follow the last entry.
    if let Some(prev) = w.last.take() {
        let seq = u64::try_from(w.links.len()).unwrap_or(u64::MAX);
        rivals_at(&mut w, xid, &prev, seq, At::Nothing, rivals.get(&prev.entry_hash));
        w.last = Some(prev);
    }
    w
}

/// The reason for an entry whose `keys` hold an element that is not a `Key`.
/// That is a step-4 fault (§4.4, §13), so a fault of steps 1 to 3 in the
/// same entry comes first: the entry is checked with no keys, and its own
/// reason is reported when it fails before the signatures.
fn key_fault(xid: &[u8; 32], prior: Option<&Snap>, s: &RawSettled, key: Reason) -> Reason {
    let early = match prior {
        None => check_founding(xid, &s.op, &[]).err(),
        Some(p) => check_entry(xid, &p.state, &p.entry_hash, &s.op, &[]).err(),
    };
    match early.map(|r| r.reason) {
        Some(r) if before_signatures(r) => r,
        _ => key,
    }
}

/// Reasons found in §14 steps 1 to 3, or §15 check 1, before any supplied
/// key is looked at.
fn before_signatures(r: Reason) -> bool {
    use Reason::*;
    matches!(
        r,
        EntryTooLarge
            | EntryEncoding
            | EntryEnvelope
            | EntryUnsigned
            | EntryElided
            | EntryAssertion
            | SignatureAlgorithm
            | SignatureOrder
            | SignatureRepeated
            | EntryCore
            | EntryParents
            | BodyEncoding
            | KindPosition
            | FoundingUnreadable
            | MechanismUnknown
            | XidMismatch
            | GroupMismatch
            | SeqMismatch
            | ParentMismatch
            | ShapeType
            | ShapeMissingKey
            | ShapeUnknownKey
            | ShapeUnsorted
            | ShapeDuplicate
            | ShapeEmptyOptional
            | ShapeEmptyRequired
            | ShapeLength
            | ShapeRole
            | ShapeVersion
            | ThresholdForm
            | KeyLength
            | KeyShape
            | KeyEd25519Map
            | KeyTaggedForm
            | KeyNotAPoint
            | KeyNonCanonical
            | KeyWeak
    )
}

/// Record a settled entry: its summary, the keys its state names, and its
/// state as the last one.
fn push(w: &mut Walked, a: Applied, want: [Option<u64>; 2]) {
    w.links.push(Link { entry_hash: a.entry.entry_hash, witness: a.state.policy.witness.clone() });
    name_keys(&mut w.named, &a.state);
    let snap = Snap::of(a);
    if want.contains(&Some(snap.state.seq)) {
        w.captures.entry(snap.state.seq).or_insert_with(|| snap.copy());
    }
    w.last = Some(snap);
}

/// Keep the state a finding beside or after `prior` would report.
fn capture(captures: &mut Captures, prior: &Snap) {
    captures.entry(prior.state.seq).or_insert_with(|| prior.copy());
}

/// The chain's entry at a rival's sequence.
#[derive(Clone, Copy)]
enum At {
    Settled([u8; 32]),
    Pending([u8; 32]),
    Unsupported([u8; 32]),
    /// The rival's parent is the last entry and every entry settled.
    Nothing,
}

/// §13: the rivals whose parent is the entry `prior` is the state after,
/// each checked exactly as a chain entry against that state. `seq` is their
/// sequence and `at` what the chain has there. A rival that passes is kept
/// with what the second check of §9.2 needs; that check, and what the rivals
/// show, wait for the end of the walk.
fn rivals_at(
    w: &mut Walked,
    xid: &[u8; 32],
    prior: &Snap,
    seq: u64,
    at: At,
    rivals: Option<&Vec<(&RawSettled, [u8; 32])>>,
) {
    let Some(rivals) = rivals else { return };
    let own = match at {
        At::Settled(h) | At::Pending(h) | At::Unsupported(h) => Some(h),
        At::Nothing => None,
    };
    let mut set = RivalsAt { seq, at, settled: Vec::new(), unreadable: Vec::new() };
    for (r, hash) in rivals {
        if Some(*hash) == own {
            continue;
        }
        let Ok(keys) = r.keys() else { continue };
        match check_entry(xid, &prior.state, &prior.entry_hash, &r.op, &keys) {
            Err(_) => {}
            Ok(Checked::Applied(a)) => {
                if settle::settles(xid, Some(&prior.state), &a, &r.receipt).is_ok()
                    && let Some(e) = applied_evidence(&prior.state, &a, &keys, r.receipt.by)
                {
                    set.settled.push(e);
                }
            }
            Ok(Checked::Unreadable(u)) => {
                if established(xid, &prior.state, &u, &r.receipt)
                    && let Some(proposer) = proposer_of(&prior.state, &u.entry)
                {
                    let policy =
                        Recheck::new(&prior.state, &prior.state.policy.rules.policy, &keys);
                    set.unreadable.push(Evidence {
                        entry_hash: u.entry.entry_hash,
                        by: By::Witness,
                        settled_by: prior.state.policy.witness.clone(),
                        rules: vec![policy],
                        proposer,
                        consents: Vec::new(),
                        added: Vec::new(),
                    });
                }
            }
        }
    }
    if !set.settled.is_empty() || !set.unreadable.is_empty() {
        capture(&mut w.captures, prior);
        w.rivals.push(set);
    }
}

/// The second-check record of a settled readable rival: the key its receipt
/// verified under, the rule for its kind, for a roster entry each rule the
/// role and key guard added (§8.3) and each consent to a gained role (§8.5),
/// and the proposer (§9.2). `None` only if the key, the rule, or the
/// proposer's member is missing, which a rival that settled cannot be.
fn applied_evidence(prior: &State, a: &Applied, keys: &[Key], by: By) -> Option<Evidence> {
    let rules = &prior.policy.rules;
    let settled_by = match by {
        By::Witness => prior.policy.witness.clone(),
        By::Exit => prior.policy.exit.clone()?,
    };
    let kind_rule = match a.kind {
        Kind::Roster => &rules.roster,
        Kind::Policy => &rules.policy,
        Kind::Delegate => rules.delegate.as_ref()?,
        Kind::Revoke => rules.revoke.as_ref()?,
        Kind::Found => return None,
    };
    let mut checks = vec![Recheck::new(prior, kind_rule, keys)];
    let mut consents = Vec::new();
    if a.kind == Kind::Roster {
        let affected = quorum::affected_roles(prior, &a.state);
        for (_, rule) in rules.iter() {
            if affected.contains(&rule.role) {
                checks.push(Recheck::new(prior, rule, keys));
            }
        }
        consents = Consent::of(prior, &a.state, keys);
    }
    let proposer = proposer_of(prior, &a.entry)?;
    let added = a
        .state
        .roster
        .iter()
        .flat_map(|m| m.keys.iter().map(move |k| (m.xid, k)))
        .filter(|(_, k)| prior.member_of(k).is_none())
        .map(|(xid, k)| (xid, k.clone()))
        .collect();
    Some(Evidence {
        entry_hash: a.entry.entry_hash,
        by,
        settled_by,
        rules: checks,
        proposer,
        consents,
        added,
    })
}

/// The member that holds an entry's `actor` key in `prior`, and that key.
fn proposer_of(prior: &State, entry: &Entry) -> Option<([u8; 32], Key)> {
    let actor = Key::Ed25519(entry.actor);
    prior.member_of(&actor).map(|m| (m.xid, actor.clone()))
}

/// §15 check 4: a receipt by the witness of the policy before the entry, over
/// its sequence and entry hash. Its time is not read: the verifier does not
/// read `exp` of an unreadable entry.
fn established(xid: &[u8; 32], prior: &State, u: &UnreadableEntry, receipt: &Receipt) -> bool {
    receipt.by == By::Witness
        && settle::receipt_verifies(&prior.policy.witness, xid, u.seq, &u.entry.entry_hash, receipt)
}

/// A stored conflict or unsupported finding governs the verdict (§9.3, §15).
/// The lower sequence wins; at one sequence, unsupported.
fn governed(stored: &Stored, captures: &Captures) -> Option<(Verdict, Refusal)> {
    let prior = |seq: u64| seq.checked_sub(1).and_then(|s| captures.get(&s));
    let unsupported = |seq: u64| {
        let p = prior(seq);
        let r = Rejection {
            seq: Some(seq),
            reason: Reason::Unsupported,
            history: p.map(|l| l.state.clone()),
            history_digest: p.map(|l| l.digest),
        };
        (Verdict::Reject(r), Refusal::GroupUnsupported)
    };
    let conflict = |c: StoredConflict| {
        let p = prior(c.seq);
        let v = Verdict::Conflict(Conflict {
            seq: c.seq,
            entries: c.entries,
            state: p.map(|l| l.state.clone()),
            state_digest: p.map(|l| l.digest),
        });
        (v, Refusal::GroupConflict)
    };
    match (stored.conflict, stored.unsupported) {
        (None, None) => None,
        (None, Some(u)) => Some(unsupported(u)),
        (Some(c), None) => Some(conflict(c)),
        (Some(c), Some(u)) if u <= c.seq => Some(unsupported(u)),
        (Some(c), Some(_)) => Some(conflict(c)),
    }
}

/// A rejection, unless the stored record governs.
fn rejected(input: &Input<'_>, stored: Stored, captures: &Captures, r: Rejection) -> Outcome {
    if let Some((verdict, refusal)) = governed(&stored, captures) {
        return Outcome { verdict, grant: input.grant.map(|_| refused(refusal)), stored };
    }
    Outcome {
        verdict: Verdict::Reject(r),
        grant: input.grant.map(|_| refused(Refusal::LogRejected)),
        stored,
    }
}

/// §10, for the head the bundle carries. `may_be_current` is false under
/// pending and when a settled rival extends the chain.
fn check_head(
    input: &Input<'_>,
    links: &[Link],
    h: &Head,
    may_be_current: bool,
) -> Result<HeadView, Reason> {
    let link = link_at(links, h.seq).ok_or(Reason::HeadPastChain)?;
    if link.entry_hash != h.entry {
        return Err(Reason::HeadEntryMismatch);
    }
    let witness = link.witness.v1().map_err(|_| Reason::HeadSignature)?;
    let message = head::transcript(&input.xid, h.seq, &h.entry, h.time, &h.nonce);
    if !key::verify_strict(&witness, &message, &h.sig) {
        return Err(Reason::HeadSignature);
    }
    if head::too_far_ahead(input.now, h.time) {
        return Err(Reason::HeadFuture);
    }
    if input.nonce.is_some_and(|n| n != h.nonce) {
        return Err(Reason::HeadNonce);
    }
    let last = links.len().checked_sub(1);
    Ok(HeadView {
        seq: h.seq,
        entry_hash: h.entry,
        time: h.time,
        age: head::age(input.now, h.time),
        current: may_be_current && usize::try_from(h.seq).ok() == last,
    })
}

/// §11, on an accepted log whose last state is `last`.
///
/// Order: the body's shape, its `group`, a head, the head current, the
/// digest standing in the state at that head, the window, the head's age.
fn grant_check(input: &Input<'_>, body: &[u8], last: &State, head: Option<HeadView>) -> GrantCheck {
    match live(input, body, last, head) {
        Ok(digest) => GrantCheck::Live { digest },
        Err(r) => GrantCheck::Refused(r),
    }
}

fn live(
    input: &Input<'_>,
    body: &[u8],
    last: &State,
    head: Option<HeadView>,
) -> Result<[u8; 32], Refusal> {
    let g = grant::read(body)?;
    if g.group != input.xid {
        return Err(Refusal::GrantGroup);
    }
    let head = head.ok_or(Refusal::GrantNoHead)?;
    if !head.current {
        return Err(Refusal::GrantHeadBehind);
    }
    let digest = grant::digest(body);
    if !last.grants.contains(&digest) {
        return Err(Refusal::GrantNotStanding);
    }
    if !grant::in_window(&g, input.now) {
        return Err(Refusal::GrantWindow);
    }
    if head.age > g.head_age {
        return Err(Refusal::GrantHeadTooOld);
    }
    Ok(digest)
}
