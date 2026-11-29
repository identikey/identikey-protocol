//! The verifier (§14): one pure function from a bundle, the stored record,
//! the time, and optionally a nonce and a grant body, to a verdict and the
//! record to store.
//!
//! [`verify`] reads nothing but its input: no clock, no I/O, no global state.
//! The caller persists [`Outcome::stored`] before it acts on the verdict.
//!
//! The order of evaluation, where the standard leaves it open, is recorded in
//! `openspec/changes/add-group-verifier/design.md` ("Gaps found", 11 on):
//!
//! 1. Decode the bundle (§13).
//! 2. Walk `entries` from sequence 0 (§14 steps 1 to 8, §15). The walk stops
//!    at the first entry that is rejected, pending, or unreadable. Entries
//!    after a pending or unreadable entry are not read.
//! 3. If the walk rejected the chain, the bundle is rejected and no rival is
//!    read. Otherwise every rival is checked against the state at its
//!    predecessor (§13).
//! 4. New conflict and unsupported findings are merged into the stored
//!    record. If the record then holds either, it governs the verdict
//!    (§9.3, §15), whatever else the bundle shows.
//! 5. A rival that settles the sequence where the chain is pending rejects
//!    the chain (§9).
//! 6. The log must extend the stored head (§10). Then the bundle's head is
//!    checked and, when it verifies, stored if it is higher.
//! 7. A grant body, when given, is checked against the state at the head
//!    (§11). Only an accepted log can make a grant live.

use crate::{
    bundle::{self, RawSettled},
    check::{check_entry, check_founding, Applied, Checked, UnreadableEntry},
    entry::Entry,
    grant::{self, GrantCheck, Refusal},
    head::{self, Head},
    key,
    reason::{Reason, Rejected},
    settle::{self, By, Receipt, SettleFault},
    state::State,
    stored::{Stored, StoredConflict, StoredHead},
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
}

/// What the verifier returns.
///
/// Persist `stored` (keyed by the XID) before acting on `verdict`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub verdict: Verdict,
    /// `Some` exactly when a grant body was given.
    pub grant: Option<GrantCheck>,
    /// The record after this call.
    pub stored: Stored,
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
/// A head authorizes a new action only when `current` is true and `age`
/// meets the caller's freshness rule (§10). A grant's rule is its
/// `head_age`, which [`verify`] applies itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HeadView {
    pub seq: u64,
    pub entry_hash: [u8; 32],
    pub time: u64,
    /// `now` minus `time`, and zero when the head's time is ahead.
    pub age: u64,
    /// The head is over the last settled entry of the chain.
    pub current: bool,
}

/// Every entry of the chain is valid, approved, and settled.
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
pub fn verify(input: &Input<'_>) -> Outcome {
    let stored_in = input.stored.copied().unwrap_or_default();
    let bundle = match bundle::decode(input.bundle) {
        Ok(b) => b,
        Err(reason) => return rejected(input, stored_in, &[], Rejection::new(None, reason)),
    };

    // Step 2: the chain.
    let (links, stop) = walk(&input.xid, &bundle.entries);
    if let Stop::Reject { seq, reason } = stop {
        return rejected(input, stored_in, &links, Rejection::new(Some(seq), reason));
    }

    // Step 3: rivals.
    let mut unsupported = match stop {
        Stop::Unsupported { seq, .. } => Some(seq),
        _ => None,
    };
    let mut conflicts: Vec<StoredConflict> = Vec::new();
    let mut sibling: Option<u64> = None;
    for r in &bundle.rival {
        match rival(&input.xid, &links, &stop, r) {
            Rival::Ignored => {}
            Rival::Conflict(c) => conflicts.push(c),
            Rival::Unsupported(seq) => unsupported = min_opt(unsupported, seq),
            Rival::SiblingSettled(seq) => sibling = min_opt(sibling, seq),
        }
    }
    // The verifier does not read past an unsupported sequence, found now or
    // stored before, so only a conflict before it counts. Arrival order does
    // not choose: the lowest sequence, then the lowest pair.
    let limit = match (unsupported, stored_in.unsupported) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let conflict = conflicts
        .into_iter()
        .filter(|c| limit.is_none_or(|u| c.seq < u))
        .min_by_key(|c| (c.seq, c.entries));

    // Step 4: merge, then let the record govern.
    let mut stored = stored_in;
    if let Some(c) = conflict
        && stored.conflict.is_none_or(|s| c.seq < s.seq)
    {
        stored.conflict = Some(c);
    }
    if let Some(u) = unsupported {
        stored.unsupported = min_opt(stored.unsupported, u);
    }
    if let Some((verdict, refusal)) = governed(&stored, &links) {
        return Outcome {
            verdict,
            grant: input.grant.map(|_| GrantCheck::Refused(refusal)),
            stored,
        };
    }

    // Step 5.
    if let Some(seq) = sibling {
        let r = Rejection::new(Some(seq), Reason::SiblingSettled);
        return rejected(input, stored, &links, r);
    }

    // Step 6: the stored head, then the bundle's head.
    if let Some(h) = stored.head
        && link_at(&links, h.seq).map(|l| l.entry_hash) != Some(h.entry_hash)
    {
        let r = Rejection::new(None, Reason::HeadRollback);
        return rejected(input, stored, &links, r);
    }
    let head = match &bundle.head {
        None => None,
        Some(h) => match check_head(input, &links, h) {
            Ok(view) => Some(view),
            Err(reason) => return rejected(input, stored, &links, Rejection::new(None, reason)),
        },
    };
    if let Some(v) = head {
        let new = StoredHead { seq: v.seq, entry_hash: v.entry_hash, time: v.time };
        if stored.head.is_none_or(|s| (new.seq, new.time) > (s.seq, s.time)) {
            stored.head = Some(new);
        }
    }

    // Step 7: the verdict, and the grant.
    match stop {
        Stop::End => {
            let Some(last) = links.last() else {
                // Not reachable: `entries` is never empty and the walk ended.
                let r = Rejection::new(None, Reason::BundleShape);
                return rejected(input, stored, &links, r);
            };
            let grant = input.grant.map(|g| grant_check(input, g, last, head));
            let verdict = Verdict::Accept(Accepted {
                seq: last.state.seq,
                entry_hash: last.entry_hash,
                state: last.state.clone(),
                state_digest: last.digest,
                head,
            });
            Outcome { verdict, grant, stored }
        }
        Stop::Pending { seq, cause, .. } => {
            let verdict = Verdict::Pending(Pending {
                seq,
                cause,
                state: links.last().map(|l| l.state.clone()),
                state_digest: links.last().map(|l| l.digest),
                head,
            });
            Outcome { verdict, grant: input.grant.map(|_| refused(Refusal::LogPending)), stored }
        }
        // Not reachable: an unsupported stop is stored above and governs.
        Stop::Unsupported { seq, .. } => {
            let r = Rejection::new(Some(seq), Reason::Unsupported);
            rejected(input, stored, &links, r)
        }
        Stop::Reject { seq, reason } => {
            rejected(input, stored, &links, Rejection::new(Some(seq), reason))
        }
    }
}

// ---------------------------------------------------------------------------

/// One settled entry of the chain: the state after it.
struct Link {
    state: State,
    digest: [u8; 32],
    entry_hash: [u8; 32],
}

impl Link {
    fn of(a: Applied) -> Link {
        let entry_hash = a.entry.entry_hash;
        Link { state: a.state, digest: a.state_digest, entry_hash }
    }
}

/// Where the walk of `entries` stopped.
enum Stop {
    /// Every entry settled.
    End,
    /// The entry at `seq` is valid and approved and has no settlement record.
    Pending { seq: u64, cause: SettleFault, entry_hash: [u8; 32] },
    /// The entry at `seq` is unreadable and established (§15).
    Unsupported { seq: u64, entry_hash: [u8; 32] },
    /// The entry at `seq` is rejected as evidence.
    Reject { seq: u64, reason: Reason },
}

fn link_at(links: &[Link], seq: u64) -> Option<&Link> {
    usize::try_from(seq).ok().and_then(|i| links.get(i))
}

fn min_opt(a: Option<u64>, b: u64) -> Option<u64> { Some(a.map_or(b, |a| a.min(b))) }

fn refused(r: Refusal) -> GrantCheck { GrantCheck::Refused(r) }

fn rejection(r: Rejected) -> Stop { Stop::Reject { seq: r.seq, reason: r.reason } }

/// §14 steps 1 to 8 for each entry, in order, and §15 for an unreadable one.
fn walk(xid: &[u8; 32], entries: &[RawSettled]) -> (Vec<Link>, Stop) {
    let mut links: Vec<Link> = Vec::with_capacity(entries.len());
    for (i, s) in entries.iter().enumerate() {
        let seq = u64::try_from(i).unwrap_or(u64::MAX);
        let keys = match s.keys() {
            Ok(k) => k,
            Err(reason) => return (links, Stop::Reject { seq, reason }),
        };
        let next = match links.last() {
            None => match check_founding(xid, &s.op, &keys) {
                Err(r) => Err(rejection(r)),
                Ok(a) => settled(xid, None, a, &s.receipt),
            },
            Some(prev) => match check_entry(xid, &prev.state, &prev.entry_hash, &s.op, &keys) {
                Err(r) => Err(rejection(r)),
                Ok(Checked::Applied(a)) => settled(xid, Some(&prev.state), a, &s.receipt),
                Ok(Checked::Unreadable(u)) => Err(unreadable(xid, &prev.state, &u, &s.receipt)),
            },
        };
        match next {
            Ok(link) => links.push(link),
            Err(stop) => return (links, stop),
        }
    }
    (links, Stop::End)
}

/// Step 8: the entry is effective when its receipt is a settlement record.
fn settled(
    xid: &[u8; 32],
    prior: Option<&State>,
    a: Applied,
    receipt: &Receipt,
) -> Result<Link, Stop> {
    match settle::settles(xid, prior, &a, receipt) {
        Ok(()) => Ok(Link::of(a)),
        Err(cause) => Err(Stop::Pending { seq: a.seq, cause, entry_hash: a.entry.entry_hash }),
    }
}

/// §15 check 4: a receipt by the witness of the policy before the entry, over
/// its sequence and entry hash. Its time is not read: the verifier does not
/// read `exp` of an unreadable entry.
fn established(xid: &[u8; 32], prior: &State, u: &UnreadableEntry, receipt: &Receipt) -> bool {
    receipt.by == By::Witness
        && settle::receipt_verifies(&prior.policy.witness, xid, u.seq, &u.entry.entry_hash, receipt)
}

/// An unreadable chain entry that passed §15 checks 1 to 3.
fn unreadable(xid: &[u8; 32], prior: &State, u: &UnreadableEntry, receipt: &Receipt) -> Stop {
    if established(xid, prior, u, receipt) {
        Stop::Unsupported { seq: u.seq, entry_hash: u.entry.entry_hash }
    } else {
        Stop::Reject { seq: u.seq, reason: Reason::UnreadableUnsettled }
    }
}

/// What one rival shows.
enum Rival {
    /// It fails a check, is the chain's own entry, or competes with no entry
    /// of the chain.
    Ignored,
    /// It verifies and settles a sequence the chain also settles.
    Conflict(StoredConflict),
    /// It is unreadable and established.
    Unsupported(u64),
    /// It verifies and settles the sequence where the chain is pending.
    SiblingSettled(u64),
}

/// The chain's entry at a rival's sequence.
enum At {
    Settled([u8; 32]),
    Pending([u8; 32]),
    Unsupported([u8; 32]),
}

/// §13: a rival is checked exactly as a chain entry, against the state at its
/// sequence's predecessor. Its sequence is found from its one parent.
fn rival(xid: &[u8; 32], links: &[Link], stop: &Stop, r: &RawSettled) -> Rival {
    let Ok(entry) = Entry::decode(&r.op) else { return Rival::Ignored };
    // A rival founding entry is another XID (§3); it cannot verify here.
    let Some(parent) = entry.parent else { return Rival::Ignored };
    let Some(p) = links.iter().position(|l| l.entry_hash == parent) else {
        return Rival::Ignored;
    };
    let (Some(prior), Some(j)) = (links.get(p), p.checked_add(1)) else { return Rival::Ignored };
    let seq = u64::try_from(j).unwrap_or(u64::MAX);
    let at = match (links.get(j), stop) {
        (Some(l), _) => At::Settled(l.entry_hash),
        (None, Stop::Pending { seq: s, entry_hash, .. }) if *s == seq => At::Pending(*entry_hash),
        (None, Stop::Unsupported { seq: s, entry_hash }) if *s == seq => {
            At::Unsupported(*entry_hash)
        }
        _ => return Rival::Ignored,
    };
    let own = match &at {
        At::Settled(h) | At::Pending(h) | At::Unsupported(h) => *h,
    };
    if entry.entry_hash == own {
        return Rival::Ignored;
    }
    let Ok(keys) = r.keys() else { return Rival::Ignored };
    match check_entry(xid, &prior.state, &prior.entry_hash, &r.op, &keys) {
        Err(_) => Rival::Ignored,
        Ok(Checked::Applied(a)) => {
            if settle::settles(xid, Some(&prior.state), &a, &r.receipt).is_err() {
                return Rival::Ignored;
            }
            match at {
                At::Settled(h) => Rival::Conflict(StoredConflict::new(seq, h, a.entry.entry_hash)),
                At::Pending(_) => Rival::SiblingSettled(seq),
                // An established unreadable entry at this sequence is not
                // made a conflict by a readable sibling (§17
                // `unreadable-rival`).
                At::Unsupported(_) => Rival::Ignored,
            }
        }
        Ok(Checked::Unreadable(u)) => {
            if established(xid, &prior.state, &u, &r.receipt) {
                Rival::Unsupported(seq)
            } else {
                Rival::Ignored
            }
        }
    }
}

/// A stored conflict or unsupported finding governs the verdict (§9.3, §15).
/// The lower sequence wins; at one sequence, unsupported.
fn governed(stored: &Stored, links: &[Link]) -> Option<(Verdict, Refusal)> {
    let unsupported = |seq: u64| {
        let prior = seq.checked_sub(1).and_then(|s| link_at(links, s));
        let r = Rejection {
            seq: Some(seq),
            reason: Reason::Unsupported,
            history: prior.map(|l| l.state.clone()),
            history_digest: prior.map(|l| l.digest),
        };
        (Verdict::Reject(r), Refusal::GroupUnsupported)
    };
    let conflict = |c: StoredConflict| {
        let prior = c.seq.checked_sub(1).and_then(|s| link_at(links, s));
        let v = Verdict::Conflict(Conflict {
            seq: c.seq,
            entries: c.entries,
            state: prior.map(|l| l.state.clone()),
            state_digest: prior.map(|l| l.digest),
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
fn rejected(input: &Input<'_>, stored: Stored, links: &[Link], r: Rejection) -> Outcome {
    if let Some((verdict, refusal)) = governed(&stored, links) {
        return Outcome { verdict, grant: input.grant.map(|_| refused(refusal)), stored };
    }
    Outcome {
        verdict: Verdict::Reject(r),
        grant: input.grant.map(|_| refused(Refusal::LogRejected)),
        stored,
    }
}

/// §10, for the head the bundle carries.
fn check_head(input: &Input<'_>, links: &[Link], h: &Head) -> Result<HeadView, Reason> {
    let link = link_at(links, h.seq).ok_or(Reason::HeadPastChain)?;
    if link.entry_hash != h.entry {
        return Err(Reason::HeadEntryMismatch);
    }
    let witness = link.state.policy.witness.v1().map_err(|_| Reason::HeadSignature)?;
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
        current: usize::try_from(h.seq).ok() == last,
    })
}

/// §11, on an accepted log whose last entry is `last`.
///
/// Order: the body's shape, its `group`, a head over the last entry, the
/// digest standing in the state at that head, the window, the head's age.
fn grant_check(input: &Input<'_>, body: &[u8], last: &Link, head: Option<HeadView>) -> GrantCheck {
    match live(input, body, last, head) {
        Ok(digest) => GrantCheck::Live { digest },
        Err(r) => GrantCheck::Refused(r),
    }
}

fn live(
    input: &Input<'_>,
    body: &[u8],
    last: &Link,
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
    if !last.state.grants.contains(&digest) {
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
