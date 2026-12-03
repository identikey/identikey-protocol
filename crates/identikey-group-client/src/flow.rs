//! What a client does (profile section 8): read a group with the stored
//! record, propose and sign, settle, found, leave a witness, and catch up a
//! registrar that is behind.
//!
//! Every check is the `identikey-group` crate's. A server's word is used
//! only to decide what to fetch.

use identikey_group::{
    Applied, Checked, FoundBody, GrantBody, Input, Key, Kind, Member, Outcome, Policy, PolicyBody,
    Reason, RosterBody, Settled, State, Verdict,
    build::{self, Content, Signer},
    check_entry, check_founding,
    entry::{self, Entry},
    settle::{self, By, Receipt},
    verify,
};
use rand_core::{OsRng, RngCore};

use crate::{
    independence::{self, Report},
    model::{self, Body},
    service::{CallError, Registrar, Witness},
    store::{Home, StoreError},
    transport::Transport,
    wire::{self, Proposal, ProposalView, Signature, Status},
};

/// The cap on a bundle given to the verifier: the most a transport reads.
pub const BUNDLE_CAP: u64 = crate::transport::MAX_RESPONSE;

#[derive(Debug, thiserror::Error)]
pub enum FlowError {
    #[error(transparent)]
    Call(#[from] CallError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Wire(#[from] wire::WireError),
    #[error(transparent)]
    Unread(#[from] model::Unread),
    /// The entry fails a check that more signatures do not cure.
    #[error("entry-rejected: {}", .0.name())]
    Rejected(Reason),
    /// The client refuses to go on, and says why.
    #[error("{0}")]
    Refused(String),
}

pub type Result<T> = std::result::Result<T, FlowError>;

fn refuse<T>(why: impl Into<String>) -> Result<T> {
    Err(FlowError::Refused(why.into()))
}

/// The system clock, Unix seconds.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The state at the end of a chain the client has verified with the verdict
/// accept and no settled rival past its end (profile 8.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Current {
    pub seq: u64,
    pub entry_hash: [u8; 32],
    pub state: State,
    /// Whether the verdict carried a current head that answered our nonce.
    pub fresh: bool,
}

/// What a read gave.
#[derive(Clone, Debug)]
pub struct Read {
    pub outcome: Outcome,
    /// The bundle as verified, head included.
    pub bundle: Vec<u8>,
    /// Things the person should know: catch-up, a refused tip, a repair.
    pub notes: Vec<String>,
    /// The first verdict was `tip-rollback`: the source lacked the stored
    /// tip, and the client refused it.
    pub tip_refused: bool,
}

impl Read {
    /// The verified end of the chain, or why there is none to build on.
    pub fn current(&self) -> Result<Current> {
        match &self.outcome.verdict {
            Verdict::Accept(a) => {
                if self
                    .outcome
                    .stored
                    .tip
                    .is_some_and(|t| t.entry_hash != a.entry_hash)
                {
                    return refuse(
                        "a settled entry extends the chain this source serves: read the group from a source that has it",
                    );
                }
                Ok(Current {
                    seq: a.seq,
                    entry_hash: a.entry_hash,
                    state: a.state.clone(),
                    fresh: a.head.is_some_and(|h| h.current),
                })
            }
            v => refuse(format!(
                "the verdict is {}, not accept: nothing can be built on it",
                verdict_text(v)
            )),
        }
    }
}

/// A verdict in one phrase.
pub fn verdict_text(v: &Verdict) -> String {
    match v {
        Verdict::Accept(a) => format!("accept at {}", a.seq),
        Verdict::Pending(p) => format!("pending at {} ({})", p.seq, p.cause.name()),
        Verdict::Conflict(c) => format!("conflict at {}", c.seq),
        Verdict::Reject(r) => match r.seq {
            Some(s) => format!("reject ({}) at {s}", r.reason.name()),
            None => format!("reject ({})", r.reason.name()),
        },
    }
}

/// Where the entry came from when it is checked against a state.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Check {
    /// Passes steps 1 to 7 of §14.
    Approved(Applied),
    /// Fails only for want of signatures (profile section 3).
    Open(Reason),
}

/// A proposal, decoded and checked, and what it does.
#[derive(Clone, Debug)]
pub struct Inspected {
    pub proposal: Proposal,
    pub entry: Entry,
    pub body: Body,
    pub prior: Option<State>,
    pub next: State,
    pub check: Check,
    pub changes: Vec<String>,
}

impl Inspected {
    pub fn kind(&self) -> Kind {
        self.entry.known_kind().unwrap_or(Kind::Found)
    }

    pub fn seq(&self) -> u64 {
        self.prior.as_ref().map_or(0, |p| p.seq + 1)
    }

    pub fn approved(&self) -> Option<&Applied> {
        match &self.check {
            Check::Approved(a) => Some(a),
            Check::Open(_) => None,
        }
    }

    /// Whether the person should see the independence test before signing.
    pub fn touches_independence(&self) -> bool {
        self.prior
            .as_ref()
            .is_none_or(|p| model::touches_independence(p, &self.next))
    }

    /// The keys that have signed, in wire order.
    pub fn signers(&self) -> &[Key] {
        &self.proposal.keys
    }
}

fn is_open(r: Reason) -> bool {
    matches!(
        r,
        Reason::RuleNotMet
            | Reason::GuardNotMet
            | Reason::AcceptanceMemberUnsigned
            | Reason::AcceptanceKeyUnsigned
    )
}

/// Check a proposal against the state before it (profile section 3), with
/// the crate's check.
pub fn check(xid: &[u8; 32], prior: Option<&Current>, p: &Proposal) -> Result<Check> {
    let r = match prior {
        None => check_founding(xid, &p.op, &p.keys).map(Check::Approved),
        Some(c) => match check_entry(xid, &c.state, &c.entry_hash, &p.op, &p.keys) {
            Ok(Checked::Applied(a)) => Ok(Check::Approved(a)),
            Ok(Checked::Unreadable(u)) => {
                return refuse(format!("unreadable: {}", u.reason.name()));
            }
            Err(e) => Err(e),
        },
    };
    match r {
        Ok(c) => Ok(c),
        Err(e) if is_open(e.reason) => Ok(Check::Open(e.reason)),
        Err(e) => Err(FlowError::Rejected(e.reason)),
    }
}

/// Decode and check a proposal before anyone signs it (profile 8.3).
///
/// `named` is the entry hash a registrar served it under: a proposal whose
/// `op` is not that entry is refused. The entry's parent must be the tip of
/// the log the client has verified, and the client computes everything it
/// signs from the decoded entry.
pub fn inspect(
    xid: &[u8; 32],
    prior: Option<&Current>,
    p: &Proposal,
    named: Option<[u8; 32]>,
) -> Result<Inspected> {
    let entry = Entry::decode(&p.op).map_err(FlowError::Rejected)?;
    if let Some(n) = named
        && n != entry.entry_hash
    {
        return refuse("the proposal's op is not the entry it is served as; not signing");
    }
    match (prior, entry.parent) {
        (None, None) => {
            if entry::xid(&entry.entry_bytes) != *xid {
                return refuse("this founding entry is not the group named");
            }
        }
        (Some(c), Some(parent)) if parent == c.entry_hash => {}
        (Some(_), Some(_)) => {
            return refuse(
                "the entry's parent is not the tip you have verified: read the group again",
            );
        }
        (None, Some(_)) => return refuse("the group has no verified tip yet: read it first"),
        (Some(_), None) => return refuse("a founding entry for a group that already has a chain"),
    }
    let check = check(xid, prior, p)?;
    let body = model::read_body(&entry)?;
    let next = match &check {
        Check::Approved(a) => a.state.clone(),
        Check::Open(_) => {
            model::next_state(prior.map(|c| &c.state), &body).ok_or(model::Unread("body"))?
        }
    };
    let changes = model::changes(prior.map(|c| &c.state), &next, &body);
    Ok(Inspected {
        proposal: p.clone(),
        entry,
        body,
        prior: prior.map(|c| c.state.clone()),
        next,
        check,
        changes,
    })
}

/// Add a signature to a proposal, keeping signatures and keys in wire order
/// (§4.3). A signature already there is not added again.
pub fn merge(p: &Proposal, sig: [u8; 64], key: Key) -> Result<Proposal> {
    let entry = Entry::decode(&p.op).map_err(FlowError::Rejected)?;
    if entry.signatures.len() != p.keys.len() {
        return refuse("the proposal has a key count that is not its signature count");
    }
    let mut pairs: Vec<([u8; 64], Key)> = entry
        .signatures
        .iter()
        .copied()
        .zip(p.keys.iter().cloned())
        .collect();
    if !pairs.iter().any(|(s, _)| *s == sig) {
        pairs.push((sig, key));
    }
    pairs.sort_by_key(|(s, _)| entry::assertion_digest(s));
    let sigs: Vec<[u8; 64]> = pairs.iter().map(|(s, _)| *s).collect();
    Ok(Proposal {
        op: entry::signed_entry_bytes(&entry.entry_bytes, &sigs),
        keys: pairs.into_iter().map(|(_, k)| k).collect(),
    })
}

/// The signature `signer` makes on an entry: over `sign_digest` computed
/// from the entry itself, never a digest a server gave.
pub fn signature(entry: &Entry, signer: &Signer) -> Signature {
    Signature {
        key: signer.key(),
        sig: signer.sign(&entry.sign_digest),
    }
}

/// A change to propose on the current state.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum Change {
    Roster {
        set: Vec<Member>,
        drop: Vec<[u8; 32]>,
    },
    Policy {
        policy: Policy,
        keep: Vec<[u8; 32]>,
    },
    Delegate([u8; 32]),
    Revoke([u8; 32]),
}

fn hlc() -> (u64, u64) {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    (ms, 0)
}

fn sign_content(content: Content, signers: &[&Signer]) -> Proposal {
    let signed = build::SignedEntry::new(content).sign_all(signers.iter().copied());
    Proposal {
        op: signed.to_bytes(),
        keys: signed.keys(),
    }
}

/// Build an entry after the founding one on `current`, proposed by `actor`
/// and signed by `signers`.
pub fn build(
    xid: &[u8; 32],
    current: &Current,
    change: &Change,
    exp: u64,
    actor: [u8; 32],
    signers: &[&Signer],
) -> Proposal {
    let seq = current.seq + 1;
    let parent = current.entry_hash;
    let content = match change {
        Change::Roster { set, drop } => {
            let next = model::roster_state(&current.state, set, drop);
            let body = RosterBody {
                group: *xid,
                seq,
                exp,
                set: (!set.is_empty()).then(|| {
                    let mut s = set.clone();
                    s.sort_by_key(|m| m.xid);
                    s
                }),
                drop: (!drop.is_empty()).then(|| {
                    let mut d = drop.clone();
                    d.sort_unstable();
                    d
                }),
                state: next.digest(),
            };
            build::roster(&body, actor, parent, hlc())
        }
        Change::Policy { policy, keep } => {
            let next = model::policy_state(&current.state, policy, keep);
            let body = PolicyBody {
                group: *xid,
                seq,
                exp,
                policy: policy.clone(),
                keep: (!keep.is_empty()).then(|| next.grants.clone()),
                state: next.digest(),
            };
            build::policy(&body, actor, parent, hlc())
        }
        Change::Delegate(g) | Change::Revoke(g) => {
            let add = matches!(change, Change::Delegate(_));
            let next = model::grant_state(&current.state, *g, add);
            let body = GrantBody {
                group: *xid,
                seq,
                exp,
                grant: *g,
                state: next.digest(),
            };
            if add {
                build::delegate(&body, actor, parent, hlc())
            } else {
                build::revoke(&body, actor, parent, hlc())
            }
        }
    };
    sign_content(content, signers)
}

/// Build a founding entry. Returns the group's XID and the proposal.
pub fn found(
    roster: Vec<Member>,
    policy: Policy,
    actor: [u8; 32],
    signers: &[&Signer],
) -> ([u8; 32], Proposal) {
    let mut roster = roster;
    roster.sort_by_key(|m| m.xid);
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let state = model::found_state(&roster, &policy).digest();
    let content = build::found(
        &FoundBody {
            v: 1,
            salt,
            roster,
            policy,
            state,
        },
        actor,
        hlc(),
    );
    let xid = content.xid();
    (xid, sign_content(content, signers))
}

/// Check that a `Settled` is a settlement record for an entry (§9).
pub fn check_settled(xid: &[u8; 32], prior: Option<&Current>, s: &Settled) -> Result<Applied> {
    let p = Proposal {
        op: s.op.clone(),
        keys: s.keys.clone(),
    };
    let applied = match check(xid, prior, &p)? {
        Check::Approved(a) => a,
        Check::Open(r) => {
            return refuse(format!("the settled entry is not approved ({})", r.name()));
        }
    };
    let receipt = Receipt {
        by: s.by,
        time: s.time,
        sig: s.receipt,
    };
    settle::settles(xid, prior.map(|c| &c.state), &applied, &receipt)
        .map_err(|f| FlowError::Refused(format!("not a settlement record: {}", f.name())))?;
    Ok(applied)
}

/// A client of one group's registrar and witness, with its home.
pub struct Client<'a> {
    pub home: Home,
    pub transport: &'a dyn Transport,
    pub registrar: Option<String>,
    pub witness: Option<String>,
    /// The operator id for the key sets; `None` means the witness key of the
    /// state in question, in base58.
    pub operator: Option<String>,
}

/// How to read.
#[derive(Clone, Debug, Default)]
pub struct ReadOpts {
    /// Verify these bundle bytes instead of fetching from the registrar.
    pub bundle: Option<Vec<u8>>,
    /// Ask the witness for a head with a fresh nonce (profile 8.2).
    pub fresh: bool,
    /// On `tip-rollback`, deliver the kept entries to the registrar and read
    /// again once (profile 8.6).
    pub repair: bool,
}

impl<'a> Client<'a> {
    pub fn registrar(&self) -> Option<Registrar<'a>> {
        self.registrar.clone().map(|base| Registrar {
            base,
            transport: self.transport,
        })
    }

    pub fn witness(&self) -> Option<Witness<'a>> {
        self.witness.clone().map(|base| Witness {
            base,
            transport: self.transport,
        })
    }

    fn need_registrar(&self) -> Result<Registrar<'a>> {
        self.registrar().ok_or_else(|| {
            FlowError::Refused("no registrar: give --registrar, or use files".into())
        })
    }

    fn need_witness(&self) -> Result<Witness<'a>> {
        self.witness()
            .ok_or_else(|| FlowError::Refused("no witness: give --witness".into()))
    }

    /// The operator id whose key sets apply to a state.
    pub fn operator_of(&self, state: &State) -> String {
        self.operator
            .clone()
            .unwrap_or_else(|| wire::key_b58(&state.policy.witness))
    }

    /// Read a group (profile 8.2), keeping the record.
    pub fn read(&self, xid: &[u8; 32], opts: &ReadOpts) -> Result<Read> {
        let mut read = self.read_once(xid, opts)?;
        let rolled =
            matches!(&read.outcome.verdict, Verdict::Reject(r) if r.reason == Reason::TipRollback);
        if rolled {
            read.tip_refused = true;
            read.notes.push(
                "the log lacks your stored tip (tip-rollback): refused, and your record is kept"
                    .into(),
            );
            if opts.repair
                && opts.bundle.is_none()
                && let (Some(reg), Some(kept)) = (self.registrar(), self.home.bundle(xid)?)
            {
                let (entries, _) = wire::bundle_members(&kept)?;
                let mut added = 0;
                for e in &entries {
                    match reg.deliver(xid, e) {
                        Ok(p) if p.placed == wire::PlacedAs::Chain => added += 1,
                        Ok(_) => {}
                        Err(e) => {
                            read.notes
                                .push(format!("delivering your kept entries stopped: {e}"));
                            break;
                        }
                    }
                }
                read.notes.push(format!(
                    "delivered the {} entries you kept; {added} extended the registrar's chain",
                    entries.len()
                ));
                let again = self.read_once(
                    xid,
                    &ReadOpts {
                        repair: false,
                        ..opts.clone()
                    },
                )?;
                read.notes.extend(again.notes);
                read.outcome = again.outcome;
                read.bundle = again.bundle;
            }
        }
        Ok(read)
    }

    fn fetch(&self, xid: &[u8; 32], opts: &ReadOpts) -> Result<Vec<u8>> {
        match &opts.bundle {
            Some(b) => Ok(b.clone()),
            None => Ok(self.need_registrar()?.log(xid)?),
        }
    }

    fn read_once(&self, xid: &[u8; 32], opts: &ReadOpts) -> Result<Read> {
        let stored = self.home.record(xid)?;
        let mut notes = Vec::new();
        let mut bundle = self.fetch(xid, opts)?;
        let mut nonce = None;
        let mut verified = bundle.clone();
        let mut outcome = None;
        if opts.fresh
            && let Some(w) = self.witness()
        {
            for round in 0..4 {
                let mut n = [0u8; 32];
                OsRng.fill_bytes(&mut n);
                let head = match w.head(xid, Some(n)) {
                    Ok(h) => h,
                    Err(e) => {
                        notes.push(format!("no fresh head from the witness: {e}"));
                        break;
                    }
                };
                let with = wire::with_head(&bundle, &head)?;
                let out = verify(&Input {
                    xid: *xid,
                    bundle: &with,
                    stored: stored.as_ref(),
                    now: now(),
                    nonce: Some(n),
                    grant: None,
                    cap: Some(BUNDLE_CAP),
                });
                let past =
                    matches!(&out.verdict, Verdict::Reject(r) if r.reason == Reason::HeadPastChain);
                if past && round < 3 && opts.bundle.is_none() {
                    let reg = self.need_registrar()?;
                    let r = wire::bundle_last_seq(&bundle)?;
                    for s in r + 1..=head.seq {
                        let e = w.entry(xid, s)?;
                        reg.deliver(xid, &e)?;
                    }
                    notes.push(format!(
                        "the witness was ahead of the registrar: relayed sequences {} to {}",
                        r + 1,
                        head.seq
                    ));
                    bundle = self.fetch(xid, opts)?;
                    continue;
                }
                nonce = Some(n);
                verified = with;
                outcome = Some(out);
                break;
            }
        }
        let outcome = match outcome {
            Some(o) => o,
            None => verify(&Input {
                xid: *xid,
                bundle: &verified,
                stored: stored.as_ref(),
                now: now(),
                nonce,
                grant: None,
                cap: Some(BUNDLE_CAP),
            }),
        };
        // The record first, before anything acts on the verdict (§14).
        self.home.put_record(xid, &outcome.stored)?;
        let tip_moved = outcome.stored.tip != stored.and_then(|s| s.tip);
        let keepable = matches!(outcome.verdict, Verdict::Accept(_) | Verdict::Pending(_));
        if tip_moved || (keepable && self.home.bundle(xid)?.is_none()) {
            self.home.put_bundle(
                xid,
                &wire::without_head(&verified).unwrap_or(verified.clone()),
            )?;
        }
        Ok(Read {
            outcome,
            bundle: verified,
            notes,
            tip_refused: false,
        })
    }

    /// Start a newcomer's record from a tip the person trusts (§9.2).
    pub fn trust_tip(&self, xid: &[u8; 32], seq: u64, entry_hash: [u8; 32]) -> Result<()> {
        if self.home.record(xid)?.is_some() {
            return refuse(
                "a record is already kept for this group; a trusted tip starts a newcomer only",
            );
        }
        let s = identikey_group::Stored {
            tip: Some(identikey_group::StoredTip { seq, entry_hash }),
            ..Default::default()
        };
        Ok(self.home.put_record(xid, &s)?)
    }

    /// Ask the witness which of a state's keys its operator holds, and add
    /// them to `H` (profile 10.2, 10.4). Never removes one.
    pub fn custody(&self, state: &State) -> Result<usize> {
        let w = self.need_witness()?;
        let keys = independence::custody_keys(state);
        let answer = w.custody(&keys)?;
        let asked: Vec<&Key> = answer.held.iter().filter(|k| keys.contains(k)).collect();
        let op = self.operator_of(state);
        let mut sets = self.home.key_sets(&op)?;
        let added = sets.add_held(asked);
        self.home.put_key_sets(&op, &sets)?;
        Ok(added)
    }

    /// The independence test on a state, asking custody first when a witness
    /// is known and `ask` is set. A failed ask leaves `H` as kept.
    pub fn independence(
        &self,
        state: &State,
        ask: bool,
        notes: &mut Vec<String>,
    ) -> Result<Report> {
        if ask
            && self.witness.is_some()
            && let Err(e) = self.custody(state)
        {
            notes.push(format!(
                "the witness could not be asked about custody ({e}); using the keys you keep"
            ));
        }
        let sets = self.home.key_sets(&self.operator_of(state))?;
        Ok(independence::test(state, &sets))
    }

    /// Submit a proposal (profile 5.5).
    pub fn submit(&self, xid: &[u8; 32], p: &Proposal) -> Result<ProposalView> {
        Ok(self.need_registrar()?.submit(xid, p)?)
    }

    /// A proposal from the registrar, by entry hash.
    pub fn fetch_proposal(&self, xid: &[u8; 32], entry: &[u8; 32]) -> Result<ProposalView> {
        Ok(self.need_registrar()?.proposal(xid, entry)?)
    }

    /// Post a signature (profile 5.7).
    pub fn post_signature(
        &self,
        xid: &[u8; 32],
        entry: &[u8; 32],
        s: &Signature,
    ) -> Result<ProposalView> {
        Ok(self.need_registrar()?.sign(xid, entry, s)?)
    }

    /// Have the witness settle an approved proposal, check the answer, and
    /// deliver it to the registrar (profile 8.4).
    pub fn settle(
        &self,
        xid: &[u8; 32],
        prior: Option<&Current>,
        p: &Proposal,
        notes: &mut Vec<String>,
    ) -> Result<Settled> {
        match check(xid, prior, p)? {
            Check::Approved(_) => {}
            Check::Open(r) => return refuse(format!("not approved yet ({})", r.name())),
        }
        let w = self.need_witness()?;
        let settled = match w.settle(xid, p) {
            Ok(s) => s,
            Err(CallError::Refused(st, e)) if e.error == "sequence-settled" => {
                if let (Some(seq), Some(reg)) = (e.seq, self.registrar())
                    && let Ok(other) = w.entry(xid, seq)
                {
                    let _ = reg.deliver(xid, &other);
                    notes.push(format!(
                        "the witness settled another entry at {seq}; relayed it to the registrar"
                    ));
                }
                return Err(CallError::Refused(st, e).into());
            }
            Err(e) => return Err(e.into()),
        };
        let applied = check_settled(xid, prior, &settled)?;
        let want = Entry::decode(&p.op)
            .map_err(FlowError::Rejected)?
            .entry_hash;
        if applied.entry.entry_hash != want {
            return refuse("the witness answered with another entry");
        }
        if let Some(reg) = self.registrar() {
            let placed = reg.deliver(xid, &settled)?;
            notes.push(format!(
                "delivered to the registrar: {}",
                placed.placed.as_str()
            ));
        }
        Ok(settled)
    }

    /// Deliver a settled entry to the registrar and the witness that are
    /// configured (profile 5.8, 6.7).
    pub fn deliver(&self, xid: &[u8; 32], s: &Settled, notes: &mut Vec<String>) -> Result<()> {
        let mut any = false;
        if let Some(reg) = self.registrar() {
            let p = reg.deliver(xid, s)?;
            notes.push(format!("registrar: {}", p.placed.as_str()));
            any = true;
        }
        if let Some(w) = self.witness() {
            match w.deliver(xid, s) {
                Ok(p) => notes.push(format!("witness: {}", p.placed.as_str())),
                Err(e) => notes.push(format!("witness: {e}")),
            }
            any = true;
        }
        if !any {
            return refuse("no registrar and no witness to deliver to");
        }
        Ok(())
    }

    /// Approved proposals at the tip other than `except` (profile 5.6
    /// advice, §9.4).
    pub fn other_approved(&self, xid: &[u8; 32], except: &[u8; 32]) -> Result<Vec<ProposalView>> {
        let Some(reg) = self.registrar() else {
            return Ok(Vec::new());
        };
        Ok(reg
            .proposals(xid)?
            .proposals
            .into_iter()
            .filter(|v| v.status == Status::Approved && v.entry != *except)
            .collect())
    }
}

/// Sign the exit receipt (§9.4) for an approved witness-only replacement,
/// at `time` by the person's clock.
pub fn exit_settled(
    xid: &[u8; 32],
    current: &Current,
    p: &Proposal,
    exit: &Signer,
    time: u64,
) -> Result<Settled> {
    let applied = match check(xid, Some(current), p)? {
        Check::Approved(a) => a,
        Check::Open(r) => {
            return refuse(format!(
                "the replacement is not approved yet ({})",
                r.name()
            ));
        }
    };
    if applied.kind != Kind::Policy
        || !settle::witness_only_replacement(&current.state, &applied.state)
    {
        return refuse(
            "an exit settles only a policy entry that replaces the witness and changes nothing else",
        );
    }
    match &current.state.policy.exit {
        None => return refuse("the policy has no exit key"),
        Some(k) if *k != exit.key() => return refuse("that key is not the group's exit key"),
        Some(_) => {}
    }
    if applied.exp.is_some_and(|e| time > e) {
        return refuse("the replacement has expired");
    }
    let receipt = build::receipt(exit, By::Exit, xid, applied.seq, applied.entry_hash(), time);
    let s = Settled {
        op: p.op.clone(),
        keys: p.keys.clone(),
        by: By::Exit,
        time,
        receipt,
    };
    check_settled(xid, Some(current), &s)?;
    Ok(s)
}
