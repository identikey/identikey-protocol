//! # identikey-group
//!
//! Reference verifier for `docs/standards/identikey-group-v1.md`: a group is
//! an XID whose controller is a policy, and its log is a chain of
//! `identikey-log` ops co-signed by its members.
//!
//! [`verify()`] is the verifier of §14: one pure function from the group XID, a
//! bundle, the stored record, the time, and optionally a nonce and a grant
//! body, to a verdict and the record to store. The modules below are its
//! parts, and are public so a caller can check one piece on its own.
//!
//! - [`key`]: the `Key` type (§2.2) and the Ed25519 profile (§2.1).
//! - [`entry`]: the entry bytes, `entry_hash`, `sign_digest`, the XID, and the
//!   signed entry (§3, §4), read with `dcbor` alone.
//! - [`body`]: bodies and their shape rules (§5).
//! - [`state`]: `State` and its digest (§5.1).
//! - [`check`]: one entry against the state at its predecessor (§14 steps 1
//!   to 7, §15 checks 1 to 3, the proposal check of §12), and replay (§6).
//! - [`settle`]: receipts, exit receipts, and settlement records (§9).
//! - [`head`]: the head transcript and its time rules (§10).
//! - [`grant`]: grant bodies, their digest, and why a grant is refused (§11).
//! - [`bundle`]: `Settled` and `LogBundle` (§13).
//! - [`stored`]: the record a verifier keeps per XID, and its bytes (§14).
//! - [`verify`](mod@verify): the verifier (§14, §15).
//! - [`build`]: builders for entries of each kind, co-signing, receipts,
//!   exit receipts, heads, grant bodies, and bundles.
//!
//! The proposal check of §12 is [`check_entry`]: an unsettled proposal is its
//! signed entry and its keys, checked against the state at the head (the
//! state and entry hash of an [`Accepted`] verdict). `Ok` means approved and
//! never settled.
//!
//! The verifier reads nothing but its arguments: no I/O, no clock, no global
//! state, no randomness. No input reaches a panic.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic
    )
)]

pub mod body;
pub mod build;
pub mod bundle;
mod cbor;
pub mod check;
pub mod entry;
pub mod grant;
pub mod head;
pub mod key;
mod quorum;
pub mod reason;
pub mod settle;
pub mod state;
pub mod stored;
pub mod verify;

#[cfg(feature = "scenarios")]
pub mod scenarios;
#[cfg(feature = "scenarios")]
pub mod vectors;

pub use body::{
    FoundBody, GrantBody, Mech, Member, Policy, PolicyBody, RosterBody, Rule, Rules, Threshold,
};
pub use bundle::{Bundle, Settled};
pub use check::{
    check_entry, check_founding, replay, why_unreadable, Applied, Checked, Presented, Replay,
    UnreadableEntry,
};
pub use entry::{Entry, Kind};
pub use grant::{Grant, GrantCheck, Refusal};
pub use head::Head;
pub use key::Key;
pub use quorum::MAX_RULE_NEED;
pub use reason::{Reason, Rejected, Unreadable};
pub use settle::{By, Receipt, SettleFault};
pub use state::State;
pub use stored::{Stored, StoredConflict, StoredError, StoredHead, StoredTip};
pub use verify::{
    verify, Accepted, Conflict, HeadView, Input, Outcome, Pending, Rejection, Verdict,
};
