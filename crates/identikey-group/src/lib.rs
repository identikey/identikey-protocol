//! # identikey-group
//!
//! Reference verifier for `docs/standards/identikey-group-v1.md`: a group is
//! an XID whose controller is a policy, and its log is a chain of
//! `identikey-log` ops co-signed by its members.
//!
//! This is stage 1 of `openspec/changes/add-group-verifier`: everything that
//! needs no settlement record and no clock.
//!
//! - [`key`]: the `Key` type (§2.2) and the Ed25519 profile (§2.1).
//! - [`entry`]: the entry bytes, `entry_hash`, `sign_digest`, the XID, and the
//!   signed entry (§3, §4), read with `dcbor` alone.
//! - [`body`]: bodies and their shape rules (§5).
//! - [`state`]: `State` and its digest (§5.1).
//! - [`check`]: one entry against the state at its predecessor (§14 steps 1
//!   to 7, §15 checks 1 to 3, the proposal check of §12), and replay (§6).
//! - [`build`]: builders for entries of each kind, and co-signing.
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
mod cbor;
pub mod check;
pub mod entry;
pub mod key;
mod quorum;
pub mod reason;
pub mod state;

#[cfg(feature = "scenarios")]
pub mod scenarios;

pub use body::{
    FoundBody, GrantBody, Mech, Member, Policy, PolicyBody, RosterBody, Rule, Rules, Threshold,
};
pub use check::{
    check_entry, check_founding, replay, Applied, Checked, Presented, Replay, UnreadableEntry,
};
pub use entry::{Entry, Kind};
pub use key::Key;
pub use quorum::MAX_RULE_NEED;
pub use reason::{Reason, Rejected, Unreadable};
pub use state::State;
