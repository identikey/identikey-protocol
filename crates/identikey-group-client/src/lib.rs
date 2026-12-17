//! # identikey-group-client
//!
//! A client of `docs/standards/identikey-group-service-v1.md`: it reads a
//! governed group from a registrar with the verifier's stored record, asks
//! the witness for a head that answers its own nonce, catches a registrar up,
//! builds and signs proposals, settles them, founds a group, leaves a witness
//! by the exit path, and runs the independence test of the profile's section
//! 10.4.
//!
//! Every check, encoding, and signature is `identikey-group`'s. A server is
//! trusted for nothing the verifier checks.
//!
//! - [`wire`]: the profile's shapes, and reading `Settled`, heads, bundles.
//! - [`transport`]: a [`transport::Transport`] trait and blocking HTTP.
//! - [`service`]: one function per route.
//! - [`store`]: the per-group record, the kept bundle, and the key sets.
//! - [`model`]: reading bodies and the state after an entry.
//! - [`independence`]: the independence test.
//! - [`flow`]: profile section 8.
//! - `memory` (feature `memory-server`): an in-memory registrar and witness
//!   for tests.

#![forbid(unsafe_code)]

pub mod flow;
pub mod independence;
pub mod model;
pub mod service;
pub mod store;
pub mod transport;
pub mod wire;

#[cfg(feature = "memory-server")]
pub mod memory;
