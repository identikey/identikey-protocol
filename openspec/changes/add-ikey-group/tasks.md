# Tasks

- [ ] Crate `crates/identikey-group-client`: wire shapes, transport, service calls, store, model, flows, independence test. Licences pass `cargo deny check licenses`.
- [ ] In-memory registrar and witness behind `memory-server`, over loopback HTTP and in-process.
- [ ] `ikey group` commands: `found`, `show`, `verify`, `propose roster|policy|grant|revoke`, `approve`, `submit`, `settle`, `add-key`, `exit`, `deliver`, `independence`, `keys`, with `--json`, and file modes.
- [ ] Client tests for the profile's client cases: `client-verifies`, `client-nonce-head`, `client-head-past-chain`, `client-signs-own-digest`, `client-tip-rollback`, and the seven `independence-*` cases.
- [ ] `model` tests: every kind of entry built through `model` is approved by the crate's check, and a body re-encodes to its own bytes.
- [ ] `cargo test -p ikey`: found, propose, approve, add-key, and exit against the in-process server; verify refuses a log that lacks the stored tip; the independence test reports `dependent` when the operator holds a key the rule needs.
- [ ] `cargo clippy` clean for the new crate and `ikey`; formatting of the files this change writes only.

Out of scope, not owed here:

- Everything under "Out of scope" in `proposal.md`.
- A public `next_state` and body readers in `identikey-group` (reported to the orchestrator; it would remove `model`).
