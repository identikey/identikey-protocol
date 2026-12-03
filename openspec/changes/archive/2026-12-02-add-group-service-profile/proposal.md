# add-group-service-profile

> **ACTIVE BUILD**

**Rigor:** architecture

Activated 2026-12-02 under the orchestrate grant recorded on bead
`identikey-core-rd3` in identikey-core ("run this whole intention",
GRANT note of 2026-12-02), for node `identikey-core-rd3.1`. The grant
covers writing this profile. It does not cover a change to
`identikey-group-v1.md`, a server, or a CLI. An advise accept by the
reader of record, `astra-arch-review`, is required before the standard
is written into `docs/standards/` (see `tasks.md`).

**Preparation, 2026-12-02.** Inputs read: the root bead and node bead
(DECISION 1, DECISION 2, FACT 1 to 3), `docs/standards/identikey-group-v1.md`
at `d2200c3` (§4, §8.5, §8.6, §9 to §9.4, §10, §11 to §15, §18),
`docs/member-held-authority.md` (notes for step 2),
`crates/identikey-group` (`check.rs`, `build.rs`, `verify.rs`). No
upstream node. Outcome: new contract, written here. Authority: the
grant above, inside its goal and non-goals.

## Why

`identikey-group-v1` says what a verifier accepts and puts everything
around it out of scope: a registrar, HTTP routes, a CLI, and an
approval ceremony (§18). Four pieces of work now need that
surrounding: a registrar and a witness in identikey-core, `ikey group`
in this repository, and a managed approval ceremony. They are built by
different hands in two repositories. Without one text for the routes,
the payloads, the errors, and the witness's operating rules, each
would guess, and the witness is a trust boundary: a witness that signs
before it records, or signs twice at a sequence, freezes a group for
good (§9.3).

## What

- ADD `docs/standards/identikey-group-service-v1.md`: how a client
  talks to a group's registrar and witness over HTTP. Routes, bodies,
  identifiers in URLs, the error model, what happens when a request is
  repeated or races another, the registrar's duties, the witness's
  operating rules, who may call what, what an operator says about the
  keys it holds, and the independence test.
- ADD a row for it in `docs/standards/README.md`.
- The profile carries the payloads of `identikey-group-v1` (§12, §13)
  and changes no rule of it.

Capability: `identikey-group` (one requirement added). This
repository keeps a standard as the living spec, so a fold writes no
`openspec/specs/` copy (`docs/LEARNINGS.md`, 2026-09-01).

The draft the reader reviews is `draft/identikey-group-service-v1.md`
in this change. After the accept it is the file under
`docs/standards/`, and the draft copy is removed.

## Impact

- Capabilities: MODIFIED `identikey-group` (one requirement added).
- ADRs: none in this repository. The reasoning is in `design.md`.
- No code. `identikey-group-v1.md`, the crates, the vectors, and
  `ikey/` are not edited.

## User journey & surfaces

No new UI because this change is a standard. The surfaces it feeds
are the `ikey group` commands (`add-ikey-group`), the registrar and
the witness in identikey-core (`add-group-registrar`,
`add-group-witness`), and the hosted approval screen
(`add-managed-group-approval`). Each is its own change and builds from
this text.

## Out of scope

- A server and a CLI. Nodes `identikey-core-rd3.2` to `rd3.5`.
- The managed approval ceremony. `identikey-core-rd3.5`.
- Any change to `identikey-group-v1.md`. A need for one found while
  writing is a decision for the orchestrator, not an edit here.
- Filled vector files for the profile. The standard names its
  conformance cases; the servers' and the client's test suites carry
  them (`design.md`, "Vectors").
- A pointer from `identikey-group-v1.md` §18 to the new standard. That
  file is outside this node's write set.
- The anchor, quorum exit, halt and recover, secrets, private logs.
