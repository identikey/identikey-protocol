# add-ikey-group

> **ACTIVE BUILD**

**Rigor:** change

Activated 2026-12-02 under the orchestrate grant recorded on bead
`identikey-core-rd3` in identikey-core ("run this whole intention",
GRANT note of 2026-12-02), for node `identikey-core-rd3.4`. The grant
covers a client of the service profile in this repository: the `ikey
group` commands and a library they use. It does not cover a change to
`identikey-group-v1.md`, to `identikey-group-service-v1.md`, to the
`identikey-group` crate, to the vectors, or a server beyond what the
tests need.

**Preparation, 2026-12-02.** Upstream: `add-group-service-profile`
landed at `a221f36` (`docs/standards/identikey-group-service-v1.md`,
accepted by `astra-arch-review` on its fourth read). Inputs read: the
root bead and node bead (DECISION 5, FACT 4, FACT 5, FACT 8), the
profile (sections 2, 5 to 8, 10, 11), the group standard (§8, §9.4,
§10, §11, §13, §14, §14.1), `crates/identikey-group` (`build.rs`,
`check.rs`, `verify.rs`, `settle.rs`, `stored.rs`, `state.rs`),
`ikey/src/main.rs`, `crates/identikey-wallet`, and
`docs/member-held-authority.md` (notes for step 2). Outcome: new
contract, written here. Authority: the grant above, inside its goal
and non-goals.

## Why

A governed group can be verified but not founded or run: nothing
speaks the service profile, and no tool lets a member propose, approve,
or leave a witness. The campaign's journey node runs a real registrar
and witness in identikey-core against a client, and the user's exit
test (`docs/member-held-authority.md`) needs a tool that says, for the
person using it, whether the group's root rule can be met with keys the
witness's operator does not hold.

## What

- ADD crate `crates/identikey-group-client`: a client of
  `identikey-group-service-v1`. The profile's request and response
  shapes, a transport (blocking HTTPS, plain HTTP on loopback only),
  the client flows of profile section 8 (reading a group with the
  stored record, a nonce head and catch-up; proposing and signing;
  settling; founding; exit; a registrar that is behind), the
  independence test of section 10.4 with its three key sets, and a
  durable store for the verifier's record (§14.1), the bundle a tip
  came from, and the key sets. It uses `identikey-group` for every
  check, encoding, and signature and re-implements none of them.
- ADD, behind the crate's `memory-server` feature, a small in-memory
  registrar and witness that speak the profile over loopback HTTP, for
  tests. It is not a server product.
- ADD the `ikey group` command family: `found`, `show`, `verify`,
  `propose roster|policy|grant|revoke`, `approve`, `submit`, `settle`,
  `add-key`, `exit`, `deliver`, `independence`, and `keys`. Every
  command that talks to a server can instead read and write files.

Capability: `identikey-group` (one requirement added). This repository
keeps a standard as the living spec, so a fold writes no
`openspec/specs/` copy (`docs/LEARNINGS.md`, 2026-09-01).

## Impact

- Capabilities: MODIFIED `identikey-group` (one requirement added).
- ADRs: none. The reasoning is in `design.md`.
- A new workspace member. New third-party dependencies: `ureq` 3
  (without default features), `rustls` (ring provider),
  `rustls-native-certs`, and, for the test server only, `tiny_http`.
  All pass `deny.toml` (checked 2026-12-02).
- `ikey` gains a dependency on `identikey-group` and the new crate.
  The wallet is used as it is: identities are read, nothing new is
  stored in the wallet file.

## User journey & surfaces

A person at a terminal, with an `ikey` wallet.

- **Working.** `ikey group found` with a stated rule, members, a
  witness key, and an exit key or `--no-exit`. It asks the witness
  which keys its operator holds, prints the independence result and
  the exit line, and asks for confirmation unless the result is
  `independent` with the exit `outside`. It signs, settles, delivers,
  and prints the XID. `ikey group show <xid>` prints the roster, the
  rules, the witness, the exit key, the verdict, the stored tip, and
  the independence result. `propose`, `approve`, `settle`, `add-key`,
  and `exit` each print what the entry does before anything is signed.
- **Empty.** `show` for an XID the registrar does not hold says so
  (`unknown-group`, or `not-founded` for a founding proposal that is
  not settled). `independence` with no key sets kept says every seat
  is unknown and the result is `not-shown`.
- **Failed.** A log that lacks the stored tip is refused
  (`tip-rollback`), the stored record is kept, and the client delivers
  the entries it kept. A service refusal prints the profile's `error`
  and `reason` names. A transport failure prints `unavailable`.
- **Off.** With no registrar or witness configured, the commands work
  on files: proposals and signatures as profile `Proposal` files,
  bundles from files, an exit `Settled` written to a file.

`--json` gives one JSON object per command for a script.

## Out of scope

- The managed approval ceremony (identikey-core,
  `add-managed-group-approval`). The seam is the profile's signature
  route and the proposal file: any party may post a signature.
- A registrar or witness product (identikey-core,
  `add-group-registrar`, `add-group-witness`). The test server here
  does not implement witness recovery, findings at the witness, or
  operator limits.
- Admitting a group at an incoming witness. That is an operator act
  (profile 6.3). `exit` prints the log path and the tip to hand over.
- A default rule for founding (DECISION 5: none).
- Making a grant body. `propose grant` takes a body file or a digest.
- Finding a registrar from an XID (profile section 12).
