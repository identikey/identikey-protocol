# add-group-verifier

> **ACTIVE BUILD**

**Rigor:** change

Activated 2026-11-28 by the user ("continue"), after the order of work
in `docs/member-held-authority.md` named this as the next step. The
grant covers the verifier crate, the filled vectors, and the edits to
the standard that those two need. It does not cover a change to what
the standard requires. A gap found in the standard while building is
reported, amended as its own step, and reviewed (see `tasks.md`).

## Why

`identikey-group-v1` is a wire standard that no code implements. Two
integrations wait on a verifier: Mjolnir's owner check and Lightning
Admin's guild screens. The standard names seventy fixture slots and
fills none, so a second implementation has nothing to check itself
against. The last time this contract was turned from prose into
something exact (writing the standard), eight gaps came out. Building
the verifier is the next such pass.

## What

- ADD crate `identikey-group`: the verifier of
  `docs/standards/identikey-group-v1.md` §14, and the builders needed
  to write entries, receipts, heads, grants, and bundles.
- ADD filled vectors for every slot of §17, under
  `docs/standards/vectors/group-v1/`, with a loader test.
- ADD an independent check of the byte-level vectors, written from the
  standard's text alone, in another language.
- MODIFY the standard: §17 says the slots are filled and where, and
  gives the vector file format. §18 no longer lists the verifier crate.

Capability: `identikey-group` (MODIFIED). The living file is
`docs/standards/identikey-group-v1.md`. This repo's spec surface is
`docs/standards/`, and fold does not create
`openspec/specs/identikey-group/`.

## Impact

- Capabilities: MODIFIED `identikey-group` (one requirement added).
- ADRs: none.
- A new workspace member. `identikey-log` is not changed.

## User journey & surfaces

No new UI because this change is a library and test data. The surfaces
it feeds are the Mjolnir owner check, Lightning Admin's guild screens,
and the `ikey group` commands. Each is a separate change in its own
repo, and each calls this crate.

## Out of scope

- A registrar, a witness service, HTTP routes, and `ikey group`
  commands. identikey-core and the CLI, after this.
- Storage. The crate returns the record to store. It does not keep it.
- Fetching or discovering bundles.
- Amending identikey-core's governance contract. A change in that repo,
  running beside this one.
- Reissuing `forgejo-ci-owner-v1` as a grant scope.
- Any mechanism other than `quorum-v1` and `witness-v1`, and any key
  other than Ed25519 in the default form.
- Member-held authority beyond v1 (`ikp-1zx`).
