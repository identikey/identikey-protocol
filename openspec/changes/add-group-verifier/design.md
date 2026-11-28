# Design: add-group-verifier

The contract is `docs/standards/identikey-group-v1.md`. This file says
how the crate is shaped. Where this file and the standard disagree, the
standard wins and the disagreement is a finding.

## Crate

`crates/identikey-group`, a library, a workspace member.

- `#![forbid(unsafe_code)]`. No I/O, no network, no clock, no global
  state, no randomness in the verifier.
- It builds for `wasm32-unknown-unknown`. A browser peer verifies a
  guild. Check the target in every stage.
- Errors are values. No input reaches a panic: no `unwrap`, `expect`,
  slice index, or arithmetic overflow on anything derived from input.
  The log crate's panic on a bad key (`ikp-o70`) is the example of what
  this rule is for.

## Bytes are parsed here, not borrowed

The verifier decodes a signed entry from its bytes with `dcbor`,
following §4 of the standard, and requires that re-encoding what it
decoded gives the same bytes. It does not depend on `identikey-log` or
on `bc-envelope` to read an entry.

Reasons:

- The standard documents bytes, not Rust function names. A verifier
  that reads them directly is the test that the documentation is
  complete.
- `identikey_log::sign::verify` checks every signature against `actor`
  and so rejects a co-signed entry. The group verifier must not call
  it. Without the envelope dependency it cannot call it by accident.
- Fewer dependencies in a crate that a relying party links.

`identikey-log` is a dev-dependency. A test proves that an entry built
by this crate is byte-identical to the op `identikey-log` encodes and
signs for the same content and keys. So group entries stay ordinary
ops to any log tooling. `crates/identikey-log/tests/cosign.rs` already
computes these bytes by hand (`the_digests_can_be_computed_without_this_crate`)
and is the place to start.

Dependencies: `dcbor` (the vendored patch already applies),
`ed25519-dalek` with the feature set `identikey-log` uses, `sha2`,
`blake3`, `thiserror`. Add nothing else without saying why.

## Keys and signatures

One function decides whether 32 bytes are a valid key (§2.1): it
decodes the point, re-encodes it and compares, and rejects small order.
Every key goes through it before any use: roster keys, added keys,
supplied bundle keys, the witness key, the exit key. Verification is
`verify_strict`.

`Key` is a type, not `[u8; 32]`. It decodes both forms of §2.2 and
compares and sorts by encoded bytes. Under the v1 mechanisms only the
bare form is valid. A map is an invalid key, whatever its `alg`.

## The verifier is one pure function

```
verify(Input) -> Outcome

Input   { xid, bundle: &[u8], stored: Option<&Stored>, now: u64,
          nonce: Option<[u8; 32]>, grant: Option<&[u8]> }

Outcome { verdict: Verdict, stored: Stored }

Verdict   Accept   { state, state_digest, head, grant: Option<GrantCheck> }
          Pending  { state, state_digest, seq }
          Conflict { state, state_digest, seq, entries: [hash; 2] }
          Reject   { reason }

Stored  { head: Option<(seq, entry_hash, time)>,
          conflict: Option<(seq, [hash; 2])>,
          unsupported: Option<seq> }
```

- The function reads nothing but its input. `now` is a parameter.
- `Outcome.stored` is the record after this call. The caller persists
  it before it acts on the verdict. The crate says so in its docs, on
  the type. Storage is the caller's.
- `Stored` has a canonical byte encoding, so a vector can carry it and
  a caller can persist it without inventing a format.
- The nonce is the one the caller sent, or none. Remembering a nonce
  for 300 seconds and using an answer once is the caller's (§10).
- A reason is an enum with one variant per rejection the standard
  names, carrying the sequence where that applies. `Unsupported { seq }`
  is one of them. A vector names a reason by a stable string.
- The names above are a sketch. Change them if the standard's own words
  fit better. Keep the shape: pure, total, one entry point.

A proposal (§12) has its own entry point: a signed entry and its keys,
checked against a state. It returns approved or not, never settled.

## Order of checks

§14 gives the order, and §15 changes it for an unreadable entry: read
`kind` first, then `mech` and `visibility` in a policy body, before the
closed-map rule. Get this order wrong and a later version's policy is
malformed instead of unreadable, and the clean stop is lost.

Replay is a separate function from the checks that need a clock. It
takes entries and gives states. The `replay-no-clock` slot tests that.

## Builders

The crate also writes what it reads: entries of each kind, co-signing,
receipts, exit receipts, heads, grant bodies and digests, bundles. The
vectors need them, and so will the registrar and the CLI. They live in
a `build` module. Signing takes a seed or a signer the caller supplies.
The verifier never calls into `build`.

## Vectors

- One file per slot of §17: `docs/standards/vectors/group-v1/<slot>.json`.
- A file is `{ "slot", "covers", "cases": [...] }`. A case has a
  `name`, the inputs of `verify` (bytes as lowercase hex), and
  `expect`: the verdict, the reason for a reject, the state digest
  where a state is reported, and the stored record afterwards.
- A case that needs two calls (a stored freeze, a rollback, both
  delivery orders of a rival) is a list of steps, each with its own
  `expect`. The stored record of one step is the input of the next.
- Byte-level slots also carry the intermediate values: core map bytes,
  entry bytes, `entry_hash`, `sign_digest`, each assertion digest,
  signed entry bytes, state bytes and digest, transcripts.
- Every key comes from a fixed seed named in the file. Ed25519 signing
  is deterministic, so regeneration is byte-identical.
- A generator in the crate writes the files. One test loads every file
  and runs every case. Another regenerates into memory and compares
  with the files on disk.
- The reviewers' notes are owed: `unreadable-rival` in both delivery
  orders; a valid 64-key founding and a separate all-of-49 rejection;
  the three adoption cases (valid, no outgoing receipt, a later-layout
  signature attached).

Vectors written by the code they test prove only that the code agrees
with itself. Two things answer that:

1. The byte-level slots are checked by a second program, in another
   language, written from the standard's text by an agent that has not
   read the crate.
2. The verdict-level cases are read against the standard by a reviewer
   who did not write the crate.

## Gaps in the standard

Expect some. For each one the builder stops guessing and records it
under "Gaps found" below: the section, what is unclear or missing, the
reading taken for now, and whether that reading changes what the
standard requires. The conductor decides what is amended. The builder
does not edit the normative text of the standard.

## Gaps found

None yet.
