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

Found while building stage 1. Each says the section, what is unclear, the
reading `crates/identikey-group` takes, and whether that reading changes
what the standard requires or only fills in what any implementer would do.

1. **§14, order of checks inside a step.** Step 2 checks `group` and `seq`,
   which live in the body, before step 3 checks the body's shape. Step 4
   needs the added keys before step 5 computes the result. The order of the
   checks inside steps 4 and 6 is not given. An entry with two faults
   gets a different reason under a different order. Reading: step 2 reads
   `group` and `seq` where they are well typed and leaves the rest to step
   3. Added keys are the keys of `set` members that are not old keys, which
   equals "after minus old" whenever the transition succeeds. Step 4 runs
   in this order: one key per signature, each key valid (§2.1, §2.2), each
   key a candidate, no key twice, the limits, each signature verifying, the
   actor. Step 6 runs: the rule, the guard (roster entries), the lockout
   guard, acceptance. For the founding entry, §8.1's own examples fix a
   different order: acceptance, then the lockout guard, then the rule.
   Fills in. It matters only for the reason a multi-fault entry reports, so
   the vectors use single-fault cases. The standard could say that a
   verifier reports one failing rule and that vectors name it only for
   single-fault entries.

2. **§15, what makes a policy unreadable.** "Names a `mech` value ... the
   verifier does not know" does not say what a `mech` key outside the four
   slots is, a slot whose value is not text, or a slot that is missing.
   Reading: a key outside the four slots is unreadable (a later version
   adding a slot). A present slot, or `visibility`, holding anything other
   than its v1 text is unreadable. A missing slot or a missing `visibility`
   is malformed, checked only after no unknown value was found. A `policy`
   or `mech` that is not a map is malformed. Possibly changes what the
   standard requires: a later version that drops a slot is malformed to a v1
   verifier, not unreadable. Worth one sentence in §15.

3. **§15 and §5.4, limits on an unreadable entry.** §15 says an unreadable
   entry gets the four checks "and no others", and §14 says it goes through
   step 1 only. The signature limits of §5.4 sit in step 4. Reading: the
   65,536-byte limit applies (step 1). The signature-count limits do not.
   The byte limit bounds the work at about 870 signatures. Fills in by
   following the text literally. If the intent was that limits apply to
   every entry, §15 should say so.

4. **§4.1 and §15, the body of an unreadable entry.** §15 says the verifier
   does not interpret the body of an unreadable entry. §4.1 says the body
   is canonical dCBOR, and the log format requires it. Reading: step 1
   requires the body of every entry, whatever its kind, to decode as
   canonical dCBOR (`body-encoding`). Nothing else of an unreadable body is
   read. Fills in: canonicality is a property of the bytes, not an
   interpretation.

5. **§8.5, "signs that entry with at least one of its keys".** For a member
   who gains a role in the same entry that changes its keys, "its keys" can
   mean the keys before, the keys after, or either. Reading: either. A
   signature by a key the member held before the entry or holds after it is
   its consent. Possibly changes what the standard requires: a stricter
   reading (keys after only) rejects a promotion signed only by a key the
   same entry removes.

6. **§6 and §7, a key moved versus a key shared.** A key under member A
   that the entry also puts under member B, while A keeps it, breaks both
   "a key under one member before and under a different member after" (§6)
   and "a key appears under at most one member" (§7). Reading: the §6 rule
   is checked first and reports `roster-key-moved`. `key-shared` is
   reported for a key that is new in the entry and lands under two members,
   or a founding roster that lists one key twice. Fills in.

7. **§5.4, where the member limits are checked.** Reading: at most 8 keys
   per member is checked on the members a body carries (the founding roster
   and `set`) in step 4. At most 256 members is checked on the founding
   roster in step 4 and on the resulting roster in step 5. Fills in.

8. **§15 check 2, a supplied key that is not usable.** "A supplied key that
   is not an old key is not counted and is not a reason to reject" could be
   read to cover a key that is not a valid Ed25519 key, such as a key in the
   tagged form. But the same check requires every signature to verify under
   its supplied key, and §4.3 admits only Ed25519 signatures, so such a
   signature cannot verify. Reading: every supplied key goes through §2.1
   and §2.2 first, and a key that fails is a rejection
   (`key-tagged-form`, `key-weak`, ...). A valid Ed25519 key that is not old
   is not counted and does not reject. Fills in. It agrees with §17
   `algorithm-adoption`: an entry with a later-layout signature attached is
   not established.

9. **§3, §4 and §15, a founding position.** Reading: the first entry of a
   chain with a kind v1 does not implement is `founding-unreadable`. A
   founding policy with an unknown mechanism or visibility is
   `mechanism-unknown`. A known kind other than `group.found` in the first
   position, or `group.found` later, is `kind-position`. An empty `kind` is
   malformed (`entry-core`), as the log format requires. Fills in.

10. **§5.2 and §5.3, a negative or non-integer `k`.** "Integers are
    unsigned" (§5.2) and "a `k` that is not a number, `majority`, or `all`
    is an invalid entry" (§5.3) both cover `k: -2`. Reading:
    `threshold-form`. Fills in.

No disagreement between this file and the standard was found. Two
departures from the sketch above, both in the sketch's latitude: a
rejection is `Rejected { seq, reason }`, with `reason` a fieldless enum
whose variants have stable names; and `Policy` carries `mech` and
`visibility` as strings, always the v1 values when the verifier read them,
so the builders can write a later version's policy.
