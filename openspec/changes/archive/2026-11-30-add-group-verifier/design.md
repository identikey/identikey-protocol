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

Found while building stage 2. Same form. The readings are implemented in
`crates/identikey-group/src/verify.rs`, whose module comment gives the
order of evaluation, and every one is exercised by a published vector.

11. **§10 and §14, a log that verifies with no head.** §14 says accept
    comes "with the state and the head"; a bundle's `head` is optional.
    Reading: accept, with the head reported as absent. Nothing new is
    authorized: a grant is refused `grant-no-head`. Fills in.

12. **§10, how a caller learns that a head is too old.** The standard
    leaves the freshness rule of an action to the caller, except a grant's
    `head_age`. Reading: accept and pending report the head's sequence,
    entry hash, time, age, and whether it is over the last settled entry
    (`current`). The verifier applies `head_age` to a grant and no other
    rule; a caller applies its own rule to `age` and `current`. Only the
    head in the bundle counts toward freshness; the stored head is used for
    rollback and is never reused to authorize. Fills in. Narrower than a
    reader might expect on the last point.

13. **§10, a head that fails a check.** "Rejects a head", "is refused",
    and "a head that names anything else is rejected" do not say whether
    the bundle survives without its head. Reading: a head past the chain,
    naming another entry, not signed by the witness of the state at its
    sequence, more than 60 seconds ahead, or not carrying the nonce the
    caller sent rejects the bundle (`head-past-chain`,
    `head-entry-mismatch`, `head-signature`, `head-future`, `head-nonce`).
    Nothing is stored. Fills in.

14. **§10 and §14, whether a head is stored when the bundle is otherwise
    not accepted.** Reading: a head is checked, and stored when it is
    higher, only when the verdict is accept or pending. A rejected bundle
    stores nothing. Under a conflict or unsupported finding, stored or
    found in this bundle, the head is not checked and the stored head is
    kept as it was. Fills in.

15. **§9 and §14, a founding entry with no settlement record.** Pending
    puts the state "at the predecessor"; the founding entry has none.
    Reading: pending at sequence 0 with no state. Fills in. An alternative
    is to reject.

16. **§9 and §13, entries after an unsettled one.** `entries` is a chain
    of settled entries; one may carry a receipt that is not a settlement
    record. Reading: the walk stops at the first entry that is pending, and
    the verdict is pending there. Entries after it are not read, as entries
    after an unreadable entry are not read (§15). Fills in.

17. **§9 and §13, the chain pending at a sequence where a rival is
    settled.** "Given two approved entries with one parent and one
    settlement record, the entry with the record is effective and the other
    is rejected, in either arrival order." Reading: when the chain's own
    entry at that sequence has no settlement record and a rival there
    verifies and has one, the chain presented is rejected
    (`sibling-settled`). The verifier does not switch to the rival's
    branch; a caller that wants the effective state fetches the bundle with
    that entry. In the other placement the unsettled rival fails a check
    and is ignored. Across two calls: pending, then accept; or accept with a
    stored head, then `head-rollback`. A rival that is the chain's own
    entry is ignored even when its receipt is valid and the chain's copy
    has an invalid one ("or that is the chain's own entry ... is
    ignored"), so that verdict stays pending. Fills in; worth a sentence in
    §13.

18. **§13, a rival that competes with no entry of the chain.** A rival
    "competes with an entry in the chain at the same sequence". Reading: a
    rival whose parent is not a settled entry of the chain, whose sequence
    is past the last entry of the chain, or that has no parent (a founding
    entry, which is another XID by §3) is ignored, whatever its kind. An
    established unreadable entry delivered as such a rival is ignored too.
    The chain's entry at a rival's sequence may be settled, pending
    (gap 17), or the unreadable entry the walk stopped at. Possibly changes
    what the standard requires: a reader could want an established
    unreadable rival after the last entry to stop the verifier.

19. **§2 and §13, the bundle's own shape.** §5.2 covers bodies and
    `State` only. Reading: a bundle is one canonical dCBOR item; `LogBundle`,
    `Settled`, and `head` are closed maps; `v` is 1; `entries` is never
    empty, and `rival` and `keys` are not empty when present; `by` is
    exactly `witness` or `exit`; `time` and `seq` are unsigned; `receipt`
    and `sig` are 64 bytes and `entry` and `nonce` 32. A failure rejects
    the bundle with `bundle-encoding` or `bundle-shape`, at no sequence. An
    element of `keys` that is not a `Key` (§2.2) is reported against the
    entry that carries it, at its sequence. No limit on the size of a
    bundle or the number of rivals. Fills in. Closing the maps means a later
    field needs `v: 2`.

20. **§9.3, §14 and §15, a conflict and an unsupported finding together.**
    Reading: the verifier reads up to the lowest unsupported sequence `u`,
    found in this bundle or stored. Only a conflict below `u` counts. A
    readable settled rival at `u` beside an established unreadable entry at
    `u` is not a conflict, as §17 `unreadable-rival` says. When the record
    holds both, the lower sequence governs the verdict, and unsupported at a
    tie. Both are stored. Fills in.

21. **§9.3 and §15, "whatever bundle it is given later".** Reading: a
    stored conflict or unsupported finding governs the verdict for every
    later input, including bytes that are not a bundle, a chain that is
    rejected, and a log that does not extend the stored head. The conflict
    verdict reports the predecessor's state, and an unsupported rejection
    reports it as history (§15 "may report the earlier state"), only when
    this bundle's chain reaches the predecessor. New findings are merged
    into the record: a conflict at a lower sequence than the stored one
    replaces it, and the lowest unsupported sequence is kept. Fills in.

22. **§10, "the highest head".** Reading: heads are ordered by sequence,
    then by time. A head that verifies over an earlier sequence than the
    stored one is accepted (it is not a rollback, because the log still
    extends the stored head) and is not stored. Fills in.

23. **§9.2, "a verifier given both uses the longer".** The record keeps
    heads, not chains. Reading: a longer chain is remembered only through
    its head. A verifier given a longer chain with no head and then a
    shorter one accepts the shorter. Fills in; it is a limit of v1 worth
    stating.

24. **§9 and §12, what a pending verdict authorizes.** A pending entry has
    no effect, so the predecessor's state is arguably still current.
    Reading: pending authorizes nothing new. The head is checked and stored
    as for accept, but a grant is refused (`log-pending`). A caller that
    wants to act on the predecessor's state asks for a bundle that ends
    there. Possibly changes what the standard requires: a reader could hold
    that a grant standing at the predecessor stays live while a later entry
    is pending.

25. **§11, the order of the live conditions.** Reading: the body's shape
    (canonical, closed top level, types, `v`, lengths, `head_age` at least
    1), its `group`, a head present, the head over the last entry, the
    digest standing in the state at that head, the window, the head's age.
    "Standing in the state at the head" is checked only after the head is
    shown to be over the last entry, so a fresh head behind a revocation
    gives `grant-head-behind` and not "standing". Under a verdict other
    than accept the grant is refused with a name for the verdict:
    `log-rejected`, `log-pending`, `group-conflict`, `group-unsupported`.
    Fills in.

26. **§10, a head over a pending entry.** "Names an entry of the chain the
    verifier holds." Reading: the chain held is the settled entries. A head
    over the pending entry is past the chain. Under pending, `current`
    means over the last settled entry. Fills in.

27. **§15 check 4, which receipt establishes an unreadable entry.**
    Reading, literally: a receipt with `by: witness`, under the settle
    label, by the witness key of the policy before the entry, over its
    sequence and entry hash. An exit receipt does not establish it, even on
    a policy entry. Its time is not compared with anything, since the
    verifier does not read `exp`. Fills in.

28. **§9 and §10, receipt times and the verifier's clock.** The 60-second
    bound is stated for heads only. Reading: a receipt's time is never
    compared with `now`; a receipt dated after the verifier's clock settles
    its entry. Fills in, literally; worth one sentence in §9.

29. **§13, the reason for a gap.** "A bundle that starts later or skips a
    sequence is rejected" names no check. Reading: no reason of its own. A
    skipped sequence is the first entry whose parent is not its
    predecessor (`parent-mismatch` at that position); a bundle that starts
    later fails the founding checks at position 0 (`kind-position` for a
    later kind). Fills in.

30. **§17, "both arrival orders" and "both delivery orders".** Reading:
    both placements in one bundle (the entry in `entries` and its sibling in
    `rival`, and the reverse), and both orders across two calls with the
    stored record carried between them. `receipt-one-chooses` and
    `unreadable-rival` publish all four. Fills in.

Departures from the sketch above, in its latitude: `Outcome` carries the
grant result beside the verdict (`grant: Option<GrantCheck>`, present
exactly when a body was given), so a refusal under any verdict has a name;
`Pending` carries the `cause` (`SettleFault`); a `Rejection` is
`{ seq: Option<u64>, reason, history }`, with `history` the predecessor's
state for `unsupported` only; `Stored` encodes as a closed dCBOR map with
`"v": 1`. The proposal check of §12 is stage 1's `check_entry`, called
with the state and entry hash of an accepted verdict; no second entry
point was added.

No disagreement between this file and the standard was found in stage 2.

## Rulings, 2026-11-28

Stage 1 and stage 2 are built. Three independent passes followed: a
second implementation of the bytes in Python
(`reviews/2026-11-28-independent-check.md`, no mismatch in 237 cases), a
code review (`reviews/2026-11-28-code-review.md`), and, in
identikey-core, the architecture review of the governance alignment,
which confirmed one finding about this standard. These are the
conductor's rulings. Each is the author's proposal until the standard's
reader accepts the amended text and the user confirms the ones marked
**user**.

"Standard" means `docs/standards/identikey-group-v1.md`. "Crate" means
`crates/identikey-group`. "Vectors" means the files and their generator.

### A. Amend the standard, then the crate and the vectors

A1. **Replaced keys keep power over the sequences where they were
valid.** (Review F1, core review (e).) A receipt is checked under the
witness of the policy before the entry, and a rule under the roster
before the entry, at any later time. So the holders of a past quorum's
keys, together with the witness key of that time, can later make a
second settled entry at an old sequence (freeze), an established
unreadable entry there (unsupported), or an alternate chain with a
fresh head for a verifier on first contact. An old exit key can do the
first for a witness-only replacement. None needs a current member or
the current witness. An honest witness, in office or retired, never
signs a second receipt at a sequence, and a past quorum's keys alone
settle nothing. Standard: say this in §9.2 (retitled to cover replaced
keys, not one power), correct §9.1 ("the owners must have signed it"
means the owners at that sequence, at any time) and §8.7 ("the lost key
takes no part" holds forward only), and add advice that a replaced
witness and a member who rotates a key destroy the old key. No change
to what a verifier does. **user**: this widens what "trusted witness"
means in v1. The alternative is a rule that a verifier ignores a rival
below its stored tip, which trades the stop-on-evidence rule for
liveness. Not recommended for v1. The anchor is the fix.

A2. **The stored record gains the tip.** (Review F2, gap 23.) §10 says
a new action needs a head over the last entry of the longest valid
chain the verifier holds, and §9.2 says a verifier given both chains
uses the longer. The record of §14 cannot carry that: a verifier that
verified a revocation at 2 and stored a head over 1 later accepts the
shorter log with that head, and the revoked grant is live. Standard:
the stored record has a fourth item, the highest settled entry the
verifier has verified (sequence and entry hash). A log that does not
contain that entry at that sequence is refused, as a log that does not
extend the stored head is. The tip is stored on accept and on pending
(for the settled prefix). Crate: `Stored` gains it; the encoding gains
a key. Vectors change. **user**.

A3. **Limits that bound a verifier's work.** (Review F3, gap 19.)
Standard §5.4: a member holds at most 16 roles; a state holds at most
1,024 standing grants; a body and a grant body nest at most 16 deep.
Over a limit is rejected, as today. §13: a bundle has no size limit in
this standard, a verifier may cap what it reads, and a refusal for size
is about the evidence: no verdict on the group and nothing stored. A
long log needs a starting point other than the founding entry, which
§5.1 already says v1 does not define. Crate: `Input` takes a maximum
bundle size; do not keep a state per entry; in the unreadable path do
the cheap checks (actor is an old key, one key per signature) before
any signature verification. **user** for the two new constants.

A4. **Rivals.** (Review F4 and F5, gaps 17 and 18.) Standard §13:
- A rival whose parent is the last entry of the chain is not a
  competitor. If it verifies and is settled, it is evidence of a longer
  chain: the verifier stores it as the tip (A2), and the bundle's own
  chain is not current. If it is an established unreadable entry, the
  verifier reports unsupported and stores it (§15 already says the
  entry may arrive in `rival`).
- Two verified settled rivals for different entries at one sequence are
  two settlement records there, whether or not the chain's own entry at
  that sequence is settled. Conflict, stored.
- A chain entry that is pending where a rival is settled: the bundle is
  rejected (`sibling-settled`). The verifier does not switch branches.

A5. **What makes a policy unreadable.** (Gap 2, review F6.) Standard
§15: in a `group.policy` body, the verifier finds `policy`, and in it
`mech` and `visibility`. If `mech` is present and its encoding is not
the bytes of the v1 map, or `visibility` is present and is not
`"public"`, the entry is unreadable. If either is absent, or `policy`
is absent or not a map, the entry is malformed. `visibility` is read
even when `mech` is absent. A later version keeps both present in the
entry that adopts it. Crate: fix the three cases in review F6. The
nesting bound of A3 applies to every body, an unreadable one included,
and the standard says so: a later version keeps its adoption entry
within it.

A6. **Consent by a key the entry removes.** (Gap 5.) Standard §8.5: a
member who gains a role signs with a key the member holds after the
entry. A key the same entry removes still approves as an old key
(§5.4) and is not that member's consent. Crate and a vector follow.

A7. **Pending and grants.** (Gap 24.) Standard §11 and §14: a grant is
checked only when the verdict is accept. Under pending, conflict, or
reject no grant is live. Add a vector.

A8. **One sentence each.** Gap 1 (a verifier reports one failing rule;
vectors name a reason only for a single-fault case), gap 3 (the
signature limits of §5.4 do not apply to an unreadable entry; the byte
limit does), gap 4 (the body of every entry is canonical dCBOR), gap 11
(accept means the log verifies; it authorizes a new action only with a
current head), gap 13 (a bundle whose head fails a check is rejected),
gap 15 (a founding entry without a settlement record is pending with no
state), gap 28 (a receipt time is never compared with the verifier's
clock), and from the independent check: an entry with no signature is
not a signed entry and is rejected (§4.3); the sequence of an
unreadable entry is its parent's plus one (already in §15, say it where
the receipt transcript is used).

A9. **Reason names are part of conformance.** (Independent check, gap
2 of its list.) The vectors name a reason, a pending cause, and a grant
refusal by a stable string, and the standard does not list them.
Standard: a table in §17 (or an appendix) of every name, the rule it
reports, and its section. An exit receipt on an entry where it is not
admissible is `exit-not-admissible`, the founding entry included.

A10. **Stale text.** The standard's header still says the fixtures are
not filled and no verifier exists. Fix it.

### B. Crate and vectors only

B1. API (review F7): `#[must_use]` on `verify` and `Outcome`; `Stored`
carries the XID and a record for another XID is an error, not first
contact; a `Pending` head is never `current`; one method on `Outcome`
that answers "may a new action proceed" so a caller does not read
`Accept` as that; docs on `replay` and `check_entry` say their result
is approved, not settled.

B2. Vector cases the review found missing: `group-mismatch`,
`seq-mismatch`, `actor-not-member`, `signature-key-count`,
`limit-members`, `founding-unreadable`, `bundle-encoding` with no
stored record, `log-rejected`; a pending case with a head and with a
grant (gaps 14, 24, 26); a stored record holding both a conflict and an
unsupported finding (gap 20); a lower conflict replacing a stored one
(gap 21); the shape rules `reducer-rejections` lacks (`keep` unsorted
and duplicate, `drop` duplicate, `roles` duplicate, a founding roster
unsorted, a member `xid` of the wrong length); a founding entry with an
unknown `visibility`; two signing orders as a case, not a note; the
`freeze-stored` note cites the wrong gap.

B3. Three cases carry two faults (independent check): the entry over
65,536 bytes also has a malformed body; "an assertion repeated"
supplies three keys for four signatures; "assertions out of order"
lists its keys in digest order. Make each a single-fault case.

B4. The checker (`docs/standards/vectors/check_group_v1.py`) is updated
for the new record format and cases by its own author, still without
reading the crate.

### C. Not this change

- `docs/standards/dcbor-determinism.md` §6 says to reject any tag other
  than 200, 201 and 1, and this standard uses 40000 and 40020. Its
  worked example has wrong hex. A direct fix, filed separately.
- A rule that lets a verifier ignore old rivals, and the anchor. See A1.

### Measurements after the fixes (review F3)

Release build, `/usr/bin/time -l`, 2026-11-28, crate at `b94f4c9`.

| Input | Size | Peak memory before | After | Time before | After |
|---|---|---|---|---|---|
| 160 members, 8,011 entries | 4.2 MB | 279 MB | 38 MB | 4.16 s | 4.03 s |
| 1,024 standing grants plus 6,000 revoke and delegate entries | 3.7 MB | 357 MB | 35 MB | 3.01 s | 2.93 s |
| 2,000 delegates, never revoked | 1.05 MB | 102 MB | 13 MB | 0.88 s | 0.30 s |
| 8 MB junk array, no cap given | 8 MB | 598 MB | 598 MB | 0.57 s | 0.78 s |

The third input is now rejected at the 1,025th delegate. The junk array
is unchanged when the caller gives no cap: the bundle is decoded before
its shape is checked. With a cap it is refused before it is read. The
doc comment on `Input::cap` says a caller sets one for any source it
does not control. Time is signature verification and did not move.

## Rulings, 2026-11-29

The user did not accept A1 as written (`steer.md`) and decided on
2026-11-29 that the standard gets a key-retirement rule. These two
rulings replace A1 and change one number of A3. A2 and A4 to A10 stand.

### R1. Key retirement (replaces A1, changes A2's order)

Standard §9.2, §13, §14.1, §15.

- **The second check.** A rival below the end of the chain (its
  sequence is not past the chain's last settled entry) is checked
  against the state at its parent, as before, and then against the end
  state, the state at the chain's last settled entry. The key that
  signed its receipt must be in office there (`policy.witness.key` for
  a witness receipt, `policy.exit` for an exit receipt). Every rule it
  had to meet must be met again counting only live approvals: the
  member is a member in the end state, holds the key that signed, and
  holds the rule's role. The rule's role and the number needed still
  come from the state before the rival. A rival that fails either part
  is retired evidence and is ignored. It applies to readable and
  unreadable rivals alike.
- **The tip comes first.** A bundle shows a finding only when its chain
  has the stored tip among its settled entries (the stored head's
  entry, for a record with a head and no tip). Otherwise step 4 takes
  no conflict and no unsupported sequence from it. This reverses the
  part of J1 that merged a bundle's findings before the tip was
  checked. A stored finding still governs first, for every input.
- **Why both.** The second check alone is defeated by a short bundle
  that ends before the replacement, where the old keys are still in
  office. The tip test alone does nothing against a rival carried
  beside the whole log.
- **What is given up.** Three things, stated in §9.2: a real
  equivocation is not shown to a verifier whose chain has since
  replaced the witness or the approvers; a verifier led onto another
  chain is no longer frozen by the group's real entry when that chain
  retires the group's keys; and a finding stored before the verifier
  verified a replacement is not lifted.
- **What is not changed.** A verifier on first contact, or behind the
  replacement, is exposed as before. The standard now says a caller may
  start a verifier with a record that holds only a tip it trusts. That
  needs no code: the record shape already allows it.
- **Rejected alternatives.** An exit receipt that beats a witness
  receipt at the same sequence: keys of an old quorum with an exit key
  still in office could then rewrite a past sequence. Letting a rival's
  own effect retire the chain's entry: that is a fork-choice rule and
  needs the anchor. Lifting a stored conflict on retirement: the record
  holds two hashes and cannot be judged again without both entries.
- No new name. Retired evidence is ignored like any failed rival. The
  order of §14.1 has nine steps where it had eight.

### R2. Roles per member (changes A3)

A member holds at most 64 roles, where A3 said 16. The user,
2026-11-29: "max 64 roles per user", with the limit there only to bound
memory. No separate limit on a group's distinct roles: 256 members and
the 65,536-byte entry bound them. `limit-member-roles` keeps its name.

### Vectors that change

`limits` (64 and 65 roles), `replaced-keys`, `tip-then-conflict`,
`exit-conflict`, `tip-stored` (a record holding only a tip).
`finding-before-tip` is replaced by `finding-needs-tip`. New:
`retired-witness`, `retired-approvals`.

### R1, third part (advise 2026-11-29, Q1)

The reader of record showed that the second check as first written
retired a key's approvals and the settling key and nothing else. Every
entry also needs its proposer's signature, whether or not the proposer
counts toward a rule, and a roster entry needs the consent of a member
who gains a role. A retired key could still supply either. The second
check now has a third part: the proposer's key is still a key of the
same member in the end state, and a consent is given again counting only
added keys and old keys the member still holds. The boundary is every
signature by an old key that the first check required. Added keys are
outside it, because any key can be an added key. A signature the rival
did not need does not retire it, or whoever assembled the bundle could
strip it anyway.

### R1, fourth part (advise 2026-11-29, S1)

The reader's second counterexample: the chain admits P with key K at 1
and re-keys P at 2. A roster rival at 1 that two live owners signed long
ago admits P with K under another role. K is not an old key at the
rival's parent, so the first three parts do not test it, but every added
key must sign its entry, and K's late signature completes the rival.

Two ways to close it were weighed. Testing every added key against the
end state would ignore any roster rival that adds a key the chain does
not hold, which hides most equivocation by roster entry. The rule
written tests only an added key that the chain has named in some state,
as a member's key, the witness key, or the exit key: in the end state it
must be a key of the member the rival gives it to. A key the chain never
named is a stranger's and is let through. The price is that the second
check no longer reads the end state alone. A verifier collects the set
of keys the chain has named as it walks: keys only, bounded by what the
entries can add.

With the fourth part every signature the first check required is
covered: the receipt, the approvals, the proposer's, each consent, and
each added key's. An unreadable rival needs no signature from a key that
is not old at its parent, so the fourth part does not apply to it.
