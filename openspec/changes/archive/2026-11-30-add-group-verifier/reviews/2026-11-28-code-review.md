# Code review: identikey-group against identikey-group-v1

> **READER:** a Fable subagent that did not write the crate. Read-only. Reviewed at `168cc80`, 2026-11-28.
> This is a code review, not an advise verdict. The conductor's rulings on each finding are in `design.md`.


Reviewed at `168cc80`. Nothing in the repository was changed: `git status -sb` shows only `?? .beads.gate.lock`.

## 1. Verdict

The per-entry checks are sound. I found no way to make an entry count without its quorum, count a signature twice or for the wrong member, verify a receipt or head under the wrong key or sequence, or store a conflict, unsupported finding or head that was not authenticated.

A relying party should not yet point this crate at bundles from sources it does not control. Three things block that:

- A small bundle can exhaust memory before anything is authenticated.
- A revocation the verifier has already verified is forgotten unless a head came over it.
- The standard understates what replaced keys can still do: a past quorum's keys with a retired witness key can freeze, stop or fork a group. The code follows the standard here, so the standard needs amending.

A pilot with a trusted bundle source and a size cap is reasonable.

## 2. Findings, most harmful first

### F1. Replaced witness, exit and member keys keep permanent power over old sequences (standard-level, reproduced)

- **What:** §9.2 says a retired witness "keeps one power". By §9, §9.3 and §13 it keeps more, and so do members who were dropped or re-keyed. The admissible key is the witness "of the policy in force before the entry", a rival is checked "against the state at that sequence's predecessor", and a freeze holds "whichever keys signed the receipts".
- **Where:** `src/verify.rs:413-460` (`rival`), `src/settle.rs:140-167`. The code does what the text says.
- **Input:** founding with owners A, B, C under 2-of-owner. Witness replaced at sequence 2, D and E added at 3, A and B dropped at 4, a delegate at 5, fresh head by the new witness. Then A's and B's old keys with the retired witness key produce:
  1. A sibling delegate at sequence 1 with an old-witness receipt, delivered as a rival. Result: `conflict` at 1, stored, permanent.
  2. An unknown-kind entry at sequence 1 with an old-witness receipt. Result: `unsupported` stored at 1, permanent for every v1 verifier that sees it.
  3. A witness-only replacement at sequence 1 with a receipt by the old exit key. Result: `conflict` at 1.
  4. An alternate chain from sequence 1 naming a witness they control, with a fresh head, shown to a first-contact verifier. Result: `accept`, head stored, and the real log is `head-rollback` for that verifier from then on.
- **Why it matters:** §9.1 says the witness "cannot invent the second entry. The owners must have signed it." That is true only of the owners as they stood at that sequence, at any later time. §8.7's "the lost key takes no part" is wrong in the same way. Rotating out a stolen key does not retire it.
- **Fix:** amend §8.7, §9.1 and §9.2 to state this. Ignoring old-sequence rivals is not a fix, because that also hides real equivocation. Removing the exposure needs the anchor of §9.5. Verifier behaviour does not change, but the security claims do, so this needs re-review.

### F2. A verified revocation is forgotten unless a head came over it (reproduced)

- **What:** the verifier remembers a longer chain only through its head.
- **Where:** `src/verify.rs:249-254` and `544-569`, and the stored record of §14 and §17.
- **Breaks:** §10 ("a head over the last entry of the longest valid chain the verifier holds") and §9.2 ("a verifier given both uses the longer").
- **Input:** delegate at 1, revoke at 2. The witness signed a head over 1 thirty seconds before the revocation settled.
  - Call 1: chain 0..2 with that head. Result: `accept`, grant `grant-head-behind`, stored head at 1.
  - Call 2: chain 0..1 with the same head and the stored record from call 1. Result: `accept`, head `current`, grant **live**.
  - With no head in call 1, nothing is stored at all.
- **Why it matters:** no dishonest party is needed. A cache that updated its entries but not its head is enough.
- **Fix:** add the highest settled tip (sequence and entry hash, authenticated by quorum and receipt) to the stored record, and refuse a log that does not reach it as current. That changes §14 and the §17 record format, so it is an amendment. Failing that, the crate docs must tell the caller to keep the longest chain and always pass it.

### F3. Memory and CPU exhaustion from small inputs (reproduced)

| Input | Size | Peak memory | Time | Result |
|---|---|---|---|---|
| Junk array, not a bundle | 8 MB | 598 MB | 0.5 s | `bundle-shape` |
| 2,000 delegates, never revoked, one owner | 1.05 MB | 103 MB | 0.94 s | accept |
| 4,000 delegates, same group | 2.1 MB | 341 MB | 3.0 s | accept |
| 160-member roster, 8,000 delegate/revoke entries | 4.2 MB | 280 MB | 4.1 s | accept |

- **Junk bundle:** `src/bundle.rs:110` decodes the whole bundle before any shape or signature check, and there is no size cap. Gap 19 records "no limit".
- **Standing grants:** `src/verify.rs:298-309` keeps a full `State` clone per entry, and `State.grants` is unbounded, so memory is quadratic in entries. A legitimate busy group hits this too. Anyone can found their own group and hand its bundle to a verifier.
- **Roles per member (reasoned, not measured):** §5.4 does not bound them, so a hostile quorum can build a multi-megabyte state. `affected_roles` at `src/quorum.rs:45-64` is then quadratic in total roles.
- **Unreadable rivals (reasoned):** `src/check.rs:367-377` verifies every supplied signature before the cheap actor and quorum checks. A party with no group keys can force about 870 verifications per 64 KB rival.
- **Fix:** keep only the entry hash and witness key per link and recompute a state when a rival or head needs it. Take a maximum bundle size in `Input`. Do the cheap unreadable checks first. The standard should bound roles per member and standing grants, or say a verifier may cap them and that such a refusal is about the evidence.

### F4. An established unreadable rival after the last chain entry is ignored; so is a settled extension (reproduced)

- **Where:** `src/verify.rs:422-429`, the `_ => return Rival::Ignored` arm.
- **Breaks:** §15 check 1 ("its one parent is an entry the verifier has accepted… It may arrive in `entries` or in `rival`") and §13 ("when it is established the verifier reports unsupported and stores it").
- **Input 1:** chain 0..1, fresh head over 1, rival is an unknown-kind entry at 2 with policy quorum and a witness receipt. Result: `accept`, head current, nothing stored. The same entry in `entries` gives `unsupported` stored at 2.
- **Input 2:** chain 0..1, fresh head over 1, rival is the settled revocation at 2, grant body given. Result: grant **live**, though the bundle carries the settled revocation.
- **Harm:** low against a hostile bundler, who would omit the rival. It matters for an honest relay.
- **Fix:** treat an established unreadable rival whose parent is any settled link as unsupported. Treat a verified settled rival that extends the last entry as making the head not current, or reject the bundle.

### F5. Two settled rivals where the chain is pending are not stored as a conflict (reproduced)

- **Where:** `src/verify.rs:443-446`, then `230-233`.
- **Breaks:** §9.3 ("a verifier that has verified both records stores the conflict").
- **Input:** chain entry at 1 with a bad receipt, plus two different approved siblings at 1, each with a valid witness receipt, as rivals. Result: `reject sibling-settled`, nothing stored.
- **Fix:** compare settled rivals at one sequence with each other. Low harm.

### F6. Later-version entries classed as malformed (reproduced)

- **Deep body:** `src/cbor.rs:14` sets `MAX_DEPTH = 16` and `src/entry.rs:344` applies it to the body of every entry. An unknown-kind entry with policy quorum, a witness receipt and a body nested 18 deep gives `body-encoding` and nothing is stored. The standard has no nesting bound. The same limit makes a deeply nested grant `holder` or `scope` never live.
- **Missing `mech`:** `src/body.rs:310` fails on a missing `mech` before it looks at `visibility`. A policy with unknown `visibility` and no `mech` is `shape-missing-key`. This contradicts the builders' own reading in gap 2.
- **Non-text key:** a non-text key in the body, the `policy` map or the `mech` map makes an unknown-mechanism policy `shape-unknown-key` (`src/check.rs:392-398`).
- **Fix:** state a nesting bound in the standard or do not depth-limit an unreadable body, and adopt the byte-comparison rule suggested under gap 2.

### F7. API shapes that invite misuse (by reading)

- `Verdict::Accept` is returned with `head: None` or `current: false`. Nothing on the type says "authorizes nothing".
- `Pending.head.current` can be `true` (reproduced), and the `HeadView` doc says such a head authorizes a new action. The builders' own reading in gap 24 says pending authorizes nothing.
- There is no `#[must_use]` on `verify` or `Outcome`, and nothing forces persist-before-act.
- `Stored` carries no XID (`src/stored.rs:56-60`), though §9.3 says the XID is stored. A record passed for the wrong group is not detected.
- A caller that maps a `Stored::decode` error to `None` silently becomes first-contact.
- `replay` and `check_entry` return `Applied` and `Replay::state()` for entries that are approved and not settled.

## 3. The thirty gap readings and the retired-witness point

| # | Ruling | Amend the standard? |
|---|---|---|
| 1 | Agree. It affects only the reason reported for a multi-fault entry. | No |
| 2 | Partly agree. Unknown slot, unknown text and non-text value as unreadable is the fail-closed choice. The code departs from the reading (F6). Two implementations that differ here diverge for good: one stores unsupported, the other carries on. Safer and simpler: `mech` or `visibility` present and not byte-equal to the v1 value is unreadable; absent is malformed. | Yes |
| 3 | Agree, literal. Applying the signature limits would fail open. Work is bounded by the 65,536 bytes. | One sentence |
| 4 | Agree on canonical dCBOR. Disagree with the unstated depth limit that came with it (F6). | One sentence on nesting |
| 5 | The text supports "either": §8.5 says "may sign with an old key or with an added one", and §4.4 lets a removed old key sign. Reproduced: a promotion consented to only by a key the same entry removes is accepted. "A key the member holds after the entry" is slightly safer, since a key being removed as stolen could otherwise consent. Low harm either way. | Yes, one sentence and a vector |
| 6 | Agree. | No |
| 7 | Agree. | No |
| 8 | Agree. §2.1 requires validity before use. | No |
| 9 | Agree. | No |
| 10 | Agree. | No |
| 11 | Agree. See F7 for the API hazard. | Wording in the §14 table |
| 12 | Agree. Not reusing the stored head to authorize is the safe choice. | No |
| 13 | Agree as fail-closed. The text says the head is rejected, not the bundle, and both readings authorize nothing. The vectors pin `reject`, so a second implementation that drops the head and accepts would fail them. | Yes, one sentence |
| 14 | Agree. | No |
| 15 | Agree. | One sentence, since a vector pins it |
| 16 | Agree. | No |
| 17 | Agree. Reject matches "the other is rejected", and not switching branch is safe. The own-entry rival staying pending is literal and harmless. Two settled rivals there are missed (F5). | Yes, a sentence in §13 |
| 18 | Disagree in part (F4). §15 supports storing an established unreadable rival whose parent is any accepted entry, and that is the safer reading. | Yes |
| 19 | Agree on canonical, closed, non-empty and the lengths. Disagree with "no limit on size" left unstated (F3). | Yes: closedness and a permitted cap |
| 20 | Agree. No vector exercises it. | No |
| 21 | Agree. A lower conflict replacing the stored pair drops the old pair, and the group stays frozen. | No |
| 22 | Agree. | No |
| 23 | Disagree that it only fills in (F2). §10 and §9.2 say more than the stored record of §14 can carry. | Yes |
| 24 | The reading is stricter than the text. By §11 and "a pending entry has no effect", a grant standing at the predecessor with a current head is live. Refusing is harmless, because the holder would omit the pending entry, but it is a refusal condition §11 does not list. No vector covers it. | Yes, either way |
| 25 | Agree. | No |
| 26 | Agree. No vector covers it. | No |
| 27 | Agree, literal and necessary: an exit receipt cannot be shown admissible on an entry the verifier cannot read. | No |
| 28 | Agree, literal. | One sentence in §9 |
| 29 | Agree. | No |
| 30 | Agree. | No |
| Retired witness and exit key | Yes, it is what §9, §9.3 and §13 say, and it is what the code does (F1). It is wider than the point as raised: with a past quorum's keys the sibling can be made at any later time, an unknown-kind entry stops verifiers for good, and a first-contact verifier can be forked. | Yes: §8.7, §9.1, §9.2 |

## 4. Vector coverage

All 74 slots have a file, 237 cases, and every step carries the six inputs, verdict, grant and stored record. The byte-level slots carry their intermediates. I found no expected verdict that contradicts the standard's text.

**Claim that does not hold.** `design.md` says every stage-2 reading "is exercised by a published vector". These are not:

- Gap 24: no case expects `log-pending`.
- Gaps 14 and 26: no pending case carries a head or a grant.
- Gap 20: no stored record holds both a conflict and an unsupported finding.
- Gap 21: no case has a lower conflict replacing a stored one.

**Rules of the standard with no case:**

- §14 step 2: `group` is not the XID, and `seq` is not prior plus one. `group-mismatch` and `seq-mismatch` are never expected. This is the largest hole.
- §4.4: actor not a member (`actor-not-member`).
- §13: key count not equal to signature count (`signature-key-count`).
- §5.4: 257 members (`limit-members`).
- §15: a founding entry of unknown kind (`founding-unreadable`).
- A non-canonical bundle with no stored record (`bundle-encoding`).
- `log-rejected`.

**Slots thinner than their row:**

- `reducer-rejections` promises one case per shape rule of §5.2. It lacks `keep` unsorted or duplicate, `drop` duplicate, `roles` duplicate, founding `roster` unsorted, and a member `xid` of the wrong length.
- `mechanism-unknown` covers `settle` only, not a founding `visibility`.
- `signed-entry-bytes` states "two signing orders give the same bytes" in a note, not a case.
- The `freeze-stored` note cites gap 22 where it means gap 21.

## 5. Checked and found sound

- **Ed25519 profile (§2.1).** One function, `key::ed25519_key`. Every key passes it before use: roster, witness and exit keys at parse, supplied keys in `signatures` and `unreadable`, and again in `receipt_verifies` and `check_head`. Verification is `verify_strict`. I found no path around it.
- **Quorum, guards, acceptance, limits, transitions (§4.4 to §8).** Read against the text. Approvals come only from keys in the prior roster, counted per member XID. Added keys never approve.
- **Receipts, exit and heads.** The key follows `by`. The exit path needs a policy entry that is witness-only by state comparison. A head is checked under the witness of the state after its sequence. Labels and transcripts match §9 and §10.
- **Stored record.** Every write follows a verified signature chain. The head is only raised, and unsupported takes the minimum. A stored finding governs every exit path, including undecodable bundles.
- **Parsing.** There is one decode entry point, `cbor::decode`, with an iterative pre-pass for length and depth and a re-encode check. The signed entry is rebuilt and compared byte for byte. Maps are closed and arrays strictly ascending. I found no two encodings of one accepted object.
- **Mutation run.** 109,446 single-byte mutants of the vector bundles and grant bodies gave no panic, no new stored finding or head, and no grant made live. The only accepts that changed were from damaging a rival that proved a conflict or unsupported finding.
- **Purity.** No verifier module references `build`, I/O, a clock, randomness or global state, checked by search and by reading.
- **Tests.** `cargo test -p identikey-group` passes.

**Not reached:** the wasm32 build, `scenarios.rs` and `vectors.rs` line by line (I read their outputs and helpers), the vendored `dcbor` internals beyond behaviour, and the second-language byte check the design calls for.

The scratch probes are outside the repository and can be rerun with `cargo test --offline -- --nocapture`:

- `/private/tmp/claude-501/-Users-dukejones-work-IdentiKey-identikey-core/f92e0f18-1165-47dc-b975-d96c3669a669/scratchpad/gprobe/tests/probe.rs` (F1, F4, F6)
- `/private/tmp/claude-501/-Users-dukejones-work-IdentiKey-identikey-core/f92e0f18-1165-47dc-b975-d96c3669a669/scratchpad/gprobe/tests/probe2.rs` (F2, F4, F5, gap 5, pending)
- `/private/tmp/claude-501/-Users-dukejones-work-IdentiKey-identikey-core/f92e0f18-1165-47dc-b975-d96c3669a669/scratchpad/gprobe/src/bin/mem.rs` (F3 chains)
- `/private/tmp/claude-501/-Users-dukejones-work-IdentiKey-identikey-core/f92e0f18-1165-47dc-b975-d96c3669a669/scratchpad/gprobe/src/bin/junk.rs` (F3 junk bundle)
- `/private/tmp/claude-501/-Users-dukejones-work-IdentiKey-identikey-core/f92e0f18-1165-47dc-b975-d96c3669a669/scratchpad/gprobe/src/bin/mut.rs` (mutation run)
