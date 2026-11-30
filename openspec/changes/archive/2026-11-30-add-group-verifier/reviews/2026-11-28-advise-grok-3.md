# Advise: add-group-verifier (third pass)

> **ADVISE:** send-back
> **READER:** grok-arch-review
> **SPAWN:** /Users/dukejones/work/IdentiKey/identikey-protocol/.spawns/add-group-verifier-advise-1795918289-92488-871f754d

Commit under review: `1dec1d36f3bfb487cc1fdc8ea6759f98469eed86` (`1dec1d3`). Not accepted.

Text read: `docs/standards/identikey-group-v1.md` at that commit, and the diff `eaff0e7..1dec1d3` of that file. The working copy matches the commit. `design.md` was opened only after the blind take. No other file was edited.

## Blind take

Written from the Why, from §5, §5.2, §9.2, §14, §14.1, §15, and §17, before `design.md` was opened.

Pin the reason name when the failing rules sit in different steps. This amendment's job is that name. Pin `group` and `seq` as two comparisons, each run only when that field is in shape, so a 31-byte `group` is `shape-length` and a `seq` that is not an unsigned integer is never `seq-mismatch`. Refuse a sentence that can be read as comparing both or comparing neither. A body with one field in shape and the other not is then either a step-2 name or a step-3 name, and two verifiers will not agree. Refuse to let another key of the map hide a `group` that is already a 32-byte string: that fault is step 2, and an unknown key is step 3. Step 2 passing a field that is out of shape does not accept the entry. Every readable successor body still requires both fields at step 3. The open digest on a stored finding, when the walk stopped early, authorizes nothing and is not stored. Tradeoff: leaving that digest unstated lets two verifiers differ on a history field no vector covers. I would rather one sentence now, and I would not hold the standard for it if the step-2 rule were exact.

## After the design

The take stands. Design gap 1 already records the reading the crate takes: step 2 reads `group` and `seq` where they are well typed and leaves the rest to step 3, and calls that a fill-in because only a multi-fault reason changes. That was true while the order inside a step was unfixed and the step a fault belonged to was not. This amendment makes the step normative. A fault that one reading places in step 2 and the other in step 3 is no longer a fill-in. Gap 1 does not mention a map whose key is not text, and it does not answer the stored-finding digest. Nothing there is a reason to keep the sentence as it is.

## (a) Verdict and stored record

None of the four edits changes accept, pending, conflict, or reject, and none changes the stored record.

- The header and the removed §17 paragraph say the vector files follow the amended text. That claims the files match. It does not change a rule.
- "Compared as bytes" is the order already required for equal-length digests. The pair stored for more than two settled entries does not change.
- Putting a fault in a numbered step changes which reason is reported when two rules fail in different steps. The entry is still rejected. A rejection at §14.1 step 2 still leaves the record as it was. The added-key sentence matches §4.4 whenever the transition succeeds: the keys in `set` that are not old are the keys of the roster after the entry that are not old. When the transition fails, step 4 can reject before step 5. Both are rejections, and nothing is stored.
- §15's names for a malformed policy do not change the tests that decide malformed, unreadable, or readable. A malformed entry is still rejected as evidence and still stores nothing. Ordering the four checks does not change whether all four hold.
- §17's `seq` and `state_digest` are fields of the verdict. `tip-rollback` and `head-rollback` now say `seq` is null. `unsupported` now says `state_digest` is null when the chain does not reach the predecessor. The record written for those rejections is the record §14.1 already leaves in place.

## (b) Step 2, `group` and `seq`

The rule is not exact. Two readings of one sentence report different names, and both of those readings disagree with the reference verifier on a further body.

The sentence says step 2 compares `group` and `seq` only when the body is a map that holds them in their shape, a 32-byte string and an unsigned integer, and otherwise passes on that point. "Them" is collective: both fields in shape, or neither comparison. The 31-byte example fits that reading only when `seq` is not itself a step-2 failure.

The reference verifier compares each field on its own. `peek_group_seq` (`crates/identikey-group/src/body.rs`) returns a group only when `bytes32` succeeds and a seq only when `as_unsigned` succeeds, and `successor` (`check.rs`) reports `group-mismatch` or `seq-mismatch` for whichever of those is present and wrong.

These bodies get two names.

| Body, after the founding entry | Collective reading of §14 | Reference verifier |
|---|---|---|
| `group` is 31 bytes, `seq` is an unsigned integer and is not the prior seq plus one | step 3, `shape-length` | step 2, `seq-mismatch` |
| `group` is 32 bytes and is not the XID, `seq` is absent, negative, or text | step 3, `shape-missing-key` or `shape-type` | step 2, `group-mismatch` |
| `group` is 32 bytes and is not the XID, `seq` is the right unsigned integer, and the map has a key that is not text | step 2, `group-mismatch` | step 3, `shape-unknown-key` |

The third row is the same under a distributive reading. `Fields::of` (`cbor.rs`) refuses a map on the first key that is not text and `peek_group_seq` then returns nothing, so the verifier never compares a `group` it was able to see. The new sentence says a map that holds a 32-byte `group` is compared. A key that is not text is a step-3 fault. Step 2 runs first.

A 31-byte `group` with a well-typed, correct `seq` is `shape-length` under both readings and under the verifier. That is the disagreement the checker found, and the example settles it. It does not settle the three rows above.

There is no accept path through the gap. A readable successor body is `RosterBody`, `PolicyBody`, `DelegateBody`, or `RevokeBody`, and each requires `group` as 32 bytes and `seq` as an unsigned integer (§5, §5.2). Step 3 still rejects a field step 2 skipped. The founding entry is not on this path: §14 still checks the founding entry by the entry-hash and the parent count, and a founding body that carries `group` or `seq` is an unknown key. The risk is the name only. The name is what this amendment made normative.

Inside one step the order stays unfixed. Both fields in shape and both wrong may be `group-mismatch` or `seq-mismatch`. A wrong parent beside either of those is the same, because the parent hash is step 2 whether or not `group` is in shape. Those are the rule §14 already states. They are not the split above, which crosses steps.

## (c) §14.1, §9.2, and §15

Nothing in the diff contradicts those rulings.

The bytewise pair is the pair §14.1 already stores, and §9.2 still merges that finding before the tip can refuse the bundle. Step 2's identity checks are checks of one entry. They do not read rivals, and they do not move the walk's stop. An unreadable entry still skips steps 2 to 8, so a short `group` on an unreadable entry is not `shape-length`. The added-key sentence is how step 4 gets the keys §4.4 defines without applying step 5. It does not change which keys count once the transition has succeeded.

§15's four tests are still applied in the same order, and the first that fits is still the classification. The new names match that order: `shape-type` when the body or `policy` is not a map, `shape-missing-key` when `policy`, `mech`, or `visibility` is absent. Both absent is still one name. A `mech` whose encoding is not the 59 bytes, or a `visibility` other than `"public"`, is still unreadable, including when the other is absent. The four checks of an unreadable entry are a different list, and ordering them does not reorder the classification.

## (d) Stored finding, walk stopped early

It can wait.

§17 says the predecessor digest is null when the bundle's chain does not reach it. §14 says the entries after a rejected entry are not read. The record does not keep a state digest. The only digest an implementer can report without reading past the stop is the one this walk settled. Unread entries in `entries` have not been reached. That is what the reference verifier does: `rejected` asks `governed` with the captures the walk stored, and a predecessor it did not settle is null (`verify.rs`).

The other reading, that a long enough `entries` array reaches the predecessor even when the walk stopped, asks for a digest the walk is forbidden to compute. I do not think that reading survives §14. A sentence that said "reached" means settled by this walk would stop it being argued. No published vector covers the case. The field authorizes nothing and is not stored. An implementer can build without that sentence.

## Required changes

### L1. One step-2 rule for `group` and `seq`

- **Section:** §14, the bullet that says step 2 compares `group` and `seq` only when the body holds them in their shape.
- **Classification:** normative reporting. It does not change the four verdicts or the stored record. It changes the reason name. The steps are ordered, so the name is part of conformance.
- **What is wrong:** the sentence has a collective reading and a distributive reading, and they assign different steps to the first and second bodies in the table in (b). On the third body both readings say `group-mismatch` and the reference verifier says `shape-unknown-key`. An implementer cannot tell which name the standard requires.
- **What would satisfy:** replace that sentence with all of the following, and no less.
  1. The comparison is for an entry after the founding one. The founding entry does not carry `group` or `seq`. A founding body that carries either is `shape-unknown-key` at step 3, not `group-mismatch` or `seq-mismatch`.
  2. The two fields are compared independently. Step 2 compares `group` when the body is a map and the value of the text key `group` is a byte string of 32 bytes. It compares `seq` when the value of the text key `seq` is an unsigned integer that fits in 64 bits. Any other key of the map, including a key that is not text, does not suppress either comparison.
  3. A field that is absent, or not that shape, is not a step-2 fault. Step 3 reports it. A `group` of 31 bytes is never `group-mismatch`. A `seq` that is not an unsigned integer is never `seq-mismatch`.
  4. When both comparisons fail, either name may be reported. That is the rule §14 already gives for two faults in one step.
  5. The reference verifier follows the sentence. `peek_group_seq` today returns nothing for the whole map when `Fields::of` sees a key that is not text. That is the third row, and it would no longer conform.

## Notes, not required

N1. §15 says the four checks are taken in order and the first that fails is the one reported. Inside check 2 the order is still unfixed: `signature-key-count`, `key-repeated`, `actor-not-member`, `actor-not-signer`, and `signature-invalid` can share one entry. The same rule as inside one step of §14 covers it. A failing rival is still ignored, and the verdict still says nothing about the group. The word "reported" is the chain's rejection, not the rival's.

N2. The digest in (d). One clause in §17, "reached means settled by this walk", is enough when §17 is next touched. It is not owed before an implementer builds.

N3. A name with no number is the last entry of the step's bundle, and a number counts from 0, by sequence. The vectors use `entry_hash_0` and `state_digest_0`. The example that starts at `entry_hash_1` is sequence 1.

## Verdict

Send back for L1 only. (a), (c), and (d) do not block. With the step-2 sentence replaced as L1 asks, an implementer can build from the standard. As `1dec1d3` stands, a body whose `group` is short and whose `seq` is a wrong unsigned integer has two conforming names.
