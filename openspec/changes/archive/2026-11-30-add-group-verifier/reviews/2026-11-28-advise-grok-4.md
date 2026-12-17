# Advise: add-group-verifier (fourth pass)

> **ADVISE:** accept
> **READER:** grok-arch-review
> **SPAWN:** /Users/dukejones/work/IdentiKey/identikey-protocol/.spawns/add-group-verifier-advise-1795919180-11789-7a77c349

Commit accepted: `5e8f095eb3581daa0daba7869540f1a6d521d780` (`5e8f095`).

Text read: `docs/standards/identikey-group-v1.md` at that commit (§5, §5.2, §14, §14.1, §15, §17, §17.1), the diff `1dec1d3..5e8f095` of that file and of `crates/identikey-group/src/body.rs`, `peek_group_seq` as `successor` calls it, and the four `reducer-rejections` cases. `design.md` was opened only after the blind take. No other file was edited.

## Blind take

Written from the Why, from §5, §5.2, §14, §14.1, §15, and §17, and from `peek_group_seq`, before `design.md` was opened.

Pin `group` and `seq` as two comparisons. Compare `group` when the text key's value is a 32-byte string, and `seq` when the text key's value is an unsigned integer that fits in 64 bits. Neither comparison waits on the other field. No other key of the map, a key that is not text included, hides a field that is already in shape. The founding entry stays off this path: a founding body that carries either key is `shape-unknown-key` at step 3. A short `group` is never `group-mismatch`, and a `seq` that is not an unsigned integer is never `seq-mismatch`. A 31-byte `group` beside a wrong `seq` is `seq-mismatch`. A wrong `group` beside a `seq` that is text, and a wrong `group` beside a key that is not text, are `group-mismatch`. The right `group` and `seq` beside a key that is not text is `shape-unknown-key`. When both comparisons fail, either name may be reported. The reference lookup follows that, because `Fields::of` no longer drops the map on a key that is not text. Tradeoff: two fields that are both out of shape are two faults of step 3, and §14 already leaves the name inside one step unfixed. The predecessor digest on a walk that stopped early is still one clause short. I would not hold the standard for either.

## After the design

The take stands. Design gap 1 recorded the reading the crate takes: step 2 reads `group` and `seq` where they are well typed and leaves the rest to step 3, and called that a fill-in. The amended §14 states that reading, and it states the case gap 1 left out, a key that is not text. An implementer builds from §14. The gap note does not ask for another sentence.

## (a) L1

Resolved. The five points asked for are the list under "Step 2 reads `group` and `seq` this way, and no other." The numbered step 2 still states the identity claim. The list is the rule for when each comparison runs. `peek_group_seq` looks up each text key on its own and returns a group only from `bytes32` and a seq only from `as_unsigned`. `successor` reports `group-mismatch` or `seq-mismatch` for whichever of those is present and wrong, and it does not run on the founding entry. `read_found` reports an extra key as `shape-unknown-key`.

The three bodies from the third review, and the other ways the two fields can be absent or malformed, now have one name whenever the first failing step breaks one rule. The reference verifier, the independent checker, and the four cases agree on that name.

| Body, after the founding entry | Name |
|---|---|
| `group` is 31 bytes, `seq` is an unsigned integer and is not the prior seq plus one | `seq-mismatch` |
| `group` is 32 bytes and is not the XID, `seq` is absent, negative, text, or otherwise not an unsigned integer | `group-mismatch` |
| `group` is 32 bytes and is not the XID, `seq` is the right unsigned integer, and the map has a key that is not text | `group-mismatch` |
| `group` and `seq` are right, and the map has a key that is not text | `shape-unknown-key` |
| `group` is 31 bytes, `seq` is the right unsigned integer, and nothing else is wrong | `shape-length` |
| the text key `group` is absent, `seq` is the right unsigned integer | `shape-missing-key` |
| `group` is present and not a byte string, `seq` is the right unsigned integer | `shape-type` |
| `group` is the XID as 32 bytes, `seq` is absent | `shape-missing-key` |
| `group` is the XID as 32 bytes, `seq` is not an unsigned integer | `shape-type` |
| the text key `group` is absent, `seq` is an unsigned integer and is wrong | `seq-mismatch` |
| the body is not a map | `shape-type` |
| a founding body carries `group` or `seq` | `shape-unknown-key` |

A `group` of 33 bytes is the same rule as a `group` of 31 bytes. An unreadable entry does not reach the list: after step 1 it gets the four checks of §15. A malformed policy still reaches step 2, so a wrong 32-byte `group` on it is `group-mismatch`.

The four cases in `reducer-rejections.json` are the first, third, and fourth rows that can share a step with another fault, plus the worked `seq` that is text. Their expected reasons are `seq-mismatch`, `group-mismatch`, `group-mismatch`, and `shape-unknown-key`. The checker's two conditions are independent, and a key that is not text stays in the map. `check_group_v1.py` on that file reports 50 verdicts and 0 failures. The checker's comment above those conditions still paraphrases the old sentence. The conditions themselves match §14.

The freedom left is two faults inside one step, which §14 already states. Both comparisons failing may be `group-mismatch` or `seq-mismatch`. The reference reports `group-mismatch`, because it tests `group` first. A wrong parent beside either comparison is the same freedom: the parent hash is step 2 whether or not `group` is in shape. Two fields that are both out of shape are two faults of step 3, so a 31-byte `group` with `seq` absent may be `shape-length` or `shape-missing-key`. The reference hits the length first and the checker hits the missing key first. Both conform. No vector names a reason for a step that breaks two rules.

## (b) N2

Confirmed, and still not owed.

§17 still says the predecessor digest is null when the bundle's chain does not reach it, for `unsupported` and for a conflict, and null for every other rejection. The four new cases are other rejections, and each has `state_digest` null. §14 still leaves the entries after a rejected entry unread, and the record still does not keep a state digest. `governed` still takes the predecessor from the captures this walk stored. A sentence that "reached" means settled by this walk would stop the other reading. It is the same clause as last time. An implementer can build without it.

## (c) §14, §14.1, §15, §17

The edit contradicts nothing else there.

The list sits under the three points that fix which step a fault belongs to. It does not move the parent hash, `kind-position`, `founding-unreadable`, `mechanism-unknown`, or the XID out of step 2, and "and no other" is the way `group` and `seq` are read. Step 4's added-key sentence is unchanged. An unreadable entry still skips steps 2 to 8, so the list does not pull one into `group-mismatch`. §15's four tests, and the names for a malformed policy, are unchanged. A key that is not text inside `mech` is still the unreadable test, decided before step 2.

§14.1 is unchanged. A rejection at step 2 still leaves the record as it was. The §17 row for `reducer-rejections` names the same four situations as the examples in §14 and points back at §14 for which step-2 name. §17.1's glosses, "`group` is not the XID" and "`seq` is not the prior `seq` plus one," are what those names report once the comparison has run.

## Notes, not required

N2, as above. One clause in §17 when that section is next touched.

The checker's comment at the step-2 conditions still says the comparison runs when the map holds them in their shape. The code compares each field on its own. A later edit of that comment should follow the code, which already matches §14.

## Verdict

Accept `5e8f095`. L1 is resolved. N2 can wait. An implementer can build from the standard as it stands.
