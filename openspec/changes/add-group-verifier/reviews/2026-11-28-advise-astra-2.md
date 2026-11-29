# Fresh advise: add-group-verifier, step 2 clarification

> **ADVISE:** accept
> **READER:** astra-arch-review
> **SPAWN:** /Users/dukejones/work/IdentiKey/identikey-protocol/.spawns/add-group-verifier-advise-1795919180-11794-284ffcb7

Accepted contract: `docs/standards/identikey-group-v1.md` at **5e8f095eb3581daa0daba7869540f1a6d521d780** (`5e8f095`). An implementer can build from this standard. Required changes: none.

## Independent take

Written from the proposal, living standard and cited code before opening design.md or prior reviews; reproduced here from the blind pass. tasks.md was not opened.

1. Pin step 2 eligibility to each field’s own type and length.
2. Refuse any rule that lets malformed `group` suppress a valid-shaped `seq` comparison.
3. Refuse the converse suppression by malformed `seq`.
4. Pin lookups to exact text keys, independent of unrelated map keys.
5. Keep missing fields and invalid shapes subject to mandatory step 3 rejection.
6. Keep founding bodies outside these comparisons and reject their extra keys.
7. Preserve step 1 precedence and the existing freedom within each step.
8. Preserve §15’s separate path for unreadable entries.
9. Require unchanged chain stopping, rival eligibility, verdicts, and stored records.
10. Accept the tradeoff of flexible same-step diagnostics while fixing cross-step precedence.

## (a) Exact field rule; unchanged decision and record — pass

The new §14 text resolves the collective-versus-independent ambiguity. For a readable successor that reaches step 2, each field independently falls into exactly one of these classes:

| Field | Shape allowing comparison | Otherwise |
|---|---|---|
| `group` | Value under the text key is a byte string of exactly 32 bytes | Absent: step 3 missing key. Other type: step 3 type. Byte string of another length: step 3 length. |
| `seq` | Value under the text key is an unsigned integer fitting in 64 bits | Absent: step 3 missing key. A value outside the required type/range: step 3 shape. |

A qualifying value equal to the expected value passes its comparison; a qualifying unequal value fails step 2. No other key suppresses either lookup. A non-map body permits neither lookup and fails shape at step 3. Tagged values do not acquire the shape of their contents. Noncanonical encodings fail step 1 before this rule applies. The text therefore covers absence, wrong type, wrong length and unrelated/non-text keys without an unassigned case.

If either comparison fails, step 2 wins over a malformed other field or an unknown key. If neither fails, shape faults remain at step 3. If both comparisons fail, either mismatch name is allowed. This is exact assignment to steps, not a new promise of unique diagnostics for every multi-fault body: the existing within-step freedom also covers a wrong parent alongside a mismatch, or multiple shape faults at step 3.

The amendment changes diagnostic precedence, not the set of valid entries. Every newly earlier mismatch was already a rejection, whether previously reported as a mismatch or a shape error. A chain still stops at the same entry. Under §14.1 step 2 a rejected chain contributes no findings and preserves the record; a stored finding still governs at step 4. A rejected rival remains ineligible and ignored. Thus there is no change to accept/pending/conflict/reject decisions, the authenticated evidence available for merging, or stored bytes. The reason name can change; it is part of reporting conformance.

## (b) No accept path — pass

All four readable successor body schemas in §5 require both fields, with §5.2 requiring the relevant byte length and unsigned 64-bit integers. Step 2’s decision not to compare an absent or malformed field does not waive step 3. If an earlier fault already rejects the entry, step 3 need not run; otherwise it must reject the skipped invalid field. An unrelated non-text key likewise remains an unknown key even when both identity comparisons pass.

The reference change agrees: `peek_group_seq` now looks directly in the map, independently using `bytes32` and `as_unsigned`, instead of letting `Fields::of` suppress both lookups. `successor` compares those values before its typed body readers. Those readers still require the common fields and enforce closed maps. Founding bodies do not use these comparisons and their closed schema excludes `group` and `seq`.

## (c) Compatibility with §§14, 14.1, 15 and 17 — pass

- **§14:** The rule specializes the existing identity step without moving envelope/encoding checks, parent checks, transition checks or the founding identity check. Founding extra keys belong to step 3, subject to the existing precedence of earlier failures.
- **§14.1:** No merge, finding selection, rollback, tip or head rule changes. Earlier diagnostic selection within an already rejected entry cannot turn that evidence into a stored finding.
- **§15:** The explicit unreadable-entry exception still bypasses steps 2–8. This clarification must not be applied to an unreadable entry’s uninterpreted body. The classification and four establishment checks are unchanged; in particular the edit does not introduce shape rejection on that path.
- **§17:** The four added cases each have one failing rule in their first failing step. Their expected names are respectively `seq-mismatch`, `group-mismatch`, `group-mismatch`, and `shape-unknown-key`. The published JSON agrees; all four reject at sequence 1 and retain the empty record (`a1617601`). They do not conflict with the allowance for multiple faults within one step.

## Comparison and steelman

Design gap 1 anticipated independent typed reads, but its historical account was not enough to specify cross-step reporting. The strongest argument against requiring this amendment is that all readings already reject and store the same record. That does not answer §14’s normative first-failing-step rule or §17’s named conformance outcomes. Grok L1 correctly identified a blocking reporting ambiguity, and my earlier non-blocking observation about same-step freedom did not cover it.

The strongest objection to the revised rule is that extracting fields from a map already known to violate its closed schema adds work solely to choose a diagnostic. That is a defensible cost of the established step order: these are bounded field inspections, not permission to apply malformed state. The revised prose explicitly answers the independent take, and the code change removes the third divergent reading caused by non-text keys. L1 is satisfied.

## Required changes

None.

## Non-blocking notes and validation scope

The packet’s phrase “only freedom” is understood for the two field comparisons in isolation. The standard intentionally retains other same-step choices; it does not promise a unique report when, for example, a wrong parent accompanies a wrong group. This is not a defect introduced by this amendment.

Validation was a textual protocol review of the specified `1dec1d3..5e8f095` diff, surrounding normative sections, the relevant body/check/parser code, design gap 1, the earlier Astra ruling and Grok L1, and inspection of the four published vector expectations. HEAD is the accepted commit and the reviewed standard/body working copies match it. I did not execute the verifier or independent checker; the packet’s checker result is not claimed as a run by this reader. Only this review file was written. No tasks, product files, change banners, git index or git history were modified.
