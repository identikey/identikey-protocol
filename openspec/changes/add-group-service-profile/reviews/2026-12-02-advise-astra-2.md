# Fresh architecture review: add-group-service-profile

> **ADVISE:** send-back
> **READER:** astra-arch-review
> **SPAWN:** /Users/dukejones/work/IdentiKey/identikey-protocol/.spawns/add-group-service-profile-advise-1796263534-85272-9314ca25

Reviewed contract: `809af7cc936412b723979c083d7edf5ac3d789d0` (`809af7c`). I would not yet let the four implementers build from this draft. The architecture is substantially repaired; three discrepancies between the operating invariants and the ordered route procedures still need correction. No verifier change or different service architecture is requested.

## Independent take, before design and tasks

1. Pin admission to an owner-supplied tip, with no publicly visible partial chain.
2. Distinguish the witness's register tip from its verifier record.
3. Keep unreadable evidence outside the settled chain.
4. Preserve later evidence intake after an unsupported finding.
5. Make a committed row sufficient to reproduce its receipt after a crash.
6. Serialize settlement, delivery, and heads against register changes.
7. Treat a missing own-key receipt as a key-wide recovery event.
8. Require the proposer's signature in every submitted proposal.
9. Reserve independence for personally known custody, retaining prior operator disclosures.
10. Accept operator-mediated admission as a tradeoff only if its trust and failure conditions are explicit.

This take was written before opening `design.md` or `tasks.md`, after the first review, amendment material, Why, relevant living-standard text, and initial reference-code inspection. This is a follow-up review with the supplied amendment summary, not a claim of blindness to the previous findings.

## (a) Disposition of the seven original required changes

| Original change | Ruling | Reason |
|---|---|---|
| 1. Protect witness initialization | Resolved | Section 6.3 requires an owner-supplied tip, verification of the complete bundle against that tip, and atomic admission. Public delivery cannot build an unserved group's prefix. The residual wrong-source and stale-tip trust is explicit. |
| 2. Separate unreadable evidence and preserve evidence intake | Resolved | Sections 3, 5.1, 5.2, 5.8, 6.2, and 6.7 keep checked unreadable entries outside the chain and retain readable ancestor processing. Register and verifier tips are explicitly distinct after a finding. |
| 3. Reservation lifecycle and concurrency | Resolved | Sections 6.1, 6.2, 6.4, 6.5, and 6.8 make the row the durable decision, couple state/tip changes atomically, and reproduce its receipt on reads and retries despite a subsequent finding or recovery. Named crash and race cases cover the original gaps. |
| 4. Mandatory recovery after an unknown own receipt | Partly resolved | The key-wide recovery rule and operator-only release conditions are correct. Ordered route branches still bypass that rule; required changes 1 and 2 below close those paths. |
| 5. Proposal merge and retry contract | Partly resolved | Proposer signature inclusion, standalone co-signature routing, and all-or-nothing merges are repaired. The non-founding settled retry still contradicts the newly stated result; required change 3 below. |
| 6. Founding delivery, statuses, catch-up | Resolved | Registrar founding placement and its response are explicit, witness delivery statuses are stated, and multi-entry catch-up proceeds in ascending order followed by a fresh nonce head. |
| 7. Independence inputs | Resolved | Only personally held outside keys in O yield `independent`; another member's word yields `on-word`. Durable H only grows from server answers, with removal requiring the person's explicit act. Exit custody remains a separate assessment. |

## (b) Amendment boundaries and steelman

**Admission outside the routes is implementable.** A witness implementer has the inputs, verification predicate, expected final tip, and atomic storage boundary needed for an administrative admission operation. A standardized administrative HTTP endpoint is unnecessary. Section 6.3 honestly states the trust in the owners' tip and the exposure from a stale one. This answers the original poisoning scenario without an alternative public bootstrap protocol. Founding is the stated exception to the general unknown-group refusal; see the non-blocking wording note below.

**Rows may grow under a finding while the record's tip stays fixed.** This is service storage, not acceptance of a new verifier tip. Each imported readable entry is checked against its readable predecessor; the record retains its findings and follows group §14.1. The append-only chain continues to reach that record, so later lower findings can be merged. Neither settlement of a new proposal nor a fresh head is allowed under the finding. Section 6.7's explicit delivery exception makes sense: importing evidence is different from making a new settlement decision.

**An unreadable rival beside an extendible registrar tip is sound.** The registrar stores evidence and does not declare a verifier verdict. A readable extension can be stored without pretending to apply the unreadable operation. A verifier that already stored unsupported keeps it; a fresh verifier judges the rival against the supplied chain and its own record, including retirement. That difference is already in group §§9.2, 13, and 14.1. A successor requiring the unreadable state is correctly refused.

**A row's own receipt need not be separate state.** With the retained signing key and fixed transcript fields, deterministic Ed25519 reproduces the signature. `crates/identikey-group/src/build.rs` supplies precisely this construction. The durable commitment may precede materializing the response without leaving a second recovery phase. Reads and retries can sign that already committed transcript under a finding without making a new decision. This is an internal witness invariant; an external verifier still requires the actual receipt bytes under group §9. The claim is conditional on retaining the key, as section 6.2 says, and does not override key destruction at retirement.

The strongest reading in the author's favor is to let the general rules override procedural shortcuts: enforce section 6.10 on every signing operation, inspect every unexpected own receipt, and honor section 8.1's settled retry exception before section 5.5's parent check. Those are sensible implementations. But the draft explicitly tells implementers to take the listed steps in order, and its new tests do not cover the recovery shortcuts below. Independent implementers should not have to invent these precedence repairs.

## (c) Preservation of the group verifier rules

The earlier unreadable-entry mismatch is repaired. I found no remaining amendment that requires a group verifier to apply a new rule: payloads, settlement checks, retirement, finding precedence, tip reachability, and head verification remain those of the group standard. In particular, seeding a witness's admission record is a service trust decision; it does not require ordinary XID-only verifiers to obtain a new trusted checkpoint. The witness's permanent refusal under a finding is an additional service obligation, not a new rejection condition for other verifiers.

The required changes below concern service safety and HTTP interoperability. They can all be satisfied without editing `identikey-group-v1.md` or the reference verifier. Reference `verify.rs` merges findings and returns the governed verdict before its later tip/head update, which supports the amended distinction between the register tip and the record's tip.

## (d) Earlier accepted rulings

All stand: one dCBOR codec; the route set; first-seen, append-only served chain; optional refusal of a retired rival with the now-explicit key-reuse caveat; the four-name, first-failure definition of an open proposal; and deferral of filled vector files. Named behavioral conformance cases remain sufficient for this profile, provided the remaining route contradictions are fixed and cases for them are added. Missing Python packages are irrelevant to this verdict.

## Required changes

### 1. Section 6.5 steps 2 and 4, and section 6.10: enforce key recovery for founding too

**Classification: blocking recovery / signing-safety contradiction.**

For an unserved group, step 2 sends a founding entry directly to step 6. It skips step 4's recovery check. Steps 6–9 then check office, approval, and expiry and write a row, without consulting recovery. A key already in recovery because of a lost register or an unexplained receipt in another group can therefore settle a new founding entry under the ordered recipe. This contradicts the key-wide stop and leaves the newly served group with a new decision under a key whose exclusive control is in doubt.

**Satisfy:** put the selected signing key's recovery check on every path that creates a settlement decision, including founding, while preserving retries from existing rows. State that a recovering key cannot acquire new groups by founding to escape its stop. Preserve the atomic key-wide gate against concurrent signing in other groups. Add a case: put K into recovery through group A, submit an otherwise valid founding entry for B naming K, expect `witness-recovering`, no row, and no new served group.

**Relation to first review:** repeats the substance of original change 4; this particular bypass is exposed by the amended founding branch.

### 2. Section 6.7 step 3 and its final paragraph: inspect an unexpected own receipt before returning `known`

**Classification: blocking recovery-detection gap.**

Step 3 returns `known` for any entry already in the chain. The missing-own-receipt check is explicitly placed only before steps 5 and 6. Consider a witness-only replacement E already held with an exit-key receipt. A caller delivers E with a valid receipt under the witness's own key K, for which the register has no row with K. Both kinds of receipt are admissible for that same entry. Step 3 returns before the receipt is examined, so K need not enter recovery even though the final paragraph defines precisely this as evidence of lost history or another signer. K can continue serving other groups. Importing the same entry under another receipt is harmless for replay but not for auditing the witness's signing history.

**Satisfy:** authenticate and evaluate an own-key receipt that could expose missing history before a known-entry shortcut discards it. Preserve the immutable existing row; do not replace the exit-settled row just to record the alarm. Specify a durable recovery transition even when no chain row or finding otherwise changes, and the response for this case. Add the exit-receipt/own-receipt duplicate case and assert that other groups under K cannot obtain new settlements or heads. Invalid claimed own receipts must not activate recovery. Apply the same safety invariant when administrative admission encounters unexplained own-key history; admission must not silently count as the operator's proof of complete history and exclusive control.

**Relation to first review:** repeats original change 4's mandatory recovery requirement; the duplicate early return is a newly identified way the amendment fails to implement it.

### 3. Section 5.5 step 2 versus sections 8.1 and 11: make a settled proposal retry return the promised result

**Classification: blocking HTTP interoperability contradiction.**

Submit a non-founding proposal E whose parent is P. Settle E and deliver it to the registrar, which now has tip E. Submit E again. Section 5.5 step 2 sees parent P rather than tip E and returns `parent-not-tip`. Only founding has a settled-entry shortcut. Section 8.1 instead requires 200 with the `settled` view, and `proposal-repeat-after-settle` requires the same. This discrepancy occurs on a routine successful request retry, without a crash or malicious input.

**Satisfy:** add a non-founding already-settled branch before current-tip and expiry checks, or consistently choose another retry contract throughout the route, retry table, and case. The stated 200/no-merge contract is reasonable. Define the lookup against retained settled entries or proposal views consistently with section 5.6's permission to forget proposal records. Keep a different entry at the occupied sequence on the superseded/refusal path. Exercise the retry immediately after settlement, after further chain growth, and after its original `exp`.

**Relation to first review:** repeats the retry qualification portion of original change 5. The proposer-signature and atomic-merge portions are resolved.

## Non-blocking notes

- Section 6.3's sentence that every route for an unserved group answers `unknown-group` should explicitly except founding via section 6.5. The intended exception is already stated at both ends; this is editorial, apart from required change 1's recovery gate.
- Section 9's assertion that a witness has no partial-chain state is too broad literally: an admitted stale tip and an outgoing witness not yet shown its exit are acknowledged examples of being behind. The achieved protection is that public routes cannot incrementally initialize an unserved group. Section 6.3 already states the residual risk honestly; use that narrower wording in section 9 too.
- Read the prohibition on new own-key rows under recovery/findings as prohibiting new settlement decisions. Section 6.7 expressly allows importing existing settlements. Naming this distinction in the general rules would make that exception easier to follow.

## Validation and handoff

Read the first review, the requested commit diff, amended draft sections and conformance cases, Why, the living-standard verifier and retirement rules, reference signing and verification code, then the design, task record, and spec delta. HEAD was `809af7c`. This is a textual contract review; no executable test run is needed to reproduce the ordered-branch contradictions above. The initial working tree already contained untracked `.beads.gate.lock`.

Only this review file was written. The fresh-advise task remains unchecked. No draft, design, living standard, product code, vectors, issue state, git index, or other task line was changed.
