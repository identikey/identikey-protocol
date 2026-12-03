# Third architecture review: add-group-service-profile

> **ADVISE:** send-back
> **READER:** astra-arch-review
> **SPAWN:** /Users/dukejones/work/IdentiKey/identikey-protocol/.spawns/add-group-service-profile-advise-1796264714-3380-58028736

Reviewed contract: `b2dbbecd507d5944056b2d8b755502ef83cbeae3` (`b2dbbec`). The three specific required changes from the second review are resolved. I would not yet let the four implementers build from the draft: one remaining disagreement between the ordered delivery procedure and the receipt-inspection invariant needs correction. It is a decoding-boundary instance of the same class, not a request for a different architecture or verifier.

## Independent take, before design and tasks

1. Pin the group standard as the sole authority for verifier acceptance.
2. Pin exact signed bytes and domain-separated receipt transcripts.
3. Require durable settlement records before signatures can escape.
4. Require retries to recover the original decision across expiry and chain growth.
5. Refuse any branch that signs while its key’s durable history is uncertain.
6. Inspect verifiable own-key receipts even when the enclosing entry cannot settle.
7. Keep service recovery distinct from a verifier’s permanent findings.
8. Preserve first-seen chain continuity and the standard’s retired-evidence rules.
9. Treat witness admission as an operator action without adding approval powers.
10. Accept reduced availability during recovery as the tradeoff for preventing contradictory signatures.

These ten lines were written in the review conversation before opening design.md or tasks.md, after reading Why, relevant living-standard text, and reference check/settlement code. The supplied packet already described prior findings and amendments; this is not a claim of ignorance of that packet.

## (a) The three second-review requirements

| Requirement | Ruling | Evidence |
|---|---|---|
| U1: founding must take the recovery gate | Resolved | Section 6.5 step 2 exempts founding only from service membership; step 5 explicitly checks its signing key’s recovery. Step 11 rechecks recovery atomically with the decision, including recovery begun in another group. Sections 6.1 and 6.10 and cases `recovery-founding` and `recovery-race` agree. |
| U2: inspect before known-entry return, and inspect admission | Resolved for the specified paths | Section 6.7 step 2 precedes step 6’s `known` return. The immutable exit-settled row remains unchanged while an unexplained own-key receipt starts durable recovery. Section 6.3 inspects chain and rival receipts before acting on admission; importing history is not permission to leave recovery. Cases cover known entries, another receipt time, invalid claims, and admission. Required change 1 below is a separate early-return instance of the same invariant. |
| U3: settled non-founding proposal retries | Resolved | Section 5.5 step 2 and section 5.7 step 1 look up settled entries before parent and expiry. Section 5.6 retains settled entries independently of proposal retention. Section 8.1 and `proposal-repeat-after-settle` agree for immediate retries, further growth, and elapsed expiry. |

## (b) Literal route walk and table audit

**Settle, 6.5.** After operator access and decoding, service membership and parent lookup precede row lookup. Those early refusals make no decision and receive no receipt. Existing own-key rows reproduce the committed transcript before recovery and finding gates; another key’s row yields `sequence-settled`. Founding proceeds through recovery, finding where applicable, office, approval, clock, and the atomic write. No founding jump bypasses recovery. A loser retries row lookup, while a successful new decision rechecks recovery and findings inside its write. The group serialization and per-key recovery serialization close the race across groups.

**Head, 6.6.** Decode, service membership, recovery, finding, and office all precede signing. Section 6.1 and step 6 serialize the actual signature with recovery and the group’s register, so passing a gate earlier does not authorize a later signature after recovery begins elsewhere. No receipt is supplied; the omitted gates have no work here.

**Delivery, 6.7.** Once step 2 runs, inspection precedes entry rejection, unknown group, unknown parent, founding mismatch, `known`, failed settlement validation, import, and rival handling. Imported rows make no new decision; permitting them under recovery or a finding is correct. Findings merge under group §14.1 while the register may grow separately. The remaining bypass is step 1’s full `Settled` shape gate: see required change 1.

**Read, 6.8.** G0/G1/G3/G5 suffice. A returned receipt reproduces a row, including during recovery or under a finding. It is not a new decision. Unknown-group and unknown-sequence returns need no signing-safety gate.

**Custody, 10.2, and service discovery, 2.3.** Neither receives receipts nor signs group evidence. Their decoding/access checks do not require recovery or finding checks.

**Admission, 6.3.** The already-served-group refusal avoids reading a replacement bundle; delivery remains the evidence path. For an eligible admission, inspection applies to every chain and rival receipt before the admission verdict is acted on. Rule 11 requires recovery to persist even when admission fails; successful admission imports all rows atomically and does not release recovery. Admission is serialized with the group’s routes. Its trusted tip remains an operator input, not an additional verifier rule.

**Registrar, 5.5/5.7/5.8.** Settled lookups now precede the relevant stale-parent and expiry refusals. Signature merges and chain/proposal changes are all-or-nothing under 5.2 rule 8. A registrar’s duplicate delivery may disregard the replacement receipt because it has no signing key whose history it must audit. Founding, extension, rival, and retired-evidence outcomes are explicit.

**Design table.** The substantive recovery, finding, retry, and atomicity cells agree with these walks, except the 6.7 step-1 row. That row equates “the body is not a Settled” with “there is no receipt to find”; this implication is false. The table consequently does not establish closure of the class. “Same” retry cells are understood under section 8.1’s unchanged-state qualification, not as promises across intervening mutations.

## (c) New consequences of the amendments

- **Inspection before service membership is justified.** Recovery requires actual verification under a held key, using the path XID, entry hash, candidate sequence, receipt time, and either existing domain label. Merely naming a key, changing `by`, changing the group, or inventing a sequence does not produce a verifying signature. A real unexplained signature demonstrates missing history or another signer even if the enclosing entry is invalid, retired, or for an unserved group. The stop properly applies to that key across groups, not to every key of the operator.
- **A body sequence without a known parent is useful evidence, not authorization.** Testing it establishes that the key signed that transcript. It does not establish that the entry is approved, that the sequence is correct for its parent, or that it may be imported. The later parent and settlement checks still decide those questions. Trying both labels also does not turn an exit receipt into a witness settlement record.
- **Recovery before a finding is coherent.** It chooses the service error without erasing the group finding or altering group §14.1’s verifier verdict. Delivery keeps merging findings; after recovery ends, the permanent finding still prevents new decisions and heads. Existing-row responses remain available.
- **The exit-only consequence is real.** A recovering key cannot make the new settlement decision needed for an ordinary replacement. Group §9.4 supplies the alternative receipt only for a witness-only replacement, with the policy approvals still required. With no usable exit, new changes and fresh heads remain unavailable while recovery persists. Already committed rows remain returnable. This is an availability consequence of the service’s safety obligation, not new authority to bypass the group rules.
- **The stated detection limits are acceptable.** An unread request cannot be inspected; no entry hash means no transcript; an opaque unreadable body and absent chain parent can leave no sequence to test. Detection is not proof of complete history. These limits do not justify ignoring a receipt merely because an otherwise readable enclosing map violates a closed-shape rule.

## (d) Group verifier preservation

I found no amendment that requires a group verifier to change its acceptance rules. The new gates govern service behavior and key use. The group standard still determines approved versus pending, admissible receipt key and label, expiry at the receipt’s time, unreadable evidence, retirement, findings, stored-tip continuity, and head verification. Reference `check.rs` separates approval from settlement; `settle.rs` checks the existing domain-separated transcripts and admissible keys. Diagnostic verification under a held key is explicitly distinct from that settlement check. The single clock reading fixes the service’s decision time without changing replay or imposing a receipt-versus-verifier-clock test.

## (e) Earlier rulings

All five previously resolved original changes remain resolved: initialization protection (T1), unreadable evidence and continued intake (T2), committed-row lifecycle (T3), founding delivery/statuses/catch-up (T6), and independence inputs (T7). The proposer-signature and atomic-merge repairs also stand, with U3 now completing the specified retry repair.

The earlier accepted choices still stand: one dCBOR codec; the route set; first-seen append-only served chain; optional refusal of retired rivals with the key-reuse caveat; the four-name, first-failure definition of open proposals; witness admission as an operator act; and deferring populated vector files while naming behavioral conformance cases. No missing Python dependency counts against this review.

## Required changes

### 1. Sections 2.1, 6.4 G1/G2, and 6.7 step 1: separate receipt extraction from full shape rejection

**Classification: blocking recovery-detection / ordered-procedure contradiction.**

Take a delivery with a valid `op`, its keys, and an unexplained receipt that verifies under held key K at the body’s sequence. Add one unknown outer map key. Section 2.1 requires rejection because `Settled` is closed; section 6.7 step 1 says the body must be a `Settled` and otherwise returns `malformed`. Following that step literally returns before step 2 and never enters recovery. Yet the receipt, time, entry hash, and sequence are all available. Section 6.4 says G1 precedes G2 only enough to find a receipt, and section 6.7’s final ordering paragraph permits an early malformed return only when no receipt can be found. These instructions give different procedures for the same bytes. An invalid or missing unrelated `keys` field presents the same boundary problem.

**What satisfies this:** make the ordered delivery procedure first extract enough well-typed fields to attempt rule 11, inspect and durably enter recovery when warranted, and only then apply remaining closed-map/shape rejection. Alternatively state a precise narrower inspection boundary consistently throughout, but do not describe every non-Settled map as lacking a testable receipt. Preserve the eventual `malformed` response and prohibit importing malformed input. Apply the same distinction wherever admission parses receipt-bearing containers. Correct the design-table cell and add a case with an unexplained valid own-key receipt plus an extra outer field: `malformed`, no imported row, K durably recovering; a forged receipt must not activate recovery.

**Relation to earlier reviews:** repeats original T4’s recovery-detection invariant and the class identified by U2. The exact known-entry and admission-own-history paths named in U2 are repaired; this is the earlier shape-return boundary, not a claim that those repairs failed.

**Steelman:** the general G1 qualification and the final “no return” sentence clearly express the intended safe behavior. An implementer can follow them by decomposing step 1. However, the step explicitly requires a complete `Settled` before inspection, and the supporting table endorses that early return. As with the earlier reviews, four independent implementers should not have to repair an ordered recipe by overriding one of its steps. Splitting extraction from validation makes the already chosen design executable.

## Non-blocking notes

Older explanatory design sections F8/F9 still use broader shorthand about own-key rows and the record’s tip. The amended draft and the later audit table correctly distinguish imported rows, new decisions, and a verifier tip frozen under a finding. Those explanations can be synchronized editorially; they do not require another architectural choice.

## Validation and handoff

Read the requested `809af7c..b2dbbec` draft diff, amended sections in place, conformance cases, second review, Why, relevant living-standard rules, reference check/settlement code, then design/tasks and the spec delta. This is a textual protocol review; the counterexample follows from the shape and gate ordering and needs no product-code test or new vector file to establish it.

Only this review file was written. Fresh advise remains unchecked. No product code, draft, design, delta, living standard, vector, issue state, or git index was changed. The initial working tree contained untracked `.beads.gate.lock`.
