# Fresh advise: add-group-verifier

> **ADVISE:** accept
> **READER:** astra-arch-review
> **SPAWN:** /Users/dukejones/work/IdentiKey/identikey-protocol/.spawns/add-group-verifier-advise-1795918338-93763-4c747312

Accepted contract: `docs/standards/identikey-group-v1.md` at **1dec1d3**. This is a fresh reader verdict on the standard, not an implementation audit or user approval of the three proposals. Only this review file was written.

## Blind take — written before reading design.md

1. Historical baseline: sections 9 and 10 at 168cc80; these concerns are independent of the author's rulings.
2. Replacement removes authority in the new state, not the ability to sign against historical states.
3. A retired witness alone can refresh an old prefix and backdate receipts on previously approved entries.
4. Historical member quorum plus historical settlement authority can manufacture a competing settled branch after retirement.
5. A retained exit key can settle only qualifying witness replacements, but historical policy approval remains the relevant test.
6. First contact cannot distinguish a concealed replacement from a genuinely current old prefix using the XID alone.
7. A verifier holding the real chain can reject rollback, yet authentic historical sibling evidence can permanently freeze it.
8. Remembering only the highest head can forget a verified revocation beyond that head; settled progress needs durable retention.
9. Durable per-XID conflict and unsupported findings must survive calls, with explicit precedence and authenticated update rules.
10. Work needs bounded bytes, signatures, state and nesting; the tradeoff is finite evidence capacity and availability against historical-key attacks without an anchor.

## Independent rulings — written before reading either Grok review

**Verdict: accept.** An implementer can build from the standard at 1dec1d3. No required changes. I read the historical settlement/freshness contract first, wrote the ten-line take above, then read the amended contract, the thirty gap readings and A1–A10/B/C, and the code and independent-byte reviews. Those earlier reports are evidence of problems and validation scope, not substitutes for this ruling.

### (a) A1: replaced keys — pass

The amended claim is about authority at a predecessor state, not wall-clock retirement. In the example, A and B can approve at 1–4; W can settle their entries at 1–2 and sign heads over states 0–1; X can settle qualifying witness-only replacements at 1–4. A replaced exit key remains usable through its replacement sequence, but only for a replacement that leaves everything except sequence and witness unchanged. Member keys alone cannot settle. W alone cannot manufacture approvals, but can settle a previously approved alternative and can refresh an old prefix. Past policy quorum plus W can establish an unreadable entry; past policy quorum plus X cannot establish one by an exit receipt, but can install another witness on a readable alternate branch.

A verifier with a real-chain tip beyond divergence refuses an alternate-only bundle. When both readable sibling records are verified in one bundle it freezes, even below its tip. An authenticated unreadable entry can stop it below its tip too. On first contact an alternate chain can be accepted and pinned, and the legitimate chain subsequently refused. The text now states all three outcomes and the permanence of historical authority. Expiry is not mitigation when the attackers choose the proposal and receipt times; destruction advice is expressly unverifiable.

Sections 8.7, 9.1–9.4, 15 and 16.1 are consistent when their forward-handoff statements are read with their explicit historical qualifications. I found no remaining security guarantee requiring a mechanism v1 lacks. Ignoring old rivals would preserve availability but deliberately suppress evidence of real equivocation. The argument for refusing that trade is sound; it does not prove an anchor is the only conceivable future construction, only that v1 has no canonical choice. Stating this exposure is acceptable for the restricted v1 delegation contract. It is not safe to advertise rotation as erasing historical authority.

### (b) A2: stored tip — pass

F2 is closed for successful verification: accepting the revocation at 2 with a head at 1, or with no head, stores tip 2. A later bundle ending at 1 fails `tip-rollback`. Pending stores only the settled prefix. A settled extending rival also raises the tip, and can satisfy that same tip on a repeated call. The rival's state is validated to authenticate it even though the returned state remains the chain's end.

No unauthenticated sequence, head, receipt, pending entry or rejected bundle advances the tip. A presenter with only bundle-delivery power can supply genuine later evidence and thereby make older caches insufficient; that is the intended rollback protection, not an invented group finding. Supplying an invalid head can prevent that call from retaining progress because the whole bundle rejects; the contract explicitly makes persistence transactional on accept/pending. It does not promise to remember every valid prefix inside rejected evidence.

Findings are merged before tip checks; this prevents a historical authenticated conflict or adoption from being suppressed by rollback refusal. With no finding, tip checks precede head checks. `head-rollback` is reachable for a head-only stored record; records produced by the amended verifier have a tip at or beyond their head. The caller must preserve the correct per-XID record.

### (c) A3: limits — pass, with an explicit capacity tradeoff

Sixteen roles per member bounds roster-role state; 1,024 standing digests bounds grant state. Expired grants still consume slots because replay reads neither their bodies nor a clock. Revocation or policy voiding frees slots. Keeping all 1,024 digests fits the entry cap, and these limits do not themselves remove the ability to rotate a witness or reduce the standing set. Ordinary quorum availability remains a separate precondition.

Depth is defined recursively for maps (keys and values), arrays and tags, with scalars and byte strings at zero. Each embedded body is checked from its own top; a byte string does not smuggle an unchecked body through the outer bundle depth test. Sixteen levels applies to body, grant body and bundle. A future adoption must obey the old byte/depth envelope to establish an unreadable stop; the text explicitly admits that compatibility cost.

There is no protocol-wide bound on total history or total work. An optional bundle-byte cap is an evidence refusal, preserves the record, and cannot override an existing finding. A long-lived group's full replay can exceed a caller's cap; v1 admits this rather than claiming an unspecified checkpoint exists. Depth alone does not bound grant-body width or decoder allocation. These are operational limits of the contract, not reasons to misclassify a group as unsupported.

### (d) A4: rivals — pass

A valid settled extension suppresses currentness and advances the tip on accept without silently substituting its state. An established unreadable extension stores unsupported. Two distinct readable settled rivals with a common settled chain parent produce conflict even when the chain entry is pending or absent. One settled rival beside a pending chain entry instead gives `sibling-settled`, with no state change. At an unreadable sequence, readable records may conflict with each other but the unreadable entry is not one of that pair.

All these paths authenticate the parent state, entry checks, approvals and admissible receipt; unreadable evidence receives its separate four checks. An invalid rival is ignored. A rejected chain invalidates new findings from the bundle, while previously stored findings still govern. That is conservative evidence handling and is consistent with sections 9.3 and 15.

### (e) A5: unreadable policy — pass

The decision table is exact: absent/non-map policy is malformed; either present non-v1 mechanism encoding or present non-public visibility makes it unreadable; only then are absent mechanism/visibility malformed; both v1 values proceed to ordinary validation. Thus unknown visibility plus absent mechanism is unreadable, whereas public visibility plus absent mechanism is malformed. Closed-map validation of unrelated fields cannot preempt this decision. The four-slot mechanism map has an exact canonical byte representation.

Unreadable does not mean established. Old policy quorum and the old witness receipt are still necessary, with sequence derived from the verified parent and no interpretation of expiration. Exit receipts do not establish unreadable evidence. Future versions must retain the discriminator fields and old envelope/depth constraints. These requirements answer the earlier F6 divergence.

### (f) A6, A7 and A8 — pass

Consent requires a key the affected member retains or acquires after the entry. A removed old key can approve but cannot consent for that member's new role. Added keys cannot be counted as old approvals. This closes the ambiguous promotion case without changing the predecessor-state authorization rule.

A grant is evaluated only under accept; currentness also requires accept. A pending chain with a fresh head over its settled predecessor authorizes nothing. Omitting the pending proposal can yield accept at the predecessor; that is consistent because pending evidence never changed state or proved a later settlement.

A8's byte canonicality, unsigned-entry rejection, founding pending-without-state, receipt-clock independence, unreadable signature-count exception, head rejection, and parent-derived unreadable sequence are coherent. The byte cap still bounds signatures in unreadable entries. A10 correctly updates the stale header.

### (g) A9 and named checks — pass for the stated conformance domain

Section 17.1 makes names normative without making Rust enum names normative. First failing section-14 step wins; same-step multiple faults may yield different reason names. This is sufficient for the promised single-rule cases and avoids pretending arbitrary malformed evidence has one canonical diagnostic. It does not guarantee identical detailed diagnostics for every possible input. This distinction also applies when describing the totality of section 14.1.

I inspected the published case inventory: 83 files, 322 cases, including both-finding records, lower replacement, findings before tip, three-readable-entry pair selection, and split-call tip/conflict cases. The earlier independent checker report covers the earlier 237-case corpus, not all 322; I do not convert its historical result into a new execution claim.

### (h) Stored record and section 14.1 — pass

The order is total for authorization outcome and record evolution, subject to the explicitly permitted diagnostic choice within a failing step. Bundle bytes/shape gate new evidence. The chain is walked independently of stored findings; a rejected chain contributes nothing. Otherwise authenticated rivals and chain findings are merged. The lowest new conflict is selected, and the two lowest distinct hashes select its pair. A new conflict replaces an old one only at a strictly lower sequence; equal-sequence pairs retain the stored pair. Unsupported similarly takes the minimum. Both fields survive independently.

The lower finding governs; unsupported wins a tie. This happens even on later malformed or over-cap input. Neither finding advances head or tip. Without findings, sibling-settled rejection precedes tip/head rollback, which precedes bundle-head validation. Other rejections preserve the whole record. Accept and pending advance only authenticated head and settled tip when higher, with head ordered by sequence then time. Grant refusal under accept does not undo log progress. No new finding deletes another field. The byte record intentionally omits XID; section 14 assigns correct per-XID indexing to the caller.

This is deterministic given the same valid stored record and input. It is deliberately not convergence under arbitrary evidence-arrival order: equal-sequence stored pairs persist, and different initial branches can pin different tips. Neither determinism nor an anchorless trust model requires such convergence.

### (i) Both conflict records in one bundle — pass

A trusted stored tip proves that some entry was authenticated, but its hash does not reveal its parent or the first divergence from the new branch. Comparing only sequence and unequal hashes would mislabel different-parent entries as sibling evidence and could record the wrong conflict sequence. Adding the parent hash would prove a same-parent comparison at that tip; it would not solve divergence below the tip or provide arbitrary historical sibling pairs. It is a viable larger-record design, not a necessary correction to this one.

The chosen rule gives a precise, independently checkable witness of conflict, and tip mismatch still refuses alternate authority across separate calls. Replaced-key holders lose the ability to cause a freeze merely by presenting a competing chain in a later call; they retain the ability to package both siblings and cause it. Since the legitimate log is public to anyone who has it, this is not a strong attacker barrier and is not sold as one. Callers that retain the tip's bundle can combine evidence. This is sound and sufficient for the expressly limited v1 claim, which no longer promises split-call equivocation detection.

### (j) Last step clarifications — pass

Step 1 owns entry-core, entry-parents, envelope and body encoding. Step 2 owns position/identity, founding-unreadable and mechanism-unknown. Group and sequence comparisons are conditional on their stated shapes, leaving absent, mistyped or wrong-length values to step 3. Thus a 31-byte group yields shape-length, not group-mismatch. Added keys can be obtained for step 4 from the carried roster/set without prematurely applying step 5. Section 15's four establishment checks are explicitly ordered. These rules resolve the earlier gap readings without allowing a later invalid transition to authenticate state.

## Steelman against the blind take

The strongest objection is that durable historical trust is an unacceptable governance handoff, however clearly documented. That would be decisive for a product promising revocation of all old authority, but v1 expressly restricts handoff to forward entries and excludes identity control and durable installation without further mechanisms. The amended disclosure is therefore a defensible scope decision. The strongest objection to the tip is that it pins a malicious but authentically settled first-contact branch; that exposure already exists with fresh heads and cannot be solved by forgetting revocations. The strongest objection to the bounds is finite-cap replay eventually becoming unavailable; v1 says so and supplies no fictional shortcut. These answer the blind concerns without eliminating the tradeoffs.

## Recommendations to the user

- **Recommendation — A1:** approve disclosure without an additional v1 mitigation. Preserve stop-on-authenticated-evidence and the explicit lifelong historical-key trust statement. Do not claim that rotation removes this exposure or that the reserved anchor already protects a group.
- **Recommendation — A2:** approve the stored tip. It is necessary to retain verified revocations independently of freshness heads, and its writes are authenticated and monotone. Persist it with the rest of the per-XID record before acting.
- **Recommendation — A3 constants:** approve 16 roles per member and 1,024 standing grants. They bound material state growth and permit recovery by revoking/voiding grants. Accept explicitly that expiry does not free capacity and that full-history replay still needs a caller-chosen resource budget.

## Non-blocking notes

1. Section 14.1's promise of the same verdict should be read with sections 14/17.1's explicit allowance for same-step diagnostic differences. It guarantees the decision and stored state, not byte-identical arbitrary multi-fault error reports.
2. No-cap input and arbitrarily wide grant bodies remain operational resource concerns. The new constants and depth limit do not constitute a global CPU/memory bound. This review does not certify a parser's allocation strategy.
3. Equal-sequence conflict-pair retention and split-call tip refusal are intentionally history-dependent. Callers needing full equivocation evidence should retain bundles as advised, not just hashes.
4. Design.md contains historical builder readings and an earlier Stored sketch. Its explicit precedence rule makes the amended standard authoritative; those historical readings must not be copied as current requirements.

## Comparison with the two Grok reviews — read after the rulings above

I agree with the first review's A1–A10 conclusions and with its identification of J1 as a normative gap in the earlier text. I independently accept the resolution at 1dec1d3: section 14.1 orders merges before rollback/head refusals, retains both findings, fixes minimum-sequence and tie selection, and defines pair choice independently of rival order. The second review correctly distinguishes a conflict proved in the current bundle from a tip mismatch across calls. Its acceptance of eaff0e7 is consistent with my acceptance of the later pinned contract; it is not the basis for my verdict.

There are three qualifications to their wording:

- The first review says a caller without quorum and settlement keys cannot move the tip. Literally that is too strong: a relay can move it by supplying a genuine already-signed extension. The relevant guarantee is that the caller cannot invent authenticated progress or a permanent finding. My ruling (b) makes that distinction.
- The second review's claim that the same input always yields the same verdict/bytes needs the explicit diagnostic exception in sections 14 and 17.1. Same-step multiple faults can produce different reason names. This does not change stored bytes or authorization. Neither review makes this limitation as explicit as it should when calling the order total.
- Parent-hash retention would help same-parent divergence at the stored tip. Saying it does nothing for a fork that has grown past divergence is generally right when the latest parents differ, but does not make the smaller same-parent benefit nonexistent. Declining it is a defensible storage/evidence choice, not a proof that stronger split-call detection is impossible.

The first review's N1 was a concern about the earlier ambiguous rival wording, not a reason to require reject in the amended contract. Current sections 13 and 15 explicitly ignore non-established unreadable rivals and reject a non-established unreadable chain entry. I agree with the second review that N1–N3 are resolved. N5 is now literal: hashes are compared as bytes. Its N6 correctly warns against copying the superseded design readings.

What the two reviews leave underemphasized is the distinction between bounded state/depth and bounded total work, especially optional caps and grant-body width; the intentional non-convergence of equal-sequence stored pairs under different histories; and the transactional loss of otherwise valid prefix progress when a bundle rejects. Those are disclosed limitations, not new required changes. The second review correctly notes that a predecessor digest obtained from a later supplied chain is historical output, not proof that the stored conflict's branch was canonical; callers must not promote it to authorization.

## Final disposition and validation scope

**Accept 1dec1d3. Required changes: none.** Recommendations A1, A2 and A3 remain recommendations for the user's decision, not approvals recorded on the user's behalf.

Validation was a textual protocol review, historical-to-amended diff review, analysis of the cited findings, and inspection/counting of the published vector inventory and the relevant multi-finding cases. I did not execute the verifier or independent checker, and did not audit quorum implementation. The packet reports a later checker run; the historical checker report I read is narrower. No test execution is claimed here. I changed only this review file, did not edit tasks or banners in change documents, and ran no git mutation or remote sync.
