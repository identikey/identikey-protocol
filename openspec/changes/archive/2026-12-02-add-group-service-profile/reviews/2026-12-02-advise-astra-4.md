# Fourth architecture review: add-group-service-profile

> **ADVISE:** accept
> **READER:** astra-arch-review
> **SPAWN:** /Users/dukejones/work/IdentiKey/identikey-protocol/.spawns/add-group-service-profile-advise-1796265187-8055-39702414

Accepted contract: `5fee3132c5ecf5a27955d7b2ad358caa160967bc` (`5fee313`). I would let the four implementers build from this draft. No required changes remain.

## Independent take, before design and tasks

1. Pin transport validity to the group standard's closed shapes.
2. Keep receipt authenticity separate from whether an entry settles.
3. Keep witness recovery separate from verifier conflict findings.
4. Refuse any service rule that changes the verifier's ordered checks.
5. Require durable accounting before any signature can escape.
6. Require retries and races to preserve one settlement decision.
7. Inspect readable receipt transcripts even when their entry is invalid.
8. State precisely which containers enter that inspection obligation.
9. Keep ordinary signing disabled throughout key recovery.
10. Accept a strict container boundary as a parser-simplicity tradeoff, provided detection remains explicitly limited to qualifying evidence.

These lines were written in the review conversation after reading steer.md first, Why, the living standard and reference bundle decoding, and before opening design.md or tasks.md. The packet and steering decision already disclosed the amendment; this is not a claim of blindness to them.

## (a) Third-review required change 1: resolved by the second option

Rule 11 now supplies an executable container predicate. For delivery it is a decodable path, the specified body size, deterministic CBOR, and exactly the `Settled` shape of group §13. For admission it is the bundle-byte gate of group §14.1 step 1, including the configured cap, encoding, depth, and closed shapes throughout the bundle. A cap rejects bytes exceeding it, as the referenced step says. Neither predicate validates the entry inside the `op` byte string. In particular, the contents of `keys` are entry checks, not an additional container gate: group §13 explicitly makes that distinction, and `bundle.rs::read_settled` implements it.

The original counterexample now has one answer: an unknown outer key makes the container malformed; no receipt is extracted, no row is written, and no recovery starts. Move the same receipt into a qualifying container and inspection runs before entry rejection or any later return. The four new cases state these distinctions, including a forged receipt that must not activate recovery.

Draft sections 2.1, 6.3, 6.4, 6.7, 7, 9, and 6.10 agree when their explicit rule-11 references are followed. The broader summaries in section 7 (recovery whatever the answer) and 6.10 (being shown an unexplained receipt) expressly invoke rule 11; they do not establish an alternative extraction procedure. Section 9's request-level inspection is likewise subject to rule 11's transcript-availability limits. No current draft sentence requires inspecting a malformed container or skipping inspection of an otherwise testable receipt in a qualifying container.

The design's current boundary, F8, delivery table, admission table, and final pre-inspection-return table agree with the draft. Not every historical sentence was rewritten: the second-review narrative still contains broader shorthand, identified below. Those sentences describe the preceding amendment and are superseded explicitly by “After the third advise”; they do not leave two plausible current procedures. Thus V1 is resolved, rather than partly resolved for an editorial history discrepancy.

## (b) The narrower boundary on its merits

Accepted. The orchestrator's reasons answer the objection in the third review. My earlier statement that detection limits did not justify ignoring a readable receipt was too strong as a requirement on this profile. The previous draft claimed that broader obligation while prescribing a narrower procedure. The present draft deliberately chooses the narrower obligation and makes the loss visible.

There is a real observational tradeoff: a malformed delivery can contain authentic evidence that a more permissive reader would detect. “Loses no detection against an adversary” is defensible as a statement about adversarial suppression power, not as a claim that both parsers detect identical inputs. A key holder can withhold the receipt, and a suppressing relay can drop it; this profile cannot force disclosure. A conforming client can deliver the same evidence in a well-formed container. Strict container parsing therefore introduces no new power to suppress evidence, while avoiding a separate permissive outer-envelope parser. Entry-byte extraction inside a qualifying `Settled` remains necessary and is not removed by this decision.

The strongest argument against my blind take is that authentic evidence should always stop a suspect key, regardless of an unrelated wrapper fault. That would be a reasonable stronger service, but it is not necessary to preserve the group's verifier rules or this explicitly bounded detection service. Neither option guarantees discovery of withheld signatures. Future widening can change recovery behavior on currently malformed inputs without changing the outcome promised to conforming clients; it would be a later-version obligation, not permission for inconsistent v1 implementations.

## (c) Literal delivery and admission walks

**Delivery, section 6.7.** G0 may refuse unread. Step 1 may refuse a malformed container. Those are the only returns before step 2. Step 2 performs rule-11 inspection and durably starts recovery before proceeding. Step 3's entry rejection, step 4's unknown group, step 5's unknown parent or founding mismatch, step 6's `known`, step 7's failed check, step 8's import, and step 9's ignored or finding result all follow inspection. None undoes recovery or replaces an existing row to explain away the new receipt. Recovery and findings do not block evidence imports.

**Admission, section 6.3.** Admission of an already-served group is refused as an operator act without reading a replacement bundle; delivery is the evidence path. For an eligible admission, failure of the bundle-byte gate is the other pre-inspection exit. Every receipt of a qualifying bundle, including rivals and entries after the verifier's walk stopped, is inspected before acting on any verdict or final-tip mismatch. A failed admission therefore still durably starts recovery for an unexplained verifying own-key receipt. Successful admission imports all chain rows atomically and does not release recovery. The design's two admission-return rows match this procedure.

There is no additional early return that discards a testable receipt in a well-formed container. This does not erase rule 11's stated limits: no readable entry bytes means no entry hash; no available candidate sequence means no transcript to test. These are limits within inspection, not additional route-return gates. Likewise, an unread operator refusal can contain well-formed bytes without becoming an eligible admission or delivery.

The other witness routes carry no receipt to inspect. I also checked their table entries against their steps: settlement and head signing retain recovery/finding gates and serialization; reads and committed-row retries reproduce existing decisions. The 6.5 step-1 `malformed` addition names the Proposal-shape failure without adding a receipt path.

## (d) Amendment scope and verifier preservation

No verifier rule changes. Group §13 and §14.1 already reject malformed bundles before examining their evidence. The reference `bundle.rs` separates outer shape from entry-key validation; `verify.rs` performs the cap/decode gate before its walk and retains the established finding precedence. The service's independent scan beyond a stopped walk diagnoses its own key history. It does not turn rejected entries into settlement records or merge them as verifier findings.

Receipt inspection still tests the existing transcripts under held keys, independently of settlement admissibility. `settle.rs` distinguishes `receipt_verifies` from `settles`; the latter retains approval, admissible-key/label, exit, and expiry rules. Nothing here changes those rules, the client's verdict, retirement, tip continuity, or head checks. The amendment narrows a service detection duty and clarifies a shape error; it introduces no new cryptographic object or verifier acceptance condition.

## (e) Earlier rulings stand

- **U1 remains resolved:** founding passes the selected key's recovery gate; settlement writes and head signatures remain serialized against recovery across groups.
- **U2 remains resolved:** inspection precedes `known`, preserves the immutable row, and covers eligible admission. V1 now fixes its container boundary explicitly.
- **U3 remains resolved:** both proposal routes look up retained settled entries before stale-parent and expiry refusals; retries return the settled view without merging.
- **T1–T7 remain resolved:** protected whole-chain admission; unreadable evidence outside the settled chain with continued evidence intake; durable committed-row lifecycle; mandatory recovery within the now-explicit inspection boundary; proposer-inclusive atomic merges and settled retries; founding placement, delivery statuses and ordered catch-up; and personally known independence with retained custody disclosures.

The earlier accepted choices also stand: one dCBOR codec, the route set, first-seen append-only chains, optional retired-rival refusal with the key-reuse caveat, the four-name first-failure definition of open proposals, operator admission, and named behavioral conformance cases with filled vector files deferred. F8/F9 now explain imported rows and the frozen verifier tip consistently with the draft.

## Required changes

None.

## Non-blocking notes

1. Design.md, “After the second advise,” still says G2 “sits before every return of a request that carries a receipt.” Read without its historical heading and subsequent correction, that implies a wider boundary. The later “independent read” also says inspection is “the first thing done with a `Settled`.” That is accurate after establishing the container, but omits the qualification. These historical summaries could explicitly point to the third-review boundary. They do not override the corrected tables, F8, or the normative rule and ordered steps, and need not delay implementation.
2. The design's older 6.5 return table names only `entry-rejected` at step 1, omitting the newly explicit Proposal-shape `malformed` return. Its safety columns remain the same: no receipt, decision, signature, or write. The draft and the final design narrative already specify the response, so this is table completeness only.

## Validation and handoff

Read the requested `b2dbbec..5fee313` draft diff, the amended draft in place, steering decision, proposal, prior reviews, design and its tables, delta, tasks, relevant living-standard rules, and reference bundle/verification/settlement code. HEAD matched the accepted full commit above; the draft and design had no working-tree differences from it. This is a textual contract review, not an executed service conformance test. No Python dependency absence counts against the change.

Only this review and the single permitted “Fresh advise after preparation” line were edited. No implementation, draft, design, standard, vector, issue state, index, or other task line was changed. The pre-existing untracked `.beads.gate.lock` was left alone.
