# Fresh advise: add-group-verifier, named added keys

> **ADVISE:** accept
> **READER:** astra-arch-review
> **SPAWN:** /Users/dukejones/work/IdentiKey/identikey-protocol/.spawns/add-group-verifier-advise-1795989568-17355-cd579490

Accepted standard: **2f89c00**, `docs/standards/identikey-group-v1.md`. The working standard matches that commit. I would let an implementer build from it. The remaining required change from the second review is resolved; no required changes remain.

## Independent take

These ten lines were written before opening design.md, from the proposal, living standard, and cited code. They are reproduced from the blind-pass commentary. tasks.md was not opened.

1. Pin the check to the settled chain that reaches the stored tip.
2. Include founding member, witness, and exit keys in the named-key set.
3. Test every added key, even when another signature supplies consent.
4. Bind a named added key to the member receiving it in the rival.
5. Preserve the exemption for keys the selected chain never named.
6. Refuse to infer added-key requirements from unreadable bodies.
7. Keep original rule thresholds and surviving proposer and consent bindings.
8. Preserve historical replay and previously stored findings.
9. Bound the temporary set by the bundle limits, not lifetime history.
10. Accept suppressed historical evidence as the tradeoff, provided the guarantee respects key reintroduction.

## (a) Remaining required change — resolved

In the previous counterexample, K occurs in the selected chain's state at sequence 1, but is absent from its end state after sequence 2. The roster rival adds K to P. Part 4 therefore fails, regardless of the surviving owner approvals, proposer, witness receipt, or alternate consent. K cannot complete that fixed rival into a finding after its replacement has been verified.

The coverage is exhaustive for indispensable signature uses in the specified first check:

- A receipt must survive in its original witness or exit office (part 1).
- Every original rule must still be met using the original threshold and live member/key/role bindings (part 2).
- The exact proposer key must remain with its parent-state member. Each required role-gain consent must have an eligible signer (part 3).
- Every added key must sign, and every such key previously named anywhere in the selected chain must remain with the member receiving it in the rival (part 4). This also constrains added-key consent; the consent shortcut cannot bypass part 4.

A key named only as witness or exit is included. If a rival adds that key to a member while the end state does not give it to that member, the rival is retired. Being the current witness or exit does not satisfy a member-key requirement either. Conversely, a legitimate later roster entry can expressly grant the former office key to that member; this is reintroduction, not a retirement bypass.

A key the selected chain gives to A and the rival gives to B fails while the end state gives it to A, even if it has never been replaced. A key removed before the rival's parent remains in the named set, so treating it as added at that parent cannot evade the check. If the chain subsequently gives it to B, an added-key signature for B is deliberately restored; its old approvals or proposal for A remain subject to their separate A bindings. The rule is not a permanent association between key bytes and their first holder.

An unreadable rival requires only the old-key proposer, sufficient old-key policy approvals, and the witness receipt. Parts 1–3 cover those. A non-old key's optional attached signature must verify if supplied, but supplies no indispensable authorization: the entry can be presented without it. Making that optional attachment valid is not completing otherwise missing required evidence. No added-key rule can be inferred from an unreadable body, and exempting it from part 4 creates no corresponding hole.

I found no remaining required-signature path for a key that stays replaced to create a finding. Surplus signatures do not impose extra retirement dependencies. A different chain cannot pass stored-tip reach; a short chain carrying the tip only as an extending rival cannot make findings or authorize new action. Historical heads are noncurrent or refused. Reintroduction by the selected chain remains the express exception.

## (b) Effects and resource bound — pass

Part 4 adds a rejection predicate for below-end rivals; it does not loosen chain replay, approval thresholds, settlement, current heads, or grant checks. Suppressing a rival can allow the otherwise valid selected chain to continue authorizing, just as the other retirement predicates can. It never clears a stored finding.

It intentionally suppresses some genuine equivocation beyond the literal case of replacement: a rival that adds the still-serving witness as a member, or assigns a named member key to a different member, fails without any intervening removal. The fourth part expressly says this applies whether or not the chain replaced the key. This is an explicit consequence of binding named keys to the rival's intended member, not an undisclosed extra rule. It preserves the stated costs of branch-relative evidence and first-contact presentation. Strangers' keys remain eligible, so a rival admitting a different new member is not automatically hidden.

The set is sound because §13 requires replay from founding without gaps. Only settled chain states contribute; pending states, unreadable bodies, and rivals cannot poison it. The set needs neither timestamps nor historical holders: membership selects which added keys to test, and the rival and end state supply the member binding.

The bound is **linear in the supplied chain, not a fixed lifetime bound**. With n settled entries, a conservative bound is 66 founding keys plus 18 per subsequent entry: at most 16 newly added member keys and two policy keys. Repeated keys are deduplicated. Actual transitions usually add fewer. The standard imposes no universal bundle-size cap; §13 explicitly permits a caller cap and requires refusal before processing an oversized bundle. Thus the set is finite for each bundle and bounded by accepted input size, but can grow without a universal constant as the log grows. This matches the existing full-replay resource model and requires no durable-record enlargement. Blind-take line 9 is satisfied in this input-relative sense, not by an invented global cap.

## (c) Scoped guarantee and other sections — pass

The §9.2 guarantee is true with its explicit scope: required signatures on entries beside the selected chain, below its settled end, while the key stays replaced. It is not a claim that key bytes can never be used again. An authorized extension may name the key again, after which the applicable office/member/role tests determine its power. An added-key signature on that restoring entry is allowed: the current authorities approve and settle the restoration. Old chain signatures remain valid history.

Sections 8.7 and 16 now include added-key completion in retirement and point to this scoped rule. Their key-return exception uses the relevant signature's member binding, with the original role additionally required for approvals. Section 9.1's witness-office claims, §9.3's permanent stored freeze, and §9.4's conditional exit race agree with it. Section 13 defines eligible settled rivals through the second check and separately imposes record reach. Section 14.1 applies those predicates before merging findings, without changing chain replay or permitting rivals to replace the chain. Section 15 correctly retains only the three applicable parts for unreadable rivals. None promises global finality or protection for a verifier that has not reached the replacement.

The scoped sentence also avoids extending the promise to a newly admitted key on a legitimate forward extension. Such an entry needs current approval and settlement; a below-end rival cannot supply that reintroduction merely by proposing it.

## (d) Earlier rulings — stand

The nine-step bundle order remains coherent. The additional predicate belongs at step 3 and changes neither finding precedence nor storage. Invalid evidence acquires no finding; stored findings govern; eligible new findings merge before later head checks; unsupported wins a same-sequence tie. The documented freedom for multiple faults within one entry-validation step remains.

The 64-role/member and 256-member bounds still give at most 16,384 simultaneous roster role occurrences, independently of log age. The separate entry-size constraint remains intact.

Unconditional exit precedence, letting a rival retire the selected chain, and lifting stored findings remain unsuitable drop-in alternatives. A trusted initial tip or anchor addresses a different trust boundary. The newly rejected alternative—requiring every added key to be held at the end—would suppress ordinary roster rivals involving strangers. The selected named-key filter closes the counterexample with less evidence loss.

Required change 2 of the first review remains resolved in §9's settlement qualifications, §9.4's conditional witness-first and two-exit explanations, and §17's `exit-conflict` expectations. Exit-only replacements add no member keys or gained roles, so the fourth part introduces no missing condition there.

## Comparison, steelman, and validation

The strongest objection to my take is that added signatures prove possession and consent, not historical voting authority, so historical key tracking could seem unnecessary. That was insufficient under the chosen stronger promise: a fixed, already-approved rival still needs its exact added key's signature. The design's final ruling recognizes that distinction. Its stranger exemption answers the opposite objection—over-suppressing unrelated admissions—without exempting a key that the selected chain actually named. I find that tradeoff coherent and implementable.

I read the requested diff from 9259729 to 2f89c00, §9.2 in place, the related sections, both previous reviews, and the design after the blind take. The cited Rust paths collect all three key categories in `name_keys`, record them only on settled-chain advancement, enumerate every readable rival's added keys, and apply the end-state member test independently of consent. The Python checker's corresponding paths express the same predicates.

The local vector inventory is **87 files, 363 cases, 449 steps**, including the six `retired-added-key` cases. This inventory is not an executed conformance result. The checker stopped before checking cases because `blake3` is absent; an additional import-availability check also found `cryptography` absent in this local Python. This environment limitation is not counted against the change. The packet's successful checker run and mutation results are supplied evidence, not runs reproduced here. Witness-only, exit-only, wrong-member, and pre-parent-removal conclusions above also follow directly from the normative predicate.

**Required changes:** none.

**Non-blocking note:** comments in the cited implementations still describe added-key consent as never looked at again; the checker also retains a comment about the fourth heading disagreeing with its body. The current standard has corrected that heading, and both implementations apply the independent fourth test. Those stale comments do not alter the accepted contract or executed predicates.

Only this review file was written. No tasks, standard, design, code, checker, vectors, change banner, Beads state, git index, or git history was changed.
