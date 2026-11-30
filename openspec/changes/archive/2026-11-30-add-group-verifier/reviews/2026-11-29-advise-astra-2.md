# Fresh advise: add-group-verifier, third-part retirement check

> **ADVISE:** send-back
> **READER:** astra-arch-review
> **SPAWN:** /Users/dukejones/work/IdentiKey/identikey-protocol/.spawns/add-group-verifier-advise-1795987220-7058-b180240a

Reviewed standard: `docs/standards/identikey-group-v1.md` at **9259729**, including `git diff 0e3e662 9259729 -- docs/standards/identikey-group-v1.md`. The working standard matches that commit. The original proposer counterexample is closed, and the settlement qualifications are repaired. One required change remains: the added-key exemption does not support the retained absolute promise about late signatures making findings. I would not let an implementer rely on that full promise at this commit.

## Independent take

These ten lines were written in the blind pass, from the proposal, living standard and cited verifier, before opening design.md or tasks.md.

1. Pin retirement to the end state of the chain that reaches the verifier’s stored tip.
2. Require the proposer’s exact key to remain with its original member, for readable and unreadable rivals.
3. Recount each original rule with its original threshold and only surviving eligible approvals.
4. Recheck old-key consent separately from approval; consent does not require retaining the gained role.
5. Allow an added key to supply consent without treating it as historical authority.
6. Refuse any interpretation that lets an added key replace a required old-key approval or proposer.
7. Ignore surplus retired signatures when all required signatures remain sufficient.
8. Keep historical chain replay separate from the second check on rivals.
9. Make conflict claims conditional on admissible evidence and the stored-record gate.
10. Accept the tradeoff that replacement can suppress real historical equivocation, including on first contact.

## Required change

### 1. Reconcile mandatory added-key signatures with the absolute retirement promise

**Sections:** §4.4, §8.5, §9.2, and the summary of full governance handoff in §16. **Classification:** protocol/security contract gap.

The boundary now covers all independently required signatures **by keys old at the rival’s parent**. That is not all signatures a key later replaced on the selected chain can supply. “Added” is relative to the rival, not a statement that the key has never served on the selected chain. An added key must sign under §8.5, even though its signature supplies no approval.

A concrete counterexample, with all rules `2 of owner`:

- At founding, A and B are owners, W is witness, and K is not on the roster. A and B keep their keys and roles throughout; W stays witness.
- The selected chain’s entry E at sequence 1 admits member P with key K and role `observer`. It has all required signatures, including K’s signature on E.
- At sequence 2 the chain re-keys P from K to L. The verifier accepts this chain and stores its tip at 2. K remains absent from that chain thereafter.
- A different roster entry R at sequence 1, with the same founding parent, admits P with K and a different non-governing role, `auditor`. A is its actor. A and B have signed R, but K has not. R is not yet valid evidence: §8.5 requires the added key’s signature. K’s signature on E cannot be reused on R.
- Only after the verifier has verified sequence 2, the holder of K signs R. A dishonest W supplies a valid receipt within R’s stated expiry; the model already allows W to backdate. Present R beside the complete selected chain through sequence 2.
- R now passes the first check. Its second check also passes: W is in office, A and B supply live approvals, A retains the proposer key, and P’s consent is supplied by the added key K. The explicit added-key exemption means P need not hold K in the end state. The chain reaches the stored tip, so §14.1 stores a conflict at sequence 1.

Thus K’s late signature changes this fixed rival from ignored invalid evidence to a permanent finding after K’s replacement was verified. This does not let K invent owner approvals, switch the verifier’s chain, or authorize a grant. It does contradict §9.2’s statement that “nothing that key signs later makes a finding for the verifier.” It also falls within the question about another use of a replaced key.

“Any key could do that” correctly denies special *approval authority* to added keys. It does not eliminate their power to complete already-approved, fixed content. Substituting another added key changes R’s body, state digest, signed digest and entry hash; it requires new owner signatures and a receipt for the changed entry. Dropping K’s signature fails §8.5. This is not the surplus-signature case.

**What would satisfy me:** resolve this case explicitly in the standard and conformance coverage. If the stronger promise is retained, specify a rule that prevents this late completion from producing a finding, including keys added and subsequently replaced on the selected chain but absent at the rival’s parent. An end-state old-key test alone cannot identify that history. Alternatively, obtain an explicit decision to narrow the promise to retirement of historical authority and required old-key signatures, disclose that a replaced key can still complete a fixed rival in its added-key capacity, and reconcile §9.2 and §16 with that limitation. Merely explaining that added keys are not approvals does not satisfy the existing stronger promise. This review does not choose or implement the amendment.

## Rulings

### (a) Required change 1 — partly resolved

The mandatory proposer gap is resolved for readable and unreadable rivals. The exact actor key must remain with the member that held it at the parent, without an invented role requirement. Old-key consent is separately covered, including consent that contributes no quorum vote. The three parts exhaust required old-key uses in the first check: settlement, approvals, actor and retained-old-key consent. Extra signatures do not impose extra retirement dependencies.

Leaving added keys outside the check is sound for the narrower claim that they convey no historical approval authority. It is not sound for the retained absolute late-signature/finding claim, for required change 1 above. The explicit boundary is clear and implementable; its claimed consequence is too strong.

The previous defenses for other paths still hold: a competing chain fails the stored-tip test; a stale head is refused or noncurrent; an extending rival uses its parent’s state and cannot authorize through a current head; a tip carried only as an extending rival does not establish findings. Naming a key again in its specified office or member binding deliberately restores its power. None of those observations removes the added-key counterexample.

### (b) Does the third part retire evidence it should preserve?

No additional unintended retirement found. It deliberately retires a genuinely signed rival if its indispensable actor or sole old-key consent no longer survives. That extends the already stated cost of losing real equivocation evidence; it can protect either selected branch and can suppress a first-contact finding. It does not remove a previously stored finding.

Consent is existential: another qualifying retained old key, or an added key on that member’s post-entry seat, suffices. A member need not retain the gained role. The proposer’s role is irrelevant. A redundant removed key does not retire evidence, nor does losing one approver when enough eligible approvals survive. The new fourth cost correctly discloses suppression due to presentation and record reach even without key replacement. The outstanding problem is under-retirement relative to the promise, not over-retirement beyond these costs.

### (c) Required change 2 — resolved in all three locations

- **§9:** resolved. Counting is conditioned on retirement and record reach; rival-list order is distinguished from first verified branch selection.
- **§9.4:** resolved. The witness-first bullet requires the exit key, sufficient original-rule approvals and the proposer binding to survive at the chain’s end, and states that otherwise the exit rival is ignored. An admissible exit changes no roster, so no role-gain consent needs another qualification. The two-exits paragraph now explicitly allows a later continuation to retire the competing exit.
- **§17 `exit-conflict`:** resolved. The ordinary sibling’s preservation assumptions are stated, and the later exit-key replacement case expects retirement. “Two exits” is read as the isolated case described by §9.4, not a claim that every later continuation preserves both.

### (d) Cross-section consistency and previous rulings

The operational rules in §8.7, §9, §9.1, §9.3, §9.4, §10, §13, §14.1 and §15 agree with the three-part check for historical old-key authority. §13 defines a settled rival only after the second check; its following conflict statements therefore concern surviving evidence. Its record-reach qualification and §14.1 govern which findings can be stored. Summary statements remain subject to the explicit key-renaming exception, not a permanent blacklist.

I cannot give the requested unqualified consistency pass: §9.2’s own absolute guarantee and §16’s broad “what they sign afterwards at an earlier sequence is ignored” summary exceed the added-key boundary. Required change 1 is the remaining contradiction.

The first review’s **(c), (f) and (g) still stand**. The nine-step order remains deterministic with the stated freedom for multiple faults inside one validation step; adding predicates at step 3 changes no precedence or storage rule. The 64-role/member bound still yields at most 16,384 simultaneous roster role occurrences, with the independent 65,536-byte entry limit. Unconditional exit precedence, letting rivals retire the selected chain, and lifting stored findings are still not better drop-in replacements; an anchor or trusted initial tip addresses a different trust boundary.

## Comparison, steelman, and validation

The appended design ruling answers the blind take’s proposer and consent concerns directly. Its strongest defense of added keys is also my initial line 5: newly admitted keys should not inherit historical authority merely because those bytes once belonged to the group. The second check correctly preserves that separation. On closer examination, however, non-authoritative consent remains an indispensable signature on fixed content. A promise about *every late signature causing a finding* is stronger than a promise about inherited authority. That distinction is why the counterexample survives the steelman and changes the verdict.

I inspected the cited `Evidence::holds_at`, `Recheck`, and `Consent` paths. The proposer binding matches the text, and `Consent::holds_at` accepts `by_added` without consulting the end state, matching the exemption. This is a contract issue, not a claim that the implementation accidentally violates the rule.

The local vector inventory is **86 files, 357 cases, 437 steps**. The six `retired-proposer` cases and four `exit-conflict` cases cover the stated new expectations. This inventory is not an executed conformance result. Local Python has `cryptography` but lacks `blake3`, so I did not run the independent checker; that environment limitation is not counted against the change. The packet’s passing checker and mutation results remain supplied evidence. The counterexample above is a deduction from the normative checks, not a claimed executed fixture.

**Non-blocking notes:** none beyond retaining the disclosed local-chain and first-contact costs. Only this review file was written; tasks, standard, design, implementation, checker, vectors, change banner, git index/history and Beads state were left untouched.
