# Fresh advise: add-group-verifier, key retirement and role limits

> **ADVISE:** send-back
> **READER:** astra-arch-review
> **SPAWN:** /Users/dukejones/work/IdentiKey/identikey-protocol/.spawns/add-group-verifier-advise-1795985824-94286-5cef9038

Reviewed contract: `docs/standards/identikey-group-v1.md` at **0e3e662**, including the changes since **5e8f095**. The working standard matches the reviewed commit. The nine-step algorithm is implementable, but I would not let an implementer rely on the standard's full retirement and exit claims as written. Two required changes follow. Neither authorizes this reader to change product code or the standard.

## Independent take

Written before opening design.md, from the proposal, living standard and cited verifier; reproduced from the blind pass. tasks.md was not opened.

1. Pin retirement to a durably stored chain position.
2. Require the bundle's settled chain to reach that position before recording findings.
3. Recheck the receipt key in its original office, not merely somewhere in policy.
4. Recount each original rule using live member, key, and role bindings.
5. Preserve historical chain replay without applying retirement retroactively to it.
6. Refuse any path that restores authority through a stale head or extending rival.
7. Require pending and unreadable walks to terminate with a defined verdict.
8. Treat naming an old key again as restoring its historical evidentiary power.
9. Disclose that chain choice and delivery order can suppress genuine equivocation.
10. Accept that tradeoff only if it provides local retirement without claiming global finality.

## Required changes

### 1. Retire the mandatory proposer signature, or explicitly narrow the promised guarantee

**Sections:** §4.4, §8.7, §9.2, §15, and the full-governance-handoff row of §16. **Classification:** protocol/security contract gap.

The second check retires quorum contributions, not every indispensable use of a member signature. The proposer's signature is mandatory independently of quorum counting. It need not count toward any rule at all. Nothing in the second check requires that proposer's member/key binding to survive in the end state.

Counterexample under the written rules:

- At an earlier parent, A and B are owners, `policy` is `2 of owner`, P is a member with only an observer role, and W is witness.
- An unknown-kind rival names P's key as `actor`. A and B sign its content. They remain owners with those keys throughout the example. W also remains witness.
- The verifier follows the group's readable chain through an entry replacing P's key and stores that later tip. P's old key is never named again.
- Only afterwards, the holder of P's old key signs the rival. Supply the rival with a valid W receipt beside the whole chain reaching the tip. W may be dishonest, as the threat model explicitly allows. No backdating or signature forgery assumption beyond the existing model is needed.
- §15's four checks now pass: the actor was an old key at the parent and signed, A and B meet `policy`, and W settles. The second check passes too: W is in office and both policy approvals are live. P's signature is not included in that rule's live-approval test. The verifier stores unsupported.

Without P's late signature, this exact entry fails the mandatory proposer check; with it, it makes a finding after P's replacement was verified. The actor is committed by the entry hash, so changing the actor is not equivalent to simply dropping a redundant signature. A readable rival gives the corresponding conflict example. This does not let P invent an action without a quorum or move the verifier off its tip, but it disproves the stronger statement that nothing the retired key signs later makes a finding.

The reference verifier reflects this gap: `Evidence::holds_at` checks the settling key and `Recheck` rules only; `Recheck::new` selects signatures by the old rule's role. There is no separate actor binding in that evidence. This is a contract issue, not an implementation accidentally departing from the text.

**What would satisfy me:** preserve the user's stronger retirement promise by explicitly specifying the end-state requirement for the mandatory proposer/member/key binding on below-end rivals, including unreadable rivals, and add conformance coverage for a retired non-quorum proposer whose other signatures remain live. Audit other independently required signatures when defining that boundary. Alternatively, obtain an explicit decision to promise only retirement of quorum contributions and settlement keys, and narrow §8.7/§9.2/§16 accordingly, disclosing this residual power. Silently treating the current absolute promise as shorthand is not sufficient. Existing treatment of redundant retired signatures need not become rejection of every entry containing one.

### 2. Make the exit-race and settlement summaries conditional on eligible evidence

**Sections:** §9 settlement bullets, §9.4, and §17 `exit-conflict`. **Classification:** normative consistency / security explanation.

§9 still says, without the new qualification, that two settlement records freeze and “Arrival order does not choose.” §9.4 explicitly says which entry a verifier follows depends on which it verifies first. These must be reconciled at the point of the claim: a freeze requires two records eligible for that verifier under §9.2 and §14.1, not merely two historically admissible receipts.

The witness-first bullet in §9.4 also assumes facts not supplied by “ordinary entry”: “the exit key is still in office there, and the owners' approvals are live.” A witness-settled `group.policy` sibling can remove or replace the exit key. A witness-settled roster sibling can retire enough of the exit entry's approvers. Even if the immediate sibling changes neither, later settled entries on that branch can do so before the exit rival arrives. In these cases the exit rival is retired and the verifier accepts its own branch instead of freezing. This is exactly the second cost already admitted by §9.2.

**What would satisfy me:** qualify the witness-first freeze by the exit key and sufficient approvals remaining live at the bundle's end state; explicitly say that otherwise the exit rival is ignored. Scope the §17 row's conflict expectation to a sibling/end state preserving those bindings. Qualify §9's arrival-order statement by the new eligibility and record-reach rules. The intended first-observation behavior need not change.

## Rulings (a) to (g)

### (a) Retirement claim — fails in the proposer case; the principal chain defenses hold

For a replaced witness or exit key that remains replaced, the receipt-office test excludes its below-end rivals, including the witness's unreadable rivals. For a member key needed to meet an original quorum or guard rule, live counting excludes its contribution. The number required is resolved from the parent state, including `all` and `majority`; it is not recomputed from today's smaller roster. Redundant approvals and multiple signatures by one member do not multiply votes. Required change 1 identifies the mandatory signature use outside those rules.

For freeze and stop attacks, reaching the stored chain position and applying the second check are both necessary: neither alone suffices. For fork attacks, the stored tip prevents switching chains. For hide attacks, a head on an old prefix either comes with a chain refused for the tip or is noncurrent on the full chain. A head by the outgoing witness over the replacement entry itself fails the head signer rule.

A rival past the last settled entry gets no second check, but its parent already supplies the current state. It therefore cannot use a key absent from that state as an old key or settling key. If the replacement is the tip carried only as an extending rival, the predecessor state can still contain the old keys, but the bundle makes no findings and has no current head. This exception does not reopen freeze, stop, fork, or grants. It does allow harmless accepted historical state.

A head-only record gets the corresponding settled-chain reach test and head rollback check. A pending walk uses the last settled predecessor as its end state, applies no pending replacement, and grants nothing. An unreadable stop before the stored position cannot smuggle that position in as an extending rival: an entry is already present at that sequence. Step 7 rejects it. An unreadable stop after reaching the stored position becomes unsupported at steps 4–5. Naming the same key again deliberately restores its power in the specified office or member/role binding; this is expressly outside the “stays replaced” guarantee.

### (b) What becomes possible — intentional acceptance expansion, plus the claim gap

Yes, bundles that previously froze or stopped can now accept and can make grants live if their own chain and head satisfy all the ordinary conditions. For example, a valid current chain with a rival retired by that chain no longer loses to the rival. This is a behavioral change, not merely a reduction in diagnostics. It does not bypass the selected chain's transition approvals, digest checks, head signature, or grant conditions.

Evidence suppression is available to a presenter who possesses a valid retiring continuation; the presenter need not own the retiring keys. In a first-contact call that presenter may choose the chain presentation that retires the rival, including an exit entry that immediately retires its witness-settled sibling. After a verifier is pinned, the presenter cannot fabricate a continuation or substitute another branch. The same mechanism protects an attacker-selected branch when that verifier was led onto it before receiving the legitimate tip. That is an unavoidable cost of this local rule, not canonical fork resolution.

The three stated costs correctly disclose lost equivocation detection, protection of whichever branch was selected, and permanent stored findings. They are not an exhaustive catalogue: tip-first also suppresses a finding solely because of presentation, even when no key has retired. The third presentation in §14.1 explicitly specifies that case, so the behavior is not hidden or undefined. A non-blocking improvement is to mention that additional delivery constraint under “What the rule costs.” The strongest negative outcome—continuing to authorize on an attacker-selected branch despite later evidence—is already encompassed by the second cost. Required change 1 is a separate failure of the promised protection.

### (c) Nine-step order — pass as an algorithm

Invalid bundle bytes and rejected chain entries reach stored-finding precedence without acquiring new findings. Eligible findings merge before later refusals, with deterministic lowest-sequence and lowest-hash selection. Both kinds persist, and unsupported wins a same-sequence tie. Without a finding, pending-sibling rejection precedes rollback and head checks. Only accept or pending updates head/tip.

The three presentations are consistent: E in the chain with stored R is rollback even with R as a sibling; R in the chain permits a finding from E only if E survives the second check; both as extending rivals fail chain reach, retain R as tip, and accept only noncurrent history. With no record the last presentation instead freezes. Multiple extending rivals cannot choose a new stored tip arbitrarily: with no record they freeze, and with an unreached stored tip the existing equal-height tip is retained.

The paragraph after step 9 closes the unreadable-walk case correctly. Such a walk either reaches the record and produces unsupported or fails reach and cannot pass step 7 by treating a sibling as an extension. No additional state reaches step 9. Every bundle gets one verdict. This retains the pre-existing freedom in reason names for multiple faults within one entry-validation step; it is not a promise of identical diagnostics for those inputs.

### (d) Exit race — acceptable v1 tradeoff, inaccurately unconditional summary

First verified branch selection is consistent with local retirement and monotonic tips. It is acceptable for this v1 profile with the disclosed lack of global finality and the warning to distribute exit entries promptly. It does not provide a universally winning recovery path. Required change 2 is necessary to explain all witness-first cases correctly. Two exit replacements leave the exit key and roster unchanged and therefore conflict when both are eligible in the same bundle; a later continuation can still retire that evidence under the general rule.

### (e) Cross-section consistency — send back for the identified claims

§10, §13 and §14.1 agree on reach, extending rivals, head currentness and storage. §15 correctly separates unreadable-chain stopping from rival retirement and excludes unreadable entries from settled-chain reach. §8.7 and §16 repeat the stronger member-key retirement promise and inherit required change 1. §9's unconditional arrival-order sentence and §9.4's witness-first explanation need required change 2. Other summaries should be read subject to §9.2's explicit key-renaming exception; they do not create permanent key blacklists.

### (f) R2 — pass

64 roles per member and 256 members bound simultaneous roster role occurrences to **16,384**, hence at most that many distinct roster roles. Each role is 1–32 ASCII bytes under §5.2, so role text alone is at most **524,288 bytes**, with bounded array and string encoding overhead. There are at most 2,048 member keys and 1,024 standing grants; policy rule slots are fixed. The state remains bounded independently of log age. The signed-entry limit remains **65,536 bytes**, so a large state can be assembled incrementally but an individual transition cannot exceed that limit. A state need not fit in one entry. Historical log/bundle size remains unbounded as already disclosed; R2 does not promise otherwise. The 64/65-role vector boundary matches the text.

### (g) R1 alternatives — none is a better drop-in replacement

Giving exit receipts unconditional precedence reopens historical rewriting by old quorum/exit keys and conflicts with the stored-tip invariant. Letting a rival retire the selected chain uses the rival's proposed effect to choose authority; it is a different fork-selection mechanism. An anchor is one possible solution, but not logically the only imaginable deterministic fork-choice design. It is the separately reserved solution in this standard and is appropriately outside this change.

Lifting stored findings requires more evidence and a recovery policy than the current hashes/sequence record contains. Simply forgetting a finding on receipt of a retirement chain would let that chain erase the very evidence preventing it from being trusted. A global anchor or trusted external checkpoint can improve first-contact security, but neither is a free replacement for this local rule. A trusted initial tip is already supported. I favor retaining the current architecture, closing the proposer gap, and correcting the explanatory claims rather than adopting the rejected alternatives.

## Comparison, steelman, and validation

R1 answers the blind take's central concern: the end-state check and the chain-reach test have to be paired. Its strongest defense is that governance authority is quorum authority, and sufficient live owners already approved every counted rival. That explains why redundant retired signatures should not invalidate evidence. It does not answer the mandatory retired actor: that signature can be the missing prerequisite that converts otherwise unusable bytes into a new permanent finding. A narrower promise could be coherent, but it is not the promise the user authorized or the standard currently makes.

R2 matches the user's corrected per-member limit. The prior acceptance at 5e8f095 covers neither this retirement rule nor its claims. No competing redesign is proposed here.

Validation comprised the specified diff, the living sections and vector rows, the named vector case inventory, the cited verifier's reach/findings/live-approval paths, and the design rulings and steering record after the blind take. I attempted the independent checker with `PYTHONDONTWRITEBYTECODE=1 python3 docs/standards/vectors/check_group_v1.py`; it stopped before checking cases because local Python lacks `blake3`. The packet's reported 424 steps/350 cases remains supplied evidence, not a run reproduced by this reader. The counterexamples above are deductions from normative checks and the cited implementation, not claimed executed fixtures. Passing existing fixtures would not resolve them.

Only this review file was written. No implementation, tasks, standard, vectors, change banner, git index, git history, or Beads state was changed.
