# Advise: add-group-verifier (second pass)

> **ADVISE:** accept
> **READER:** grok-arch-review
> **SPAWN:** /Users/dukejones/work/IdentiKey/identikey-protocol/.spawns/add-group-verifier-advise-1795916753-69155-27ff0c3f

Accepted commit: `eaff0e72d0523cdc8c2cb7ca7ebc609bf5f18edf` (`eaff0e7`).

Text read: `docs/standards/identikey-group-v1.md` at that commit (the working copy matches), the diff `12dbfef..eaff0e7` of that file, and the first review `2026-11-28-advise-grok.md`. `design.md` was opened only after the blind take, and only to compare. No other file was edited. The crate and the published vectors still predate this amendment; that is not part of the verdict.

## Blind take

Written from the Why, from §9.2, §9.3, §10, §13, §14, §14.1, §15, and §17, before `design.md` was opened.

Pin one order for a call: bytes, walk, merge, a finding governs, sibling-settled, tip, head, verdict. The same bundle and the same record must yield the same verdict and the same stored record. Pin a conflict as two settled entries with one parent, both carried in this bundle and both verified in this call. The stored tip is a hash. It is not a record, and it is not half of a conflict. Keep a conflict and an unsupported sequence together. The lower sequence is the verdict. At one sequence, unsupported is the verdict. A new finding replaces a stored one only when its sequence is lower. With more than two settled entries at one sequence, store the two lowest hashes in the bytewise order this standard already uses for digests (§4.3), so the order of `rival` does not choose. A walk that stops on a rejected entry shows nothing from its rivals. A rival that is unreadable and not established is ignored. Refuse to infer a conflict from the tip hash: a missing tip is tip-rollback, and a guessed sequence is the wrong sequence when the chains parted earlier. Refuse to let the tip or the head discard a finding this bundle just verified. Refuse to treat an established unreadable entry and one settled sibling as a conflict with each other. Tradeoff: a verifier whose tip is the attacker's entry, later shown only the honest sibling, stays on the attacker's chain until the caller presents both entries in one bundle. That leaves a captured verifier able to authorize the fork. Storing a parent hash and freezing on a same-parent mismatch would close only that recapture. A fork that has grown past the part point still has no sequence a hash can name. v1 already carries a verifier that has seen only one chain. I would accept that tradeoff and not require the parent hash.

## After the design

The take stands. Design gaps 20 and 21 are the older reading of the same sentences. Gap 20 says only a conflict below the unsupported sequence counts, and that one readable settled rival beside an unreadable entry at that sequence is not a conflict. §14.1 keeps the second of those and drops the first: two settled entries at the unsupported sequence are still a conflict, the pair is stored, and unsupported is the verdict. That is the memory J1 asked to keep. Gap 21's "a stored finding governs every later input" matches step 4; its "new findings are merged" is narrowed by step 2, which does not merge rivals of a rejected chain. The design does not require a parent hash on the tip. Nothing in those gaps is a reason to hold the standard.

## (a) J1 is resolved

§14.1 is a total order for the verdict and for the stored record. Two verifiers given the same input and the same record follow the same steps and keep the same bytes. "Lowest" and "ascending" for entry hashes are comparison as bytes, the order §4.3 states for digests and §5.2 states for byte strings. The walks:

- **Conflict and unsupported in one bundle, different sequences.** Each kind contributes its own lowest sequence. Both are stored (step 3). The verdict is the lower sequence (step 4). A conflict at 2 and an established unreadable rival at 4 store both and report conflict at 2, which is `record-both-findings`. The swap reports unsupported. The tip and the head are left as they were.
- **The same sequence.** An established unreadable entry and a settled entry beside it are not a conflict with each other. Two settled entries at that sequence still are, and the pair is merged. Unsupported is the verdict. The conflict pair remains in the record. One settled entry beside the unreadable entry stores unsupported only.
- **A stored finding, and bytes over the cap or not a bundle.** Step 1 shows nothing and goes to step 4 with the record unchanged. The stored finding is the verdict. Lower sequence wins; at one sequence, unsupported wins. There is nothing new to merge, because the bytes are not read. With no stored finding, the byte rejection is the verdict and the record stays empty of findings.
- **A second conflict, lower or higher.** The bundle's finding is its lowest conflict. It replaces the stored pair only when that sequence is lower. A higher one, or another pair at the same sequence, leaves the stored pair. The verdict is the pair the record holds after that rule, not the pair that was declined. The same rule, on its own sequence, applies to unsupported.
- **More than two settled entries at one sequence.** The pair is the two lowest hashes, then stored ascending. Which of them is in `entries` and which is in `rival` does not change the pair. The pair can exclude the chain's own entry. The sequence is still a double settlement, so the freeze holds. A later call that shows a different pair at that sequence does not replace it.
- **A chain rejected at an entry, with a rival that would have been a finding.** The walk stops at the rejected entry. Step 2 goes to step 4 with the record as it was. The rival is not merged. With no stored finding, the verdict is that entry's reason and the record is unchanged (`finding-before-tip`). With a stored finding, step 4 reports the finding and the record stays as it was. A caller who has the finding without the bad tail submits that bundle; this call does not erase a finding already stored.
- **A settled rival beside a pending entry.** The walk stops at the pending entry. One settled rival there is one settlement record, so step 3 stores no conflict. Step 4 does not fire. Step 5 rejects `sibling-settled` and stores nothing. Two settled rivals there are a conflict at step 3, step 4 is the verdict, and step 5 does not run (`rival-two-settled`). An established unreadable rival there is unsupported at step 3. A stored finding already in the record fires at step 4, so step 5 does not hide it and does not replace it.

Step 6 runs only when the record holds neither finding and step 5 did not reject. `head-rollback` runs only when that record also holds no tip. A rejection at step 1, 2, 5, 6, or 7 leaves the record as it was, and step 3 has not changed it on any path that reaches 5, 6, or 7.

## (b) The tip is not a record

The answer is sound, and it is sufficient for v1. No stronger rule is required before an implementer builds.

The case in the first review was a verifier that had stored an extending rival as its tip and was later shown a different settled entry at that sequence. §14.1's worked example is that case. The bundle that also carries the stored entry as a rival has two settled entries with one parent, merges the conflict at step 3, and never reaches the tip check. The bundle that does not carry it has one settlement record, fails step 6, and stores nothing. The same split across two calls stores no conflict: the first call kept a hash, and a hash has no parent and no receipt. §9.2 and §9.3 say the same thing.

What an attacker who holds replaced keys gets from this, and what the two declined rules would change:

- The attacker can still plant a tip on first contact, and can still freeze a verifier who is shown both entries in one bundle, whatever tip that verifier holds. The tip cannot swallow that bundle. That was the hole.
- The attacker keeps a verifier that already adopted the attacker's chain, for as long as callers show it only the other chain. That verifier goes on authorizing the fork. Freezing it takes a caller who still has the attacker's entry and puts both entries in one bundle. The standard's advice to keep the bundle a tip came from is the whole of that mitigation, and it is advice.
- Inferring a conflict at the tip's sequence from the hash would freeze that captured verifier when the honest chain is shown. It also records the tip's sequence when the chains parted earlier, so the predecessor can be the attacker's later history, and the two hashes do not share a parent. §14.1 requires one parent. A short public prefix would not trip a rule that fires only when a different entry sits at the tip's sequence, so this is not a keyless freeze. It is a mis-named freeze. Declining it is right.
- Putting the parent hash in the tip would freeze the same-parent recapture without the old bytes. It would do nothing for a fork that has already grown past the part point, which is the fork a replaced quorum actually uses. It would change the record to catch the caller who threw the bytes away. Declining it matches the evidence rule the rest of v1 uses: a conflict is two entries checked in this call.

A verifier that has seen only one of two chains carries on. §9.3 already says v1 has no way to tell it otherwise. Separate bundles are that case. The anchor remains the later way to choose a branch.

## (c) The three details, and the consequence

All four are in the text and all four are right.

- A rejected chain shows nothing (step 2), so a rival that would have been a finding is not merged. The rejection is of the evidence. It does not clear a finding the record already holds.
- Sibling-settled is step 5, after a finding has had its chance to govern and before the tip check. A bundle that lacks the tip and also has a pending entry beside one settled rival is `sibling-settled`, not `tip-rollback`. The record changes under neither name. Reporting the sibling is the refusal §13 already gives that chain.
- More than two settled entries at one sequence store the two lowest entry hashes. Input order does not choose. A later pair at that sequence does not replace them.
- A conflict at or above an unsupported sequence is still merged and stored. Step 3 keeps both kinds at whatever sequences they are. Step 4 only chooses the verdict. A same-sequence conflict beside an established unreadable entry is included. Design gap 20's "only a conflict below `u` counts" is the reading this amendment closed.

## (d) N1, N2, N3

All three are written so an implementer can follow them.

- **N1.** §13 and §15: an unreadable rival that fails any of the four checks is ignored, does not reject the bundle, and stores nothing. §17 `unreadable-rival` expects accept. An unreadable entry in the chain that fails those checks is still a rejection of the chain. The two sit on different sides of the walk.
- **N2.** §10: a head's sequence is not past the last settled entry, and a head over a pending entry is past the chain. §17.1 `head-past-chain` uses that wording. §17's `head-past-chain` case is the pending entry at 8 with a head over 8, rejected. A head over the last settled entry, with the next entry pending, is inside the chain. `grant-pending` stays pending, the head is not current, and the grant is not live.
- **N3.** §14 and step 2: the walk stops at the first pending entry, and later entries are not read. §17 `receipt` says an entry after a pending entry that would have been rejected is not read, and the verdict is pending, subject to the later steps of §14.1.

N4 was not part of this amendment. §10.2 is still the real-time bound it was. It is still not a required change.

## (e) Nothing else contradicts §14.1

Checked §9.2, §9.3, §9.4, §10, §11, §13, §14, §15, §16.1, and §17 against the eight steps.

The sentences that used to govern every later bundle now cite §14.1 in the same subsection. §9.3's "whatever it is given later" is followed by the rule that §14.1 picks the verdict when a conflict and an unsupported sequence are both stored. §15's "keeps reporting this" ends on the same citation. §10's unconditional tip refusal is followed by the bullet that the tip and the stored head refuse a bundle only after the merge, and only when the record then holds neither finding. §11 checks a grant only under accept, which step 8 reaches only when step 4 did not fire. §13's per-rival outcomes are the inputs of the merge, and the paragraph before the size cap says a stored or merged finding is the verdict.

One reading that looks like a clash and is not: over-cap bytes that contain a new lower conflict do not merge it. Step 1 does not read them. §13 says the stored record stands unchanged. The new finding is not in evidence until a bundle inside the cap shows it. Both verifiers do that.

The predecessor digest on a conflict or unsupported verdict is the digest this walk computed, and only when the chain reaches that sequence (§17). The record does not keep a parent hash or a state digest. Two verifiers therefore report the same digest or null. A later bundle that reaches the sequence on another chain reports that chain's digest. Nothing new is authorized under the finding, so the digest is history for the caller, not a grant.

## Notes, not required

N5. §14.1 says "lowest entry hashes" and §17 says the stored pair is ascending. The comparison is the one §4.3 names for a digest, as bytes. A sentence in §14.1 that said "compared as bytes" would make the pair obvious to a reader who has not yet reached §4.3. It is already determined.

N6. Design gaps 20 and 21 still describe the older merge. §14.1 is the text to build. This review does not edit the design.

## Verdict

Accept `eaff0e7`. J1 is resolved. The author's answer on the tip is sound and sufficient. N1, N2, and N3 are in the standard. An implementer can build the verifier from the standard as it stands at that commit.
