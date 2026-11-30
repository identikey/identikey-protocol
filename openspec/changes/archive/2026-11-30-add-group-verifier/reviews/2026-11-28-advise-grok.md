# Advise: add-group-verifier

> **ADVISE:** send-back
> **READER:** grok-arch-review
> **SPAWN:** /Users/dukejones/work/IdentiKey/identikey-protocol/.spawns/add-group-verifier-advise-1795915316-45717-a26c020f

Text read: `docs/standards/identikey-group-v1.md` at `12dbfef`. Compared with the same file at `168cc80` (sections 9 and 10, then the amendment diff), with `openspec/changes/add-group-verifier/design.md` (Gaps found, Rulings A1–A10, B, C), `reviews/2026-11-28-code-review.md`, and `reviews/2026-11-28-independent-check.md`. No other file was edited. Stale vector files and the transitional header in §17 are not part of this verdict.

## Blind take, then the amendment

Written from sections 9 and 10 at `168cc80` before the design was opened.

A replaced witness could still sign a fresh head over the prefix before its replacement. A verifier that had stored a later head had to refuse that head. A first-contact verifier, shown only that prefix, had to accept it. The anchor was reserved and was not a v1 mitigation. Memory per XID was the highest head, one conflict, and one unreadable sequence. That memory forgot a settled revocation unless a later head had been stored. Work was bounded per entry and unbounded in grants, roles, nesting, and bundle size. Durable conflict or unsupported state had to come only from authenticated evidence.

The amendment answers that take. Section 9.2 states the residual power of member keys, witness keys, and exit keys, and it says why a rival behind the tip is not ignored. Section 10 adds the tip, which is the memory the old text lacked. Section 5.4 adds the two constants and the nesting bound, and §13 makes a bundle cap a rejection of the evidence. What it does not answer is which finding wins when one bundle, or one stored record, shows more than one of them. That is J1.

## (a) A1, replaced keys

The statements in §8.7, §9.1, §9.2, §9.3, §9.4, §15, and §16.1 match the mechanism.

A key is judged by the sequence it belonged to, at any later time. A member key that has been dropped or re-keyed approves nothing at a later sequence (§8.7) and still approves at the sequences where it met the rule (§4.4, §9.2). It cannot settle. With the witness key of one of those sequences it can freeze that sequence, establish an unreadable entry there, or start another chain. With the exit key of that time it can do the first and the third for a witness-only replacement, and it cannot do the stop, because §15 check 4 admits a witness receipt only. The worked example (W alone, A and B alone, A and B with W, A and B with X) has the sequences right: W heads states 0 and 1 and is admissible at entries 1 and 2; A and B meet `2 of owner` for entries 1 through 4.

A verifier that already holds the real chain past the fork refuses the old prefix and the fork, head or no head, because of the tip. It does not refuse a second settlement or an established unreadable entry behind that tip. A verifier on first contact, or one that has not verified past the fork, accepts the other chain and then refuses the real log. Nothing in v1 removes that. Fetching from more than one place, and destroying replaced keys, are advice, and §9.2 says no requirement rests on the destruction.

The paragraph that refuses to ignore a rival below the tip is sound. The same ignore-rule would hide an equivocation by a witness the verifier cannot tell from a forgery by replaced keys. v1 stops on the evidence. The anchor is the thing that would choose a branch, and §9.5 says the reserved slot protects nobody.

No sentence elsewhere is stronger than this once the qualifications next to it are read. Section 9.1 limits "cannot take a group over" to a witness key alone. Section 9.3 limits "cannot capture the group alone" the same way. Section 9.4's "cannot hold the group" is about a witness that refuses service; the following paragraphs give the replaced witness and the replaced exit key their residual freeze and fork. Section 16.1 says the founding-entry XID removes a rival founding and does not remove a rival chain at sequence 1. Section 10.2's real-time bound is still conditioned on an honest witness.

**Recommendation for the user, A1.** State the exposure and do not mitigate it in v1. Ignoring rivals below the tip would buy liveness by going blind to a real double settlement. The anchor stays the later fix.

## (b) A2, the tip

The tip closes code-review finding F2. On accept, the tip is the last settled entry of the chain, or the settled rival that extends it. On pending, it is the last settled entry before the pending one. It is stored with or without a head, and only when the verdict is accept or pending and the new tip is higher. A rejected bundle, a conflict, and an unsupported finding leave it as it was. The revocation at sequence 2 with a head still over 1 is then a tip at 2, and the log that ends at 1 is refused with or without that head. That is `tip-stored`.

The tip cannot be raised by evidence that was not authenticated. Accept means every chain entry was valid, approved, and settled. An extending rival is stored as the tip only after it passes those same checks, receipt included. A pending entry itself is not the tip. Under every other verdict the stored tip is left alone. A caller who can only hand over a bundle, and who does not hold a quorum's keys and a witness or exit key for some sequence, cannot move it and cannot plant a durable stop.

A bundle that lacks the stored tip entry is refused (`tip-rollback`). Section 10 checks the tip before the head. `head-rollback` is defined in §17.1 as the case where the log does not extend the stored head and the record holds no tip. A record this verifier wrote has its tip at or past its head, so the head rule is only for a record that has a head and no tip.

The remaining hole is not "can an outsider raise the tip." It is "a tip that was raised by a real settlement can then hide the other settlement." That is J1.

**Recommendation for the user, A2.** Add the tip. F2 is a real forgetfulness in the old record, and no dishonest party is required for it. The tip is the verifier's own observation; the head stays the witness's statement. Confirm the tip, and require J1 in the same amendment so the tip does not swallow a freeze.

## (c) A3, limits

The limits do not collide with a rule that can still be met, and they do not strand a group that §8.7 would not already have stranded.

- 16 roles per member sits above the four rule names. A roster entry still has to meet every affected rule, and §8.4 plus the 64-signature cap already bound that. A later version's unreadable entry is not subject to this count, because §15 does not read the roster.
- 1,024 standing grants, expired ones included, follows from replay reading no clock (§6). A delegate past the limit is rejected. `keep` cannot grow the set. A policy entry that keeps all 1,024 fits under the 65,536-byte cap: the digests alone are 34,816 bytes, and a policy entry's signatures are bounded by §5.4 and §8.4. A group at the limit revokes one, or voids some with `keep`, before it delegates. If `revoke` and `policy` are both stranded, §8.7 already says the group is finished.
- Nesting depth, counted from the item itself, with byte strings at depth 0, matches the examples in §5.4. Every v1 body is at most depth 4. A bundle of default-form keys is depth 4, and one with a tagged key is depth 5. The signed-entry envelope is not part of the body's depth.
- The same depth and the 65,536-byte cap apply to an unreadable body (§4.1, §15). The signature-count limits do not. The byte cap holds such an entry under 874 signatures (an assertion is 75 bytes). Section 15 tells a later version to keep `mech` and `visibility` present and to keep the adoption entry inside the nesting bound and the byte cap. That constraint is admitted, not hidden.
- A bundle cap is a property of the verifier's input. Over the cap is `bundle-too-large`, a rejection of the evidence, and it does not by itself write the record. A verifier that accepts untrusted bundles has to set a cap. The standard does not pretend otherwise, and a long log still has no checkpoint to start from (§5.1).

**Recommendation for the user, A3.** Confirm both constants. Sixteen roles and 1,024 grants are large beside anything v1 needs, small enough that one bundle cannot force an unbounded roster or an unbounded grant set, and neither number blocks a later version whose first new entry is unreadable for the reason §15 already gives.

## (d) A4, rivals

Consistent with §9 and §9.3, and with one exception consistent with the tip.

- An extending settled rival is authenticated, becomes the tip, and is not applied. The verdict is accept at the chain's end. The head is not current. No grant is live. A rival that fails a check is ignored and does not move the tip.
- An established unreadable rival whose parent is a settled entry, including the last one, stores unsupported. Establishment is the four checks of §15, so this is the stop of §9.2, not a bare bundle.
- A pending chain entry beside one settled rival is `sibling-settled`: the bundle is rejected, the verifier does not switch branch, and the tip is left as it was. Nothing unauthenticated is stored.
- Two settled rivals at one sequence store a conflict whether the chain entry there is settled, pending, or absent. Both must have passed validation and settlement.
- A settled rival beside an established unreadable entry at the same sequence does not become a conflict (§13, `unreadable-rival`).

None of these store a finding from a rival that failed its checks. The exception is J1: once an extending rival has been stored as the tip, a later bundle whose chain carries a different settled entry at that sequence does not "have the stored tip entry" under the words of §10, so tip-rollback can fire on the bundle that would prove the freeze.

## (e) A5, unreadable policy

The boundary is exact enough that one implementation cannot store unsupported while another carries on.

Step 1 of §14 runs first: the body is canonical dCBOR and nests at most 16. A failure there is a rejection of the evidence and stores nothing. Only then does §15 classify a `group.policy` entry, by looking up `policy`, then `mech`, then `visibility`, and taking the first test that fits. Absent `policy`, a `policy` that is not a map, or either of `mech` and `visibility` absent, is malformed and stores nothing. Either value present and not the v1 bytes is unreadable, whatever the other value is, including when the other is absent. Both present and equal to the stated bytes (the 59-byte `mech` map and the text `public`) is readable. Extra slots, a missing slot, a non-map `mech`, and a non-text key change the encoding and are unreadable. A later version that wants v1 verifiers to stop keeps both fields present and stays inside the nesting bound. An adoption entry that omits one of them and leaves the other at its v1 value is malformed, and the verifier does not stop.

A non-established unreadable rival is specified by the cross-reference, not by the ignore-rule. Section 13 says an unreadable rival is not checked the way that ignores a failed rival; it gets §15. Section 15 says a failure of the four checks rejects the evidence and stores nothing. See note N1 for the generator, which still expects the other result.

## (f) A6, A7, A8

A6 is right. Consent to a role gained in the entry is a signature by a key that member holds after the entry. A key the same entry removes still approves (§4.4) and is not consent. The K1/K2 example follows. An added key remains consent only, and still does not count as an approval.

A7 is right. A grant is checked only under accept (§11, §14). Current requires accept, a head over the last entry, and no extending settled rival (§10). Pending, conflict, and reject make no grant live, including a grant that stands at the predecessor while the bundle carries a later pending entry and a fresh head over that predecessor. A bundle that ends at the predecessor is a different verdict. `grant-pending` matches this.

A8's sentences are in the text: one failing rule and single-fault vectors (§14, §17); signature-count limits do not apply to an unreadable entry and the byte cap does (§5.4, §15); every body is canonical dCBOR (§4.1); accept authorizes a new action only with a current head (§14); a head that fails its checks rejects the bundle (§10); a founding entry with no settlement record is pending with no state (§9, §14); a receipt time is not compared with the verifier's clock (§9); an entry with no signature is rejected (§4.3); an unreadable entry's sequence in the receipt is the parent's plus one (§15 check 4).

## (g) A9, order of checks

For a published single-rule case, yes. Steps 1 to 8 of §14 are ordered, the first failing step is the one reported, and order inside a step is open. Section 17.1 is conformance. Each vector case is constrained so that the first failing step breaks one rule, so two implementations name the same reason, the same pending cause, and the same grant refusal on those cases.

That does not decide a bundle that fails two of the record rules at once. J1 is that case.

## (h) The stored record

Per XID, one durability, and the caller keeps the record: the bytes do not carry the XID (§14). The four fields are the highest head (ordered by sequence, then time), the tip (sequence and entry hash), one conflict (sequence and the two hashes), and one unsupported sequence.

What is stored under each verdict, when the bundle shows only one of these, is determined:

| Verdict | Head | Tip | Conflict | Unsupported |
|---|---|---|---|---|
| accept | stored if it verifies and is higher | last settled entry, or the extending settled rival | unchanged | unchanged |
| pending | stored if it verifies and is higher | last settled entry before the pending one | unchanged | unchanged |
| conflict | unchanged, and the head is not checked | unchanged | the pair just verified | unchanged, unless this bundle also established an unreadable entry |
| reject, `unsupported` | unchanged, and the head is not checked | unchanged | unchanged, unless this bundle also verified a conflict | the sequence |
| any other reject | unchanged | unchanged | unchanged | unchanged |

A stored conflict or unsupported finding governs a later call even when the new bytes are over the cap or are not a bundle (§13). A lower head that still verifies is not stored. The stored head is not reused to authorize: no head in the bundle is `grant-no-head`.

What is not determined is the row where two of those findings are in play. Section 9.3 says a stored conflict governs whatever bundle follows. Section 15 says a stored unsupported finding does the same. Section 9.2 says a freeze or a stop is not refused however far behind the tip. Section 10 says a bundle that lacks the tip entry is refused, and names only two places the entry may sit: in the chain, or as the rival that extends the chain. The record format in §17 allows `conflict` and `unsupported` together and does not say which governs, which pair is kept when a second conflict is verified, or that a finding verified in this bundle survives a tip failure. J1 is that gap.

## Required changes

### J1. Precedence when the record shows more than one finding

- **Sections:** §9.2, §9.3, §10, §13, §14, §15, and the record in §17.
- **Classification:** normative. It changes what is stored and which verdict is reported. It is security-relevant because it is the difference between a permanent freeze and a tip-rollback that hides the other settlement.
- **What is wrong:** the sentences that each claim to govern every later bundle cannot be obeyed together. A verifier that has stored an extending rival as its tip, and is later shown a different settled entry at that same sequence, can follow §10 and return `tip-rollback` without storing the conflict §9.2 and §9.3 require it to keep. A record that already holds both a conflict and an unsupported sequence has two verdicts and no rule. A second conflict at a lower sequence has no rule for whether it replaces the stored pair, and the predecessor a conflict reports is exactly "what was done before stays done."
- **What would satisfy:** one normative paragraph, cited from those sections, that a verifier can apply as a total order:
  1. Check rivals before consulting the stored record.
  2. Merge findings from this bundle into the record before any tip or head refusal. Keep both a conflict and an unsupported sequence. A new conflict replaces the stored pair only when its sequence is lower. A new unsupported sequence replaces the stored one only when it is lower. At one sequence, an established unreadable entry governs, and a settled rival beside it is not a conflict (this last clause is already in §13).
  3. If the record then holds either finding, that finding is the verdict. The lower sequence wins. At the same sequence, unsupported wins. The tip check and the head check do not run, and they do not discard the findings just merged. This includes a bundle that is over the cap or is not a bundle, which §13 already says for a finding that was already stored.
  4. The tip check runs only when the merged record holds neither finding. `head-rollback` runs only when it also holds no tip.

## Notes, not required

N1. A non-established unreadable rival. Section 13 points that rival at §15, and §15 rejects the evidence and stores nothing. The generator at `12dbfef` still expects the bundle to be accepted (`vectors.rs`, "an unreadable rival that is not established is ignored"). The standard is the one that picks a result. When the vectors are regenerated, that case has to reject. If the intention is still to ignore it, §13 has to say so; the text as it stands does not.

N2. Section 10 says a head's sequence is not past "the last entry." Section 17.1's `head-past-chain` says "the last settled entry." The reason name is the one that decides a head over a pending entry. Aligning the prose in §10 with §17.1 would remove the only other reading.

N3. Section 10's pending tip ("the last entry before the pending one") and §9's "state stays at the predecessor" together mean the walk stops at the first pending entry. One sentence in §14 would make that obvious. It is already determined.

N4. Section 10.2 is unchanged and still gives a real-time bound only when the witness is honest about what is current, both clocks are in range, and the bound is `head_age` plus 60 seconds on the real-time claim, not on the computed-age test. The tip is a separate memory. It does not tighten that bound for a verifier that has never seen the later entry.

## Verdict

Send back for J1 only. A1, A2, and A3 should be confirmed as they stand. With J1 added, an implementer can build from this standard. Without it, two implementations can disagree on the verdict and on the stored pair in the case §9.2 exists to define: a freeze or a stop shown to a verifier that already has a tip.
