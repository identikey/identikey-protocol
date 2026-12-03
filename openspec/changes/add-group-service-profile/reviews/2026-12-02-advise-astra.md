# Architecture review: add-group-service-profile

> **ADVISE:** send-back
> **READER:** astra-arch-review
> **SPAWN:** /Users/dukejones/work/IdentiKey/identikey-protocol/.spawns/add-group-service-profile-advise-1796262922-83195-7e06491d

## Blind take (written before reading the draft or design)

1. Pin the exact media types, canonical payloads, identifiers, routes, and error envelopes.
2. Pin founding without predecessor state and how its signatures accumulate before settlement.
3. Pin proposal identity independently of its growing signature envelope, including merge races.
4. Pin settlement retry and concurrent sibling behavior without inventing canonical consensus.
5. Pin atomic durable witness reservations before signing, including recovery and key reuse.
6. Pin how a new witness learns its chain and how callers catch a registrar up to it.
7. Preserve verifier-relative retirement, tip reachability, and permanent findings exactly.
8. Refuse to turn arbitrary submitted evidence into a global halt or a new verifier rule.
9. Refuse to infer independent custody from an operator's silence or its own declarations.
10. Expect a tradeoff between public evidence submission and durable service poisoning; distinguish authenticated evidence from authenticated callers.

## Verdict and scope

**Send back.** Reviewed the draft at `d8b2dcfa89c31102e0226be1928fea36bc6fdb03` (`d8b2dcf`). I would not yet give this contract to the four implementers. The required changes below are contract and safety corrections, not requests to implement the services or change the group standard.

The blind concerns were substantially answered: dCBOR throughout, content-based proposal identity, one-entry delivery, durable receipt reservations, explicit exit delivery, and separation of custody from approval ceremony are good choices. I accept the reasons for rejecting longest-chain selection, receipt preference, and a second JSON codec. I do not require a competing transport design. The unresolved problems are at the boundaries between those choices.

## Rulings (a)–(g)

- **(a) Completeness — not yet.** Founding delivery needs an explicit empty-chain branch; signature merging has a contradictory example; witness delivery statuses, interrupted reservations, and multi-entry catch-up need determinate behavior. Required changes 3, 5, and 6 cover these. The normal two-proposal race, nonce request shape, and exit receipt payload are otherwise well specified.
- **(b) No verifier-rule change — not yet.** The draft's definition of a settled unreadable entry and its assertion that the witness's verifier tip equals its register tip conflict with the group standard's treatment of unreadable entries. Rejecting all later evidence at an unsupported registrar also prevents findings the standard would merge. See change 2. The four open-proposal names are correctly spelled and are reasonable first-failure categories, subject to the caveat already in section 3.
- **(c) Witness — strong foundation, unresolved safety boundaries.** Durable uniqueness before signing, fixed receipt time on retry, retention after replacement, and refusal after uncertain recovery are the right requirements. F9 is defensible for findings established against an initialized witness's verified chain; it is not safe to apply indiscriminately during anonymous incremental bootstrap. Discovery of a missing own receipt also needs to activate the recovery rule, not merely an optional alarm. See changes 1, 3, and 4.
- **(d) Registrar — mostly sound, with one evidence-retention defect.** Checks before storage prevent invalid-chain poisoning. F5 is a defensible local branch choice, not canonical consensus. F6's optional refusal is sound for the bundle served now; reactivation on later key reuse is an explicitly accepted limitation, not a verifier change. F4 need not prove an incomplete entry will eventually pass: masked state-digest or lockout failures cost storage, and completed entries must still pass. However, section 5.2 rule 6 must not suppress earlier rival evidence after an unreadable terminal entry (change 2).
- **(e) Callers — the blanket beyond-load claim is false as written.** Anyone holding an approved proposal may legitimately race to settle it; the approvals authorize that. Anyone may legitimately publish evidence that freezes a verifier to which it counts. But section 6.6 also lets an unauthenticated caller exploit a new witness's temporary bootstrap prefix to cause a permanent service-wide refusal even when that evidence is retired on the group's established chain. This harms availability beyond load (change 1). Merely saying the operator may authenticate does not establish that no route needs protection against this case.
- **(f) Custody — does not meet the packet's strict independence test.** Absence from `held` alone correctly proves nothing, and the separate exit line and treatment of `not-shown` are good. Nevertheless another member's word is explicitly allowed to put keys in `O`; it is an input other than the tester's own knowledge that can yield `independent`. Moreover `H` overrides `O`, so changing an operator answer can change the computed result to independent when an outside assertion already exists. The unconditional claim that an answer can never do this is stronger than the algorithm. See change 7.
- **(g) Vectors — accept deferring filled vector files.** No new cryptographic transcript requires a new cryptographic fixture set. Named behavioral cases in this standard, implemented in the subsequent service/client suites, are sufficient for this version once the required semantics below are pinned. Add the named regression scenarios requested below; independently guessed expectations are not conformance.

## Required changes

### 1. Sections 6.3 rule 7, 6.6, and 9: protect witness initialization from historical-evidence poisoning

**Classification: blocking availability / trust-boundary defect.**

Concrete sequence: the established group chain replaces W0 with W1 and retires keys used by a historical rival. W1 is new and is fed the chain one entry at a time. While W1 has only the earlier prefix, a caller submits that rival, signed by W0 and the old quorum. It counts against W1's temporary prefix, so W1 stores a permanent finding. Delivering the remaining legitimate replacement chain cannot clear it; W1 will never serve this group. Verifiers already at the established tip would ignore precisely that rival under §9.2. The caller need not hold any current member key or control W1. The optional advice to take a log from an owner-named source does not prevent another caller interleaving delivery.

F9 extends a verifier-local permanent finding into denial of a shared witness service. That is an understandable fail-closed policy once the witness is initialized, but bootstrap must not make arbitrary arrival order the authority for initialization.

**Satisfy:** define a protected initialization boundary, including who selects the initial chain/checkpoint, when imported evidence becomes eligible to create the witness's persistent record, and how concurrent requests are handled. An operator-approved complete bootstrap with an explicit expected tip is one possible solution; it need not change verifier semantics. State the residual first-contact trust honestly and narrow section 9's no-harm-beyond-load claim. Add a case with an old-key rival interleaved before the replacement that retires it. Keep the ordinary initialized-witness finding stop, including no fresh heads, unless the conductor explicitly chooses another service policy.

### 2. Sections 3, 5.2 rule 6, 6.2, and 6.6: separate unreadable evidence from a settled state and continue accepting relevant evidence

**Classification: blocking protocol-semantic mismatch / hidden findings.**

Section 3 calls an unreadable entry passing §15 a settled entry. Section 6.6 appends it as the tip; section 6.2 says the stored §14 record has that same tip and the witness keeps state at it. But group §9.2 expressly says an unreadable entry is never one of the chain's settled entries; the last settled entry is its predecessor. Group §§10, 14.1, and 15 leave the stored tip/head unchanged under a finding, and there is no resulting state the v1 service can compute. `check.rs` confirms this distinction: `Checked::Unreadable` has no applied state, and replay stops before it.

Separately, section 5.2 rule 6 refuses **further entries for the group** after an unreadable tip. Suppose the served chain ends in an established unreadable entry at 5, and evidence of a conflict at 2 is delivered afterwards. The registrar rejects it, yet group §14.1 would merge that conflict and give it precedence over unsupported at 5. This is not an inability to apply a successor to an unknown state: the evidence's parent and readable state already exist.

**Satisfy:** distinguish the stored terminal unreadable object, the last readable settled state, any service storage cursor, and the §14 verifier record. Preserve the exact §14.1 record updates and finding precedence. Refuse successors requiring unreadable state, but continue checking, storing, and serving rivals against readable ancestors; witnesses must likewise allow lower findings to merge. Add cases for an unsupported chain followed by lower conflict/unsupported evidence, and verify that the tip does not advance to the unreadable entry.

### 3. Sections 6.2–6.7 and 7: complete the reservation lifecycle and concurrency contract

**Classification: blocking durability / observable-state ambiguity.**

The register row is described as immutable and as containing a `Settled`, yet step 8 deliberately precedes creation of its receipt. Step 9 says the entry becomes the tip, while sections 6.5 and design F10 say the tip moves when the row is written. Recovery prose says to sign from the reservation when asked again, but the routes that read a row, request a head, or deliver a rival while that reservation lacks a signature do not have an explicit contract. A `Settled` cannot be returned without its receipt. In particular, a concurrent finding must not strand the only copy of a previously committed reservation without a defined recovery outcome.

**Satisfy:** specify reservation versus materialized receipt, the atomic boundary for tip/state/record updates, and serialization across `settle`, delivered entries/findings, and `head`. Specify whether GET and retry finish a committed reservation or return a defined temporary refusal, and how that interacts with a finding committed after the reservation. Ensure no head is issued for a prefix whose receipt cannot be recovered and no second entry can acquire the reserved sequence. Add crash tests that resume via GET and head, not only via the same settle request, plus a delivery/finding race. This is a service state-machine requirement, not a demand for a particular database implementation.

### 4. Sections 6.6 and 6.9: make unknown own receipts trigger a mandatory recovery decision

**Classification: blocking key/store recovery ambiguity.**

A valid own-key receipt missing from the register is concrete evidence that the register/key exclusivity invariant has failed. Section 6.6 accepts it and only advises an alarm. Section 6.9 forbids continued settlement when unpublished lost receipts cannot be ruled out. Those instructions need a normative connection: importing the one exposed receipt does not prove there is no other lost receipt at the next sequence. Nor does it establish that another process cannot still sign with the key.

**Satisfy:** require entry into the section 6.9 recovery condition on discovery, with continued signing permitted only after the operator can establish complete durable history and exclusive signing control. If that cannot be established, retire/replace the key as specified there. Define head behavior during uncertain recovery too: a reconstructed prefix is not evidence of currentness. Distinguish a genuinely new witness importing receipts by other keys from one discovering its own unexplained signature. Add a case where restoring the visible own receipt leaves an unpublished successor unaccounted for; it must not resume settlement.

### 5. Sections 5.5, 5.7, 8.1, and 11: correct the co-signing merge contract

**Classification: blocking interoperability contradiction.**

Section 5.5 and `proposal-merge` say two members can each submit the same entry with their own signature and obtain the union. The `actor` is fixed in that entry's content. Under group §4.4 and draft section 3, a request signed only by the other member fails `actor-not-signer`. Step 3 checks before step 5 merges, so the advertised example cannot work. This is also relevant to founding collection.

**Satisfy:** choose and state one behavior. The simplest is to require every full `Proposal` submission to include the actor's valid signature, revise the example/case to show that shared signature in both requests, and use `/signatures` for a standalone co-signature. Alternatively define a different, explicitly validated merge order without weakening the entry admitted to storage. Keep merge operations atomic and say that a failing merged check stores no partial changes. Qualify the retry table for proposals that have since expired, settled, or become superseded; those routes do not always return the table's 200 stored view.

### 6. Sections 5.8, 6.6, and 8.2: pin bootstrap placement, delivery responses, and catch-up order

**Classification: blocking contract completeness.**

The founding delivery has no parent and the empty service has no tip. Section 5.8 steps 4–5 nevertheless select chain versus rival by comparing its parent to the tip, without saying that the no-chain founding is installed as sequence 0. The same procedure is imported by the new witness. Section 6.6 does not specify success status for extension and known delivery; section 7 specifically says a finding answers 200 whereas registrar storage normally answers 201. These should not be left to analogy.

Section 8.2 tells the client to fetch and deliver the entry at the new head's sequence. If the registrar is at 2 and the witness at 5, delivering 5 yields `parent-unknown`; the missing entries 3 and 4 are required first. The draft has the tools to recover, but the normative client recipe does not give the complete order.

**Satisfy:** explicitly install a validated founding entry on an empty chain, with its resulting `Placed` and status; define witness extension/known/ignored/finding statuses and post-operation tip semantics. In catch-up, fetch and deliver every missing sequence in ascending order, verify the resulting chain, and obtain/retry a usable nonce head if the chain changes during catch-up. Cover an unknown group, an unsettled founding proposal, and a registrar several entries behind its witness in the conformance cases.

### 7. Sections 10.3–10.4 and design F14: make the independence guarantee match its trust inputs

**Classification: blocking safety-claim / requirements mismatch.**

The explicit answer to the packet's question is **yes**: another member's word can put a key in `O` and thus produce `independent`. That is permitted by the draft but is not the tester's own custody knowledge. Attribution in the UI discloses the trust assumption; it does not remove it.

There is also an overstatement about operator input. Let an outside assertion already nominate key K. When the operator reports K in `H`, held wins and K cannot count. If the next answer omits K and the person has no separate knowledge it is held, an implementation rebuilding these sets from current inputs may count K and yield `independent`. Thus an operator answer can change the result in that direction; omission does not create the assertion, but it does remove its disqualifier. The draft specifies no durable retention of previously admitted custody and no explicit clearing rule.

**Satisfy:** for the strict guarantee requested here, reserve `independent` for sufficient keys whose outside custody the tester knows, and keep third-party assertions as a separately disclosed conditional assessment that does not satisfy that result. Preserve positive knowledge of operator custody rather than silently clearing it on an omitted response; state what evidence or explicit user action may change that knowledge. If the conductor instead intends a word-of-other-members trust model, make that a conscious requirement decision and narrow the unconditional guarantee accordingly before implementation. Retain the separate exit assessment and fail-closed treatment of unknown keys. Add cases for another member's mistaken outside claim and for an operator first reporting K held and then omitting it.

## Non-blocking notes

- F6 is a deliberate storage tradeoff: a refused retired rival may become relevant if its keys return. The design acknowledges this; keeping that caveat in the normative profile would help operators understand what they are discarding.
- F4's phrase “fails only for want of signatures” should be read as the documented first-failure classification, not proof of eventual approvability. The accompanying caveat and the crate support that interpretation. No new partial-validation API is required.
- Service limits, lack of pagination, and lack of partial log replay are acceptable v1 scope choices. They do not require a new anchor or another consensus mechanism.

## Validation and handoff

Read the required living-standard sections and member-held-authority notes before writing the blind take; then compared the draft, design F1–F15, spec delta, and tasks. Inspected the reference crate's check/replay boundary for unreadable entries. HEAD matched `d8b2dcf`. No product code, standard, task file, index, or issue state was changed. This review is the only written artifact. No cryptographic test execution was needed for these textual contract findings.
