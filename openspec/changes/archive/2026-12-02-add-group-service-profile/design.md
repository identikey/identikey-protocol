# Design: add-group-service-profile

The contract is the draft standard,
`draft/identikey-group-service-v1.md`, which becomes
`docs/standards/identikey-group-service-v1.md`. This file says why it
is shaped as it is. Where the two disagree, the standard wins and the
disagreement is a finding.

`identikey-group-v1.md` is "the group standard" below. A bare section
sign is one of its sections.

## What was fixed before this design

- The rules live in a new standard beside the group standard, not as
  an amendment to it and not as an identikey-core API note (campaign
  DECISION 1). The group standard's §18 puts a registrar, HTTP routes,
  a CLI, and an approval ceremony out of scope, and its verifier text
  was accepted after seven reviews.
- A registrar and a witness are separate roles. One operator may run
  both, and identikey-core will. The profile still lets them be two
  operators.
- The profile changes no verifier rule.

## The forks, and what was chosen

### F1. One codec: dCBOR in every body

Every request and response body is deterministic CBOR with the media
type `application/cbor`, errors included.

The payloads are byte strings inside dCBOR already (`Settled`,
`LogBundle`, a head). A JSON wrapper would need a text form for every
one of them and a second set of rules for what is canonical, and the
encoding conventions forbid byte arrays in JSON. One codec means a
client and a server need the decoder they already have for the group
standard and nothing else.

Rejected: JSON bodies with `b64:` fields (two codecs, and a re-encode
between the wire and the verifier). JSON for errors only (a client
would need both to read one response).

Cost: a person cannot read a response with `curl` alone. `ikey` is the
tool for that.

### F2. Identifiers in a path are base58, and a nonce is never in a URL

A group is its XID and a proposal is its entry hash, each 32 bytes and
each base58 in a path, which is what `encoding-conventions.md` gives a
short stable identifier. A 32-byte value has exactly one base58 text,
so a path names one group. The head request is a `POST` so that the
nonce travels in the body as bytes.

### F3. A proposal is named by its entry hash

The entry hash is over the content and not the signatures (§4.2). It
is stable while signatures are collected, it is what a receipt and a
head already name, and for a founding entry the XID is fixed by the
same bytes. Nothing new is invented to name a proposal.

### F4. A registrar checks before it stores

The registrar is trusted for nothing, and it still has to run the
check. One invalid entry in a served chain makes every verifier reject
the bundle (§14.1 step 2). A registrar that stored unchecked bytes
could be stopped, for every reader of a group, by anyone who could
reach it. The same check is what makes caller authentication
unnecessary: an entry after the founding one needs a member's
signature to be stored at all.

A proposal is stored while it is **open**: its check fails only for
want of signatures. The profile defines open by the four §17.1 names a
missing signature produces (`rule-not-met`, `guard-not-met`,
`acceptance-member-unsigned`, `acceptance-key-unsigned`). This is
exactly what `identikey_group::check_entry` and `check_founding`
return today, so a registrar gets the definition from the crate
without new code in it.

The group standard does not fix the order of rules inside one step
(§14), and the state digest is step 7. So an open proposal may hide a
fault that only shows once it is fully signed. The profile says so and
accepts it: the proposal costs storage and lapses at `exp`. Requiring
the registrar to prove that a proposal can be approved would need a
check the group standard does not define.

### F5. The served chain only grows, and the first settled entry wins the place

A registrar that holds two settled entries at one sequence has to put
one of them in `entries` and the other in `rival`. Three rules were
considered.

- **Longest chain.** Rejected. Holders of replaced keys can build a
  chain of any length from an old sequence (§9.2, the fork). A
  registrar that moved to the longest chain would hand that chain to
  every reader on first contact, and every client that had verified
  the real chain would start refusing the registrar's bundle
  (`tip-rollback`).
- **Prefer the witness's receipt to the exit key's.** Rejected. It
  takes the witness's side in exactly the case the exit key exists
  for.
- **First seen, never goes back.** Chosen. It is the rule a verifier
  follows for its own tip (§10), so a registrar never serves a bundle
  that a client who verified its earlier bundle would refuse for the
  tip. The other entry is kept as a rival, and the verifier decides
  what the pair means (§13, §14.1).

A registrar serves one chain. It refuses a settled entry whose parent
is not on that chain. A client whose tip is on another chain is
refused by its own verifier, which is what the group standard already
says a caller sees (§9.2, "the rule serves whichever chain a verifier
is on").

### F6. Rivals are kept, with one permitted refusal

A registrar keeps every rival and serves it. The one refusal the
profile permits is a rival that is retired evidence against the
registrar's tip. Every verifier given the registrar's bundle would
ignore that rival, because the second check reads the end state of
the bundle's chain and not the verifier's record (§9.2). Without this,
holders of replaced keys could make a registrar store rivals without
limit. The refusal is a MAY. A registrar that does not implement the
second check stores everything.

Known cost: a rival that is retired today could count again if the
chain later names the same key again (§9.2). Whoever holds it can
deliver it again then.

### F7. One route delivers every settled entry, one at a time

`POST .../entries` takes a `Settled`. A founding entry, an entry the
witness just settled, an exit-settled entry, and a rival all arrive
that way, at a registrar and at a witness. A bundle upload was
considered and not taken: it makes every delivery cost the whole log,
and "deliver in order" is simple.

### F8. The witness is a verifier with a register

The witness's rules come from treating it as a verifier of its groups
that also signs.

- It keeps the stored record of §14, and beside it a register. The
  register's chain ends at the witness's tip, the last entry it knows
  is settled. The record's tip is the same entry while the record
  holds no finding. Under a finding the record's tip stays where it
  was (§14.1) and the register may still grow by imported rows.
- Its **register** has one row for a sequence. The row is written
  durably before the receipt is signed. Uniqueness of the row is what
  decides a race.
- The row stores the time. Ed25519 is deterministic, so the receipt
  is a function of the row and the key. The profile therefore has no
  state "reserved, receipt not yet made": the row is the decision, and
  every route that needs the receipt (a repeated settle, the read
  route) signs from the row. The row, the tip, the state, and the
  record's tip change in one durable write. A head over the new tip is
  safe at once, because the entry it names can always be returned in
  full. A finding stored after a row does not strand the row (first
  advise, T3).
- The row stores the entry. A witness that settled an entry nobody
  else kept can give it back. Without that a sequence could be settled
  with no entry to show, and the group would be stuck.
- The draft uses two terms exactly. A **new settlement decision** is
  a row written with the witness's own key by a request to settle. An
  **imported row** is written by a delivery or at admission, for an
  entry another key settled or that an unexplained receipt under the
  witness's own key shows was settled. It decides nothing and signs
  nothing.
- An imported row exists for a sequence that another admissible key
  settled. So once a witness has been shown an exit-settled entry, it
  signs nothing else there. This is the profile's answer to the group
  standard's advice that a witness replaced through the exit path "may
  not know of it. Tell it, where you can" (§9.2).
- A receipt under its own key that the register does not explain
  puts that key into recovery, in every group: no new settlement
  decision and no head with it until the operator has established
  that the register is complete and the key signs nowhere else. Where
  the entry extends the tip it is written as an imported row that
  records the key; a row the register already has at that sequence is
  not changed. Importing the one receipt that showed the gap does not
  show there is no other (first advise, T4). The witness inspects a
  receipt only in a well-formed container (third advise, V1, campaign
  DECISION 4).
- An unreadable entry is never a row and never the tip, at a witness
  or at a registrar. §9.2 says an unreadable entry is never one of the
  chain's settled entries, and no state can be computed after it. Both
  services keep it as a rival, and both go on taking evidence against
  readable ancestors, so that a finding at a lower sequence is not
  hidden (first advise, T2). The first draft had a registrar stop at an
  unreadable tip. That was wrong.

### F9. A witness under a finding signs nothing

A witness whose record holds a conflict or an unsupported sequence for
a group makes no new settlement decision and signs no head for it.
It still takes deliveries: an imported row is written, the record's
tip stays as §14.1 says, and a finding at a lower sequence is merged.
Under a finding nothing new is authorized (§9.3, §15). A fresh head
from the witness would let a relying party that has not seen the rival
treat a grant as live.

This is the one place the profile makes a witness do less than the
group standard strictly forces. It follows from the witness being a
verifier. The first advise found it defensible for a witness that
holds the group's chain, and unsafe for one that is still being given
it. F16 answers that.

### F16. A witness comes to serve a group whole, by its operator's act

Found by the first advise (T1). The first draft let any caller hand a
new witness a group's chain one entry at a time. While the witness
held a prefix, a rival made with keys the group had since replaced
counted against that prefix, and F9 turned it into a permanent refusal
to serve the group. The caller needed no current key.

Chosen: no route builds a witness's first chain. A witness serves a
group because it settled the founding entry, or because its operator
admitted the group with a bundle of the whole log and a tip the owners
gave. The witness verifies that bundle from a record holding that tip
(the caller-given tip of §9.2), and writes every row at once. A rival
that the full chain retires is retired before the witness judges
anything.

Rejected: an "initializing" state on the public route, in which only
extending entries are taken. Rows are immutable, so an entry of
another branch delivered first would be kept, and the witness could
never reach the tip its operator named.

Cost: the incoming witness of a replacement needs an act by its
operator. The owners have to deal with that operator anyway to be
served. What is left is the trust in the tip the operator is given,
which the standard states.

### F10. The witness serves a head only over its tip, and a new one each time

A head over an earlier entry is the "hide" of §9.1. The witness's tip
moves when the row is written, which may be before the registrar has
the entry. A client that gets `head-past-chain` fetches the entry from
the witness by sequence and delivers it. That is why the witness has a
`GET .../entries/{seq}` route and is otherwise not a store.

### F11. The settle request carries the entry and not the log

The witness holds its chain, so a request is the entry and its keys.
When the witness lacks the parent it says so (`parent-unknown`) and
the caller delivers what is missing. Sending the log with every
request was rejected for the same reason as the bundle upload.

### F12. Anyone may ask a witness to settle

An approved entry is the owners' decision, and an approval cannot be
withdrawn (§8.6). The witness's answer depends on the entry and its
register and not on the caller. So the route needs no authentication,
and a registrar may forward an approved proposal itself. Operators may
still add their own access rule and limits, which the profile leaves
to them and gives two error names.

### F13. Errors are a name, with the verifier's name beside it

An error is an HTTP status and a small map: `error`, and where it
applies `reason`, `seq`, `entry`, `tip`. `error` says what the server
did. `reason` is the §17.1 name of the failing rule, unchanged, when
the refusal came from the check. A client that already maps §17.1
names for its own verifier needs no second table.

### F14. Custody: an operator's statement only ever shows dependence

The test is: can the `policy` rule be met using only keys the
witness's operator does not hold?

An operator that under-reports would make a group look independent if
absence from its list counted for anything. So it counts for nothing.
The client keeps three sets for the person running the test:

- `H`, held: the operator said so, or the person knows it. A key
  leaves `H` only by the person's explicit act;
- `O`, the person's own keys that are outside the operator's hands;
- `V`, keys another member has vouched for.

`independent` is reached only through `O`. The first draft let another
member's word count toward it. The first advise (T7) pointed out that
this is an input other than the tester's own knowledge, and the
campaign's instruction names only "a member's own knowledge of the
keys in its wallet". So the word of others now gives a separate
result, `on-word`, which tooling treats as it treats `dependent`.

The same review found that an operator's answer could move the result
toward `independent` by omitting a key it had listed before, which
removed the disqualifier from a key already claimed as outside. `H` is
now kept by the client and an answer only adds to it.

Consequences that were accepted:

- For a group whose `policy` rule needs several people, no one of them
  ever sees `independent`. The honest result is `on-word`. Nobody can
  know that another person's key is outside an operator's hands, and
  the profile does not pretend otherwise.
- No statement on the wire proves a key is outside. A signature by the
  key does not, because an operator that held the key could make it.
  So the profile defines no member attestation.
- The custody statement is not signed. A forged or misdirected answer
  can only add keys to `H`, which is a false alarm. A signature would
  add a second use of the witness key and establish nothing the test
  needs.
- The exit key is reported on its own line. The rule being meetable
  is not enough to leave: the entry also needs an exit receipt (§9.4).

The custody route takes keys and not a group, so the test can run on a
founding roster before the group exists.

### F15. The managed approval ceremony is not in the profile

An operator that holds a member's key adds its signature by the same
route as anyone. What the member does to consent is the operator's
product. The profile says only what "holds" means, so that a consent
step the operator's own software enforces does not move a key out of
`held`.

## Vectors

The profile adds no signature, no digest, and no transcript. Every
byte string a signature covers is defined and fixed by the group
standard's vectors. What the profile adds is behaviour: what a server
answers to a request in a state.

So the standard names its conformance cases (its section 11) and does
not publish vector files in this version. The group standard did the
same at first: it named its slots, and the change that built the
verifier filled them. The nodes that build the registrar, the witness,
and `ikey group` carry the cases as tests under the standard's names.
A shared, replayable file of request and response bytes can follow
once two implementations exist to check it against. Writing one by
hand now, with no implementation, would fix bytes nobody has run.

## What the later nodes get from the crate

- `check_entry` and `check_founding` give approved, open (the four
  names), or refused. That is the profile's section 3.
- `build::receipt`, `build::settled`, `build::head` make what the
  witness returns. `settle::settles` is the receipt check a registrar
  runs on a delivered entry.
- `verify` with a bundle built on the server's chain, with a delivered
  entry as a rival, gives the witness its finding and the registrar its
  optional `retired` answer.
- The crate has no register and no store. Those are the witness's and
  the registrar's own.

## After the first advise

`reviews/2026-12-02-advise-astra.md`, send-back at `d8b2dcf`, seven
required changes. Each is answered in the draft:

| | Required change | Where it is answered |
|---|---|---|
| T1 | A new witness could be stopped for good by a historical rival delivered while it held a prefix | Draft 6.3 (admission), 6.7 step 1, 9. Design F16. Cases `witness-admission`, `witness-no-partial-chain`, `witness-not-serving`. |
| T2 | An unreadable entry was treated as a settled entry and a tip, and a registrar stopped taking evidence after one | Draft 3, 5.1, 5.2 rule 6, 5.8 step 6, 6.2, 6.7 step 6. Cases `entry-unreadable-rival`, `entry-after-unreadable`, `entries-unreadable`, `entries-lower-finding`. |
| T3 | The reservation lifecycle | Draft 6.1, 6.2, 6.4 rule 2, 6.5 steps 3, 9, 10, 6.8. Cases `settle-resume-by-read`, `settle-resume-by-head`, `settle-row-is-one-write`, `settle-then-finding`. |
| T4 | An unknown own receipt must force a recovery decision | Draft 6.7 last paragraph, 6.10. Cases `entries-own-receipt-unknown`, `recovery-not-left-by-import`, `recovery-still-reads`, `entries-other-key-receipt`. |
| T5 | The merge example could not work | Draft 5.5 steps 3 and 5, 5.7, 8.1. Cases `proposal-merge`, `proposal-without-proposer`, `proposal-merge-atomic`, `proposal-repeat-after-settle`. |
| T6 | Founding delivery, delivery statuses, catch-up order | Draft 5.8 steps 1 to 6, 6.7, 8.2 step 3, 8.5. Cases `founding-delivered`, `group-unknown`, `entries-out-of-order`, `entries-statuses`, `client-head-past-chain`. |
| T7 | `independent` could rest on another member's word, and an operator's omission could move the result | Draft 10.3, 10.4. Design F14. Cases `independence-on-word`, `independence-held-is-kept`. |

The reader's non-blocking note on F6 (a refused retired rival may
count again later) is now in the draft, 5.2 rule 4.

## After the second advise

`reviews/2026-12-02-advise-astra-2.md`, send-back at `809af7c`, three
required changes: U1 and U2 repeat T4, U3 repeats T5. The orchestrator
ruled (campaign DECISION 3) to amend and send to the same reader a
third time, and to fix the cause and not only the three paths.

**The cause.** The general rules were each stated once (recovery, the
finding stop, the retry contract), and each route's step list placed
them by hand. A branch that jumped ahead skipped them: founding jumped
past recovery, `known` returned before a receipt was looked at, and
the parent check came before the settled lookup.

**The fix.** The witness now has one ordered list of gates, G0 to G12
(draft 6.4), and every witness route is written as those gates in that
order, saying which it does not have and why. Receipt inspection is a
rule of its own (rule 11) and a gate (G2) that sits before every
return of a request that carries a receipt in a well-formed container
(the boundary was fixed after the third advise, below), the question whether the
witness serves the group included. The registrar's proposal routes take the settled
lookup first. A new settlement decision and an imported row are
defined terms, so "stops" has one meaning.

### Every return point, against every general rule

Filled by walking the draft's steps as written. Columns:

- **Recovery**: rule 10, gate G6.
- **Finding**: rule 7, gate G7.
- **Retry**: the contract of draft 8.1 (asked again, same answer).
- **Inspection**: rule 11, gate G2. Witness only: a registrar signs
  nothing and holds no key.
- **Atomic**: rule 2, the write is one write with the tip.

"n/a" means the rule cannot apply on that path, with the reason.

**6.5 settle**

| Return point | Recovery | Finding | Retry | Inspection | Atomic |
|---|---|---|---|---|---|
| 1 `malformed` (the body is not a `Proposal`) or `entry-rejected` (decode) | n/a: nothing is decided | n/a | same refusal | n/a: the request carries no receipt | no write |
| 2 `unknown-group` | n/a: nothing is decided | n/a | same refusal | n/a | no write |
| 3 `parent-unknown` | n/a | n/a | same until entries are delivered | n/a | no write |
| 4 the row's `Settled` (own key) | not applied, by rule: answering again is not a decision (G5 before G6) | not applied, same reason | this is the retry contract | n/a | no write |
| 4 `sequence-settled` (row by another key) | n/a | n/a | same refusal | n/a | no write |
| 5 `witness-recovering` | applied here, founding included | | same while in recovery | n/a | no write |
| 6 `group-conflict` / `group-unsupported` | passed at 5 | applied here | same | n/a | no write |
| 7 `sequence-settled` (parent not tip) | passed | passed | same refusal | n/a | no write |
| 8 `not-witness` / `unauthorized` | passed | passed | same | n/a | no write |
| 9 `not-approved` / `entry-rejected` / `unreadable` | passed | passed | same until signatures are added | n/a | no write |
| 10 `expired` | passed | passed | same | n/a | no write |
| 11 lost the race, back to step 4 | re-applied at 5, and inside the write | re-applied at 6, and inside the write | answered from the winner's row or `sequence-settled` | n/a | the loser wrote nothing |
| 11 the write finds recovery or a finding | applied inside the write, across groups for recovery (6.1) | applied inside the write | same refusal | n/a | nothing written |
| 12 `Settled` after the write | applied at 5 and again inside the write | applied at 6 and again inside the write | a repeat is answered at 4 | n/a | row, tip, state in one write, and the record's tip when it holds no finding. The time is the one clock reading of step 10 |

**6.6 head**

| Return point | Recovery | Finding | Retry | Inspection | Atomic |
|---|---|---|---|---|---|
| 1 `malformed` | n/a | n/a | same | n/a: no receipt | no write |
| 2 `unknown-group` | n/a | n/a | same | n/a | no write |
| 3 `witness-recovering` | applied here | | same | n/a | no write |
| 4 `group-conflict` / `group-unsupported` | passed | applied here | same | n/a | no write |
| 5 `not-witness` | passed | passed | same | n/a | no write |
| 6 the head | passed at 3, and again at the signature: signing is serialized with the start of recovery for the key, in any group (6.1) | passed at 4, and again at the signature | a new head each time, by contract | n/a | nothing is stored; the route is serialized with the register (6.1), so the tip it signs over is a committed one |

**6.7 delivery to a witness**

| Return point | Recovery | Finding | Retry | Inspection | Atomic |
|---|---|---|---|---|---|
| 1 `malformed` (the request is not a well-formed container: the path does not decode, or the body is not one dCBOR item that is a `Settled` by the closed shape of §13) | not a gate here: a delivery decides nothing | not a gate, same reason | same | not inspected, by the boundary of rule 11 (campaign DECISION 4). The body may hold bytes that would verify as a receipt; the witness reads no receipt out of it and starts no recovery. With G0 this is the only return before inspection | no write |
| 3 `entry-rejected` (the entry does not decode) | not a gate | not a gate | same | applied at 2 when entry bytes can be read from `op`; otherwise there is no entry hash, a stated limit of rule 11 | recovery start only |
| 4 `unknown-group` | not a gate | not a gate | same | applied at 2: sequence 0 for a founding entry, or the body's `seq` | recovery start only; nothing for the group |
| 5 `parent-unknown` | not a gate | not a gate | same until parents are delivered | applied at 2, at the body's `seq`. An unreadable entry with no parent in the chain has no sequence to test, a stated limit | recovery start only |
| 5 `entry-rejected` `xid-mismatch` (founding) | not a gate | not a gate | same | applied at 2, over the XID in the path | recovery start only |
| 6 `known` | not a gate | not a gate | this is the retry contract | applied at 2, before this return; the row is unchanged | recovery start, if any, is its own durable write |
| 7 `entry-rejected` / `not-settled` (check) | not a gate | not a gate | same | applied at 2, both labels whatever `by` says; recovery stands though the request is refused (draft 7 states the exception) | recovery start only |
| 8 `chain` | not a gate: an imported row decides nothing | not a gate: the row is written, the record's tip stays (§14.1) | a repeat is `known` | applied at 2 | row, tip, state in one write; the record's tip too unless a finding is held |
| 9 `ignored` | not a gate | not a gate | same answer | applied at 2 | no write but recovery start |
| 9 `rival` | not a gate | merged as §14.1; rule 7 applies from here | a repeat is `rival` with 200, the record unchanged | applied at 2. A rival under the witness's own key always starts recovery | the finding is one write to the record |

**6.8 read from a witness**

| Return point | Recovery | Finding | Retry | Inspection | Atomic |
|---|---|---|---|---|---|
| `malformed`, `unknown-group`, `unknown-sequence` | n/a | n/a | same | n/a: no receipt is given | no write |
| the row's `Settled` | not applied, by rule: no decision (G5) | not applied, same | same bytes each time | n/a | no write |

**6.3 admission (operator act)**

| Outcome | Recovery | Finding | Retry | Inspection | Atomic |
|---|---|---|---|---|---|
| refused: the witness already serves the group | n/a | n/a | n/a: not a route | none: the bundle is not read. What the witness lacks comes by delivery, which inspects | no write |
| not admitted: the bundle is not a well-formed container (over the cap, `bundle-encoding`, `bundle-shape`) | n/a | n/a | n/a | not inspected, by the boundary of rule 11 (campaign DECISION 4): no receipt is read out of it and no recovery starts | no write |
| not admitted (verdict not accept, or the chain does not end at the tip given) | n/a | a finding in the bundle is a verdict other than accept: not admitted | n/a | applied to every receipt of the bundle before the verdict is acted on; recovery stands though nothing is admitted | recovery start only |
| admitted | not a gate: imported rows | none, or it is not admitted | n/a | every receipt of the bundle, chain and rivals; any under the witness's keys is unexplained and starts recovery | all rows at once; serialized with the group's routes (6.1) |

**10.2 custody**

| Return point | Recovery | Finding | Retry | Inspection | Atomic |
|---|---|---|---|---|---|
| `malformed` / the answer | not a gate: no decision, no signature | n/a: no group is read | same answer for the same keys held | n/a: no receipt | no write |

**5.5 submit a proposal (registrar)**

| Return point | Recovery | Finding | Retry | Inspection | Atomic |
|---|---|---|---|---|---|
| 1 `entry-rejected` | n/a: a registrar has no key | n/a: a registrar holds no finding and is never stopped (5.2 rule 6) | same | n/a | no write |
| 2 `settled` view | n/a | n/a | this is the retry contract after settlement, before parent and expiry | n/a | no write |
| 3 `not-founded` / `unknown-group` / `parent-not-tip` | n/a | n/a | same; a superseded proposal lands here | n/a | no write |
| 4 `entry-rejected` / `unreadable` | n/a | n/a | same | n/a | no write |
| 5 `expired` | n/a | n/a | same | n/a | no write |
| 6 `key-signed` | n/a | n/a | same | n/a | nothing merged |
| 6 stored or merged | n/a | n/a | a repeat merges nothing new, 200 | n/a | the merge is all or nothing |

**5.7 add a signature (registrar)**

| Return point | Recovery | Finding | Retry | Inspection | Atomic |
|---|---|---|---|---|---|
| 1 `settled` view | n/a | n/a | the retry contract after settlement | n/a | no write |
| 2 `unknown-proposal` | n/a | n/a | same | n/a | no write |
| 3 `parent-not-tip`, 4 `expired` | n/a | n/a | same | n/a | no write |
| 5 200 nothing added / `key-signed` | n/a | n/a | the retry contract | n/a | no write |
| 6, 7 `entry-rejected` | n/a | n/a | same | n/a | no write |
| 8 stored | n/a | n/a | a repeat returns at 5 | n/a | one write |

**5.8 delivery to a registrar**

| Return point | Recovery | Finding | Retry | Inspection | Atomic |
|---|---|---|---|---|---|
| 1 `entry-rejected` | n/a | n/a | same | n/a: a registrar signs nothing, so a second receipt asks nothing of it (stated in 5.8 step 2) | no write |
| 2 `known` | n/a | n/a | the retry contract; the request's receipt is deliberately not read | n/a | no write |
| 3 `parent-unknown` | n/a | n/a | same | n/a | no write |
| 4 `entry-rejected` / `not-settled` | n/a | n/a | same | n/a | no write |
| 5 founding installed | n/a | n/a | a repeat is `known` | n/a | chain and the proposal's status in one write |
| 5 `chain` | n/a | n/a | a repeat is `known` | n/a | entry, tip, and the superseding of other proposals in one write |
| 5 `rival` / `retired` | n/a | n/a | a repeat is `known`, or `retired` again | n/a | one write, or none |

One thing the table showed that the text did not say: the registrar's
writes at 5.8 steps 1 and 5 touch the chain and the proposals
together. The draft now says a registrar's request is all or nothing
(5.2 rule 8).

### The independent read

After the table, one fresh reader with no access to this file or the
reviews walked every route of the draft literally and reported
eighteen points and six doubtful ones. Those that were real, and what
changed:

- The gate order answered `witness-recovering` where three conformance
  cases expected a finding. A rival under the witness's own key, and
  any established unreadable entry, is itself an unexplained receipt.
  The order stands (recovery first), the draft now says the two come
  together and which answer wins, and the cases were corrected.
- Receipt inspection came after "does the witness serve the group",
  after the parent lookup, and only for `by` `witness`. It is now the
  first thing done with a well-formed `Settled`, at every sequence the witness can
  name (0 for a founding entry, the body's `seq`, the parent's plus
  one), under both labels. What it still cannot test is listed in
  rule 11.
- The operator's own access rule had no place in the order. It is G0,
  before the request is read.
- The witness read its clock twice, at the expiry gate and at the
  write. It reads it once.
- A head could be signed after recovery began in another group. Head
  signing is now serialized with the start of recovery for the key.
- Admission of a group already served, and admission racing a route,
  were undefined. Admission is for an unserved group and is serialized
  with the group's routes.
- "One party for each key" read two ways. A witness is one party with
  one register for a group, whatever keys it holds; recovery is per
  key.
- Smaller: a case that contradicted the routes for an unknown group,
  the retry line for rivals, rule 2 against the record's tip under a
  finding, the status of a proposal that is both superseded and
  expired, the registrar's delivery steps out of order, the custody
  route's errors, and two sentences that said more than the group
  standard does.

Left as stated limits: a witness that has lost rows and does not know
it; and that inspection is detection from what a witness is shown.

## After the third advise

`reviews/2026-12-02-advise-astra-3.md`, send-back at `b2dbbec`, one
required change (V1). U1 to U3 were found resolved. V1: draft 6.7
step 1 refused a body that is not a complete `Settled` before
inspection, while 6.4 said G1 comes before G2 "only so far as a
receipt has to be found", and the table said such a body has no
receipt to find. That is false for a `Settled` with one extra outer
key.

The reader offered two ways to satisfy it: extract the receipt first
and reject the shape afterwards, or state a precise narrower boundary
consistently. The orchestrator decided the requirement (campaign
DECISION 4, recorded in `steer.md`): the narrower boundary.

**The boundary.** A witness inspects a receipt exactly when the
container that carries it is well-formed: a delivered body that is a
`Settled` by the closed shape of §13, or an admission bundle that
passes step 1 of §14 (`bundle-too-large`, `bundle-encoding`,
`bundle-shape`). Anything else is refused and is evidence of nothing.
Inside a well-formed `Settled`, an `op` that fails step 1 of §14 is
still inspected when its entry bytes can be read. The reasons are in
`steer.md` and in rule 11 of the draft.

**What changed in the draft.** Rule 11 states the boundary once and
lists a malformed container among what a witness does not test. The
paragraph after the gate table says G1 has two parts on a route that
carries a receipt, the container before G2 and the entry after it.
6.7 step 1 is the container test and says it is not inspected. The
closing paragraph of 6.7 names the two returns before inspection.
6.3 applies the boundary to the bundle. Section 9 names both
uninspected requests. Four conformance cases were added:
`own-receipt-malformed-container`, `own-receipt-well-formed`,
`own-receipt-forged-well-formed`, `admission-malformed-bundle`. 6.5
step 1 now also names `malformed` for a body that is not a `Proposal`.
F8 and F9 above were brought into line with the draft's terms (the
reader's non-blocking note).

### Every return that comes before inspection

Walked on every route and at admission. A route with no receipt in
its request has nothing to inspect and is not listed: 6.5 (a
`Proposal`), 6.6, 6.8, 10.2, and `GET W/service`.

| Where | Return before inspection | Why it is not inspected |
|---|---|---|
| 6.7, before step 1 | `unauthorized`, `limit` (G0) | the operator's rule turned the request away unread |
| 6.7 step 1 | `malformed` | not a well-formed container: the path does not decode, the body is over the size limit, is not one item of deterministic CBOR, or is not a `Settled` by the closed shape |
| 6.7 steps 3 to 9 | none | every return from step 3 on comes after step 2 |
| 6.3 admission | refused: the group is already served | the bundle is not read; the operator's act is refused as a whole, like G0 |
| 6.3 admission | not admitted: the bundle fails step 1 of §14 | not a well-formed container |
| 6.3 admission | every other outcome, admitted or not | none comes before inspection: every receipt of a well-formed bundle is inspected before the verdict is acted on |

Each return is the unread refusal or a container that is not
well-formed. There is no third kind.

## After the fourth advise

`reviews/2026-12-02-advise-astra-4.md`: accept at `5fee313`, no
required change. Its two non-blocking notes are answered above: the
two historical sentences now carry the boundary, and the 6.5 table
row names `malformed`. One citation was made exact when the standard
was written into `docs/standards/`: "step 1 of the bundle steps of
§14" became "step 1 of §14.1", which is how the reader read it. No
other byte of the accepted draft changed.
