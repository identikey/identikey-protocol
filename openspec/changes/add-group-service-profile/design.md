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

- It keeps the stored record of §14. Its tip is the last entry it
  knows is settled.
- Its **register** has one row for a sequence. The row is written
  durably before the receipt is signed. Uniqueness of the row is what
  decides a race.
- The row stores the time. Ed25519 is deterministic, so the receipt
  can be signed again from the row after a crash, and a repeated
  request gets the same bytes. The witness never has to choose a
  second time for an entry, so a retry cannot land after `exp`.
- The row stores the entry. A witness that settled an entry nobody
  else kept can give it back. Without that a sequence could be settled
  with no entry to show, and the group would be stuck.
- A row exists for a sequence that another admissible key settled. So
  once a witness has been shown an exit-settled entry, it signs
  nothing else there. This is the profile's answer to the group
  standard's advice that a witness replaced through the exit path "may
  not know of it. Tell it, where you can" (§9.2).
- A receipt under its own key that the register lacks is taken as its
  own. That is the safe reading whether the cause is a lost row or a
  stolen key.

### F9. A witness under a finding signs nothing

A witness that holds a conflict or an unsupported sequence for a group
signs no receipt and no head for it. Under a finding nothing new is
authorized (§9.3, §15). A fresh head from the witness would let a
relying party that has not seen the rival treat a grant as live.

This is the one place the profile makes a witness do less than the
group standard strictly forces. It follows from the witness being a
verifier. It is listed for the orchestrator as a decision made here.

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
The profile sorts keys three ways for the person running the test:

- **held**: the operator said so, or the person knows it;
- **outside**: the person knows where the key is, because it is their
  own key in a store the operator cannot use, or they have another
  member's word;
- **unknown**: everything else.

`independent` is reached only through keys that are outside. The
operator's statement can move the result from `not-shown` to
`dependent` and in no other direction. Tooling treats `not-shown` as
it treats `dependent`.

Consequences that were accepted:

- No statement on the wire proves a key is outside. A signature by the
  key does not, because an operator that held the key could make it.
  So the profile defines no member attestation.
- The custody statement is not signed. A forged or misdirected answer
  can only add keys to `held`, which is a false alarm. A signature
  would add a second use of the witness key and establish nothing the
  test needs.
- The result is per person. In a group of several owners, one owner
  sees `independent` only with the word of enough others.
- The exit key is reported on its own line. The rule being meetable
  is not enough to leave: the entry also needs an exit receipt (§9.4).
  A policy with no exit key, or one whose exit key the operator holds,
  is shown as such.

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

## Open points for the reader

1. F9: is it right that a witness under a finding signs no head?
2. F6: is the permitted refusal of a retired rival sound, given that
   the second check reads the end state of the served chain?
3. F4: is defining "open" by the four §17.1 names enough, given §14
   does not order the rules inside step 6?
4. F14: is there any statement by an operator, or any answer from a
   server, that can move the test to `independent`?
5. Does any sentence of the draft change, or appear to change, a rule
   of the group standard?
