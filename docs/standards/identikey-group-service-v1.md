# IdentiKey Group Service v1

**Status:** Draft spec.
**Date:** 2026-12-02
**Profile of:** [`identikey-group-v1.md`](identikey-group-v1.md), called
"the group standard" here. A section sign with no document name (§9.2,
§14.1) is a section of the group standard. A section of this document
is written "section 6.4 here".
**Does not specify:** any rule a verifier applies, an approval
ceremony, how a caller is authenticated, the anchor, or quorum exit.
**Implemented by:** [`identikey-group-client`](../../crates/identikey-group-client)
and the `ikey group` commands. identikey-core hosts the registrar and
the witness in `crates/identikey-groups` when `IDENTIKEY_GROUP_REGISTRAR`
and `IDENTIKEY_GROUP_WITNESS` are exactly `1`. Those flags are not set
on the production guest, and no production witness key exists.

This document says how a client talks to the two services a group
needs over HTTP: the registrar, which stores and serves a group's log
and its unsettled proposals, and the witness, which settles entries and
signs heads. It carries the payloads of the group standard and changes
none of its rules. Whatever a service says, a client believes only what
its own verifier accepts (§14).

Statements here are requirements on the party they name: a registrar, a
witness, a client, or an operator. Advice is marked as advice.

---

## 1. Parties

- A **registrar** stores a group's settled entries and its unsettled
  proposals, and serves them. It is a convenience and is trusted for
  nothing a verifier checks (section 5.2 here).
- A **witness** holds a witness key. It settles entries and signs heads
  for the groups whose policy names that key. It is trusted for what
  §9.1 says and nothing else.
- A **client** acts for a member or a relying party. It holds the
  verifier of §14 and its stored record.
- An **operator** is whoever runs a registrar or a witness.

The two roles are separate. One operator may run both, and they may be
served from one host. Nothing in a log names a registrar. A group's
policy names its witness by key and not by address (§5).

---

## 2. Conventions

### 2.1 HTTP

- Each role is served at a **base URL** with no trailing slash. The
  paths in this document are appended to it. A registrar and a witness
  have different base URLs, including when one operator runs both.
- The scheme is `https`. Plain `http` is for a loopback address only.
  Proposals, lists, errors, and the custody statement are not signed,
  so the transport is what keeps them whole.
- A request body and a response body are one item of deterministic
  CBOR, as the group standard uses it (§2), with the media type
  `application/cbor`. That holds for error responses too.
- A request map is closed. A server refuses a request with a key this
  document does not name (`malformed`). A response map, the `Service`
  map, and the `Error` map are open: a client ignores a key it does not
  know. The payloads of the group standard keep its own rules: a
  `Settled`, a `LogBundle`, and a head are closed (§13).
- A server accepts a request body of up to 131,072 bytes on every
  route. That holds the largest signed entry (§5.4) with its keys.
- A server marks every response `Cache-Control: no-store`.
- A response that is not a success and does not carry an `Error` map
  (section 7 here) came from something between the client and the
  server. A client treats it as `unavailable`.

### 2.2 Bytes and text

Inside a body, XIDs, keys, digests, entry hashes, signatures, and
nonces are byte strings. A key is a `Key` (§2.2).

Three values appear in a URL path. Their text forms follow
[`encoding-conventions.md`](encoding-conventions.md).

| Value | In a path |
|---|---|
| `{xid}`: a group XID, 32 bytes | base58 |
| `{entry}`: an entry hash (§4.2), 32 bytes | base58 |
| `{seq}`: a sequence | decimal digits, no leading zero except for `0` itself |

A server refuses a path value that does not decode to exactly the
bytes or the integer it stands for (`malformed`). A 32-byte value has
one base58 text, so two different paths never name one group or one
entry. A nonce never goes in a URL.

### 2.3 Shapes used by both roles

```
Tip       := { "seq": uint, "entry": bstr }   ; an entry hash, 32 bytes

Proposal  := { "op": bstr,                    ; a signed entry, §4.3
               "keys": [+ Key] }              ; one per signature, wire order

Signature := { "key": Key, "sig": bstr }      ; 64 bytes, over sign_digest

Placed    := { ? "tip": Tip,                 ; the server's tip afterwards
               "placed": "chain" / "rival" / "known" / "ignored" }

Service   := { "profile": "identikey-group-service-v1",
               "roles": [+ "registrar" / "witness"],
               ? "keys": [+ Key],             ; witness role
               ? "witnesses": [+ { "key": Key, "url": tstr }] }
```

`Settled`, `LogBundle`, and the head map are those of §13, unchanged.

A proposal is named by its `entry_hash` (§4.2). The entry hash is over
the entry's content and not over its signatures, so it stays the same
as signatures are added. `op` changes as they are added, because a
signed entry carries its signatures in wire order (§4.3). A founding
entry's XID is also fixed by its content (§3), so a founding proposal
has its group's XID before anyone but the proposer has signed.

`GET {base}/service` returns the `Service` map on both roles.

- `roles` names what this base URL serves.
- `keys`, from a witness, lists the witness keys it signs with.
- `witnesses`, from a registrar, gives the base URL of the witness for
  a witness key, where the registrar's operator knows one. It is a
  hint and not authority. A client that follows it still checks every
  receipt and every head under the key the group's state names (§9,
  §10). A wrong hint can waste a client's request. It cannot make a
  client accept anything.

---

## 3. The check a service runs

Both roles check an entry before they keep it or sign for it. The
check is the group standard's, against the state at the entry's parent
(§14 steps 1 to 7, or §15 for an entry the service cannot read). This
document adds three names for its result.

- An entry is **approved** when it passes steps 1 to 7 of §14.
- An entry is **open** when its check fails only for want of
  signatures. The failing rule is one of `rule-not-met`,
  `guard-not-met`, `acceptance-member-unsigned`, and
  `acceptance-key-unsigned` (§17.1).
- Anything else is **refused**.

An open entry has passed step 4 of §14. So every signature it carries
verifies under a candidate key, no key signs twice, and the proposer
is a member and has signed (§4.4). Every entry a service is given
carries its proposer's signature, and nobody but a member can put an
entry after the founding one into a service.

"Open" is the verifier's first failing rule and not a promise. The
group standard does not fix which rule is reported when one step
breaks several (§14). So an entry that lacks signatures and also
breaks the lockout guard may be reported either way, and one whose
state digest is wrong is not found out until its signatures are
complete, because the digest is step 7. A registrar may therefore hold
an open proposal that can never be approved. That costs storage and
nothing else: the proposal lapses at its `exp`, and a completed entry
still has to pass every step (section 8.3 here).

A **settled** entry is an approved entry with a settlement record
(§9). The chain a service holds is made of settled entries and of
nothing else, and a service's **tip** is the last of them.

A **checked unreadable entry** is an entry the service cannot read
that passes the four checks of §15 against the state at its parent.
It is not a settled entry and is never part of a chain or a tip
(§9.2): a service cannot compute the state after it. A service keeps
it as a rival, whatever its parent is, the tip included (§13). Whether
it is established, in the group standard's sense, also depends on the
second check and on the record of the verifier that is shown it (§15),
and that is for each verifier to decide.

---

---

## 4. Summary of routes

Registrar, base URL `R`:

| Route | Does |
|---|---|
| `GET R/service` | describes the service |
| `GET R/groups/{xid}` | the registrar's tip for a group |
| `GET R/groups/{xid}/log` | the group's log as a bundle, with rivals |
| `POST R/groups/{xid}/proposals` | submits a proposal, a founding entry included |
| `GET R/groups/{xid}/proposals` | lists the proposals at the tip |
| `GET R/groups/{xid}/proposals/{entry}` | one proposal |
| `POST R/groups/{xid}/proposals/{entry}/signatures` | adds a signature |
| `POST R/groups/{xid}/entries` | delivers a settled entry |

Witness, base URL `W`:

| Route | Does |
|---|---|
| `GET W/service` | describes the service |
| `POST W/groups/{xid}/settle` | asks for a receipt on an approved entry |
| `POST W/groups/{xid}/head` | asks for a head, with or without a nonce |
| `POST W/groups/{xid}/entries` | delivers a settled entry the witness lacks |
| `GET W/groups/{xid}/entries/{seq}` | the settled entry the witness holds at a sequence |
| `POST W/custody` | asks which of some keys the operator holds |

---

## 5. Registrar

### 5.1 What a registrar holds

For each group:

- The **served chain**: settled entries from sequence 0, each the
  child of the one before. Its last entry is the registrar's **tip**.
- **Rivals**: settled entries that are not in the served chain and
  whose parent is, and checked unreadable entries whose parent is
  in the served chain (section 3 here).
- **Proposals**: entries that are open or approved against the state
  at the tip and are not settled. A group with no settled founding
  entry has at most one, its founding proposal.

### 5.2 Duties, and what a registrar is not trusted for

A registrar is trusted for nothing a verifier checks. It cannot make
an entry valid, approved, settled, or current. A client verifies every
bundle it is given (§14) and checks every proposal itself before it
signs (section 8.3 here). The `status` and `tip` a registrar reports
are its word, and a client uses them only to decide what to fetch.

What a registrar can do wrong is withhold: an entry, a rival, a
proposal, a signature. A client's stored tip catches a registrar that
serves less than the client has already verified (§10). Nothing
catches one that withholds what a client never saw. The group
standard's advice for a first meeting with a group is to fetch from
more than one place (§9.2).

A registrar does these things.

1. **It checks before it stores.** It stores a proposal only when the
   entry is open or approved against the state at its tip. It stores a
   settled entry, or a checked unreadable entry, only when the
   entry is that against the state at its parent, and the parent is an
   entry of the served chain. It stores a founding entry only when the
   entry bytes hash to the XID in the path (§3). This is not trust. One invalid entry in a served
   chain makes every verifier reject the bundle (§14.1), so a
   registrar that stored without checking could be stopped by anyone.
2. **The served chain only grows.** A delivered settled entry whose
   parent is the tip extends the chain and becomes the tip. The first
   such entry does. A registrar never removes or replaces an entry of
   the served chain. A client that has verified the served chain will
   refuse any bundle that lacks its tip (§10).
3. **It keeps rivals and serves them.** A delivered settled entry
   whose parent is an entry of the served chain, and which is not the
   chain's own entry at that sequence, is a rival. A registrar stores
   it and serves it in every bundle from then on. A registrar never
   removes a stored rival. Rivals are how a verifier learns of a
   conflict or of an entry it cannot read beside the chain (§13). A
   registrar that drops them hides that from its readers.
4. **It may refuse a rival that is retired evidence.** When a
   delivered rival is retired evidence against the state at the
   registrar's tip (§9.2), the registrar may refuse it (`retired`).
   Every verifier given the registrar's bundle would ignore it. This
   bounds what holders of replaced keys can make a registrar store. A
   registrar is not required to run the second check, and one that
   does not stores every rival. A rival that is retired today can
   count again if the chain later names the same keys again (§9.2). A
   registrar that refused it does not have it then, and whoever holds
   it delivers it again.
5. **It serves one chain.** A settled entry whose parent is not in the
   served chain is refused (`parent-unknown`). A client whose stored
   tip is on another chain is refused by its own verifier
   (`tip-rollback`), and section 8.6 here says what it does.
6. **An entry it cannot read is a rival and never the tip.** A
   checked unreadable entry is stored as a rival and served, also
   when its parent is the tip. The tip does not move to it. The
   registrar goes on checking, storing, and serving everything it can
   read: a proposal at the tip, a settled entry that extends the
   chain, and a rival beside any entry of the chain. A verifier given
   the bundle makes the findings and puts them in order (§14.1), and a
   registrar that turned evidence away after an unreadable entry would
   hide a finding at a lower sequence. What a registrar cannot store
   is a successor of the unreadable entry: its parent is not in the
   chain (`parent-unknown`). A group that has moved past what a
   registrar can read uses one that reads it.
7. **Its limits are its operator's.** A registrar may refuse a request
   for a limit of its own (`limit`). A registrar that turns away a
   rival for a limit hides a finding from its readers, and its operator
   says so where it documents the limit.

8. **A request is all or nothing.** What one request changes, it
   changes in one write: an entry added to the chain with the tip and
   the status of the proposals it supersedes, or a merge of
   signatures. A request that is refused, or that fails part way,
   leaves everything as it was. Two requests for one group are handled
   one at a time with respect to the chain and the proposals.

A group moves to another registrar by delivering its entries there, in
order (section 5.8 here). No entry has to be changed, and the old
registrar's help is not needed by anyone who holds a copy of the log.

### 5.3 `GET R/groups/{xid}`

Returns

```
{ "xid": bstr, ? "tip": Tip, "proposals": uint }
```

`tip` is absent when the group has no settled founding entry.
`proposals` is the number of proposals the list of section 5.6 here
would return.

Errors: `unknown-group` when the registrar holds nothing for the XID.

### 5.4 `GET R/groups/{xid}/log`

Returns a `LogBundle` (§13). The response body is the bundle, and a
client gives those bytes to its verifier unchanged.

- `entries` is the served chain, from sequence 0 to the tip.
- `rival` is every stored rival, settled or unreadable, ordered by
  sequence and then by entry hash. The sequence of a rival is its
  parent's plus one. `rival` is absent when there is none.
- `head` is optional. A registrar may attach a head it got from the
  witness (section 6.6 here). It attaches only a head that names its
  tip and that verifies under the witness key of the state at the tip
  (§10). A head over an earlier entry authorizes nothing (§10), so a
  registrar leaves it out.

An unsettled proposal is never in a bundle (§12).

A bundle is not signed as a whole. A client that wants a fresher head,
or a head that answers its own nonce, asks the witness and puts that
head in the bundle in place of the registrar's (section 8.2 here).

v1 has no partial fetch. A verifier replays from the founding entry
(§5.1), and the bundle is the whole chain.

Errors: `unknown-group`. `not-founded` when the registrar holds a
founding proposal and no settled founding entry.

### 5.5 `POST R/groups/{xid}/proposals`

Request: a `Proposal`. Response: a `ProposalView` (section 5.6 here),
with status 201 when the registrar did not hold the entry and 200 when
it did.

The registrar takes these steps in order. Every submission goes
through them in this order, a founding entry included, and no step is
skipped.

1. **Decode.** The entry decodes as a signed entry (§14 step 1), or
   the request is refused (`entry-rejected`, with the verifier's
   reason). A founding entry's bytes hash to the XID in the path, or
   the request is refused (`entry-rejected`, `xid-mismatch`).
2. **An entry that is already settled.** When the registrar holds an
   entry with this entry hash as a settled entry, in the chain or as a
   rival, it answers 200 with that entry's view, status `settled`, and
   merges nothing. This comes before the parent and before expiry: the
   entry's parent is no longer the tip, and its `exp` may have passed,
   and neither matters for an entry that is settled. A registrar never
   forgets a settled entry, so this answer does not depend on whether
   it kept the proposal.
3. **The parent.** A founding entry has none and goes on. For any
   other entry the group has a tip, or the request is refused
   (`not-founded`, or `unknown-group`), and the entry's one parent is
   the tip, or the request is refused (`parent-not-tip`, with the
   tip). A client that gets this fetches the log and builds the
   proposal again on the new tip. A proposal the registrar holds as
   `superseded` is refused here.
4. **The check.** The entry as the request carries it is open or
   approved (section 3 here), against the state at the tip, or with no
   state before it for a founding entry (§8.1). Otherwise the request
   is refused: `entry-rejected` with the verifier's reason, or
   `unreadable` when the registrar does not implement the entry's kind
   or mechanism. Whether an entry is unreadable is decided first, from
   its kind and its mechanisms as §15 says, and an unreadable entry is
   answered `unreadable` whatever else is wrong with it. So every submission carries the proposer's signature,
   the first and any later one: an entry signed only by another member
   fails `actor-not-signer`. A member who wants to add a signature and
   does not have the proposer's uses section 5.7 here.
5. **Expiry.** An entry whose `exp` is earlier than the registrar's
   clock is refused (`expired`). A founding entry has no `exp`.
6. **Store or merge.** A new entry is stored. For an entry the
   registrar already holds as a proposal, the signatures are merged:
   the stored proposal gains each signature of the request whose key
   it does not yet have. A key that the stored proposal has with a
   different signature refuses the request (`key-signed`). The merged
   entry is checked again as in step 4. The merge is all or nothing: a
   request that is refused at any point leaves the stored proposal as
   it was.

A proposal the registrar holds with the status `superseded` or
`expired` is never merged into: such a request is refused at step 3,
4, or 5, whichever it fails first.

So submitting the same proposal twice changes nothing and answers 200.
A proposer submits an entry with its own signature. A second member
who fetched it, added a signature, and submits the entry with both
signatures ends with one proposal that has both, and so does one who
sends the one signature by section 5.7 here.

Two different entries with one parent are two proposals. A registrar
holds both. At most one of them can be settled by an honest witness
(§9), and the owners choose which by which one they sign.

A founding proposal has no `exp` and never lapses. A registrar may
drop one that has not been settled, after a time its operator states.

### 5.6 `GET R/groups/{xid}/proposals` and `GET R/groups/{xid}/proposals/{entry}`

The list returns

```
{ ? "tip": Tip, "proposals": [* ProposalView] }

ProposalView := { "entry": bstr,          ; the entry hash
                  "seq": uint,
                  "op": bstr,             ; the signed entry as it stands
                  "keys": [+ Key],        ; one per signature, wire order
                  ? "exp": uint,          ; absent for a founding entry
                  "status": "open" / "approved" / "settled"
                          / "superseded" / "expired" }
```

The list holds every proposal whose parent is the tip and whose status
is `open` or `approved`, ordered by entry hash. For a group with no
settled founding entry it holds the founding proposal. v1 has no
paging: the list is bounded by the operator's limit on proposals.

The single route returns one `ProposalView`, whatever its status.

- `open` and `approved` are the result of section 3 here against the
  state at the tip.
- `settled`: the registrar holds the entry as a settled entry.
- `superseded`: the entry's parent is no longer the tip, because
  another entry was settled at its sequence.
- `expired`: the entry's `exp` is earlier than the registrar's clock.

One status is reported, the first of these that fits: `settled`,
`superseded`, `expired`, and then `approved` or `open`.

A registrar may forget a proposal that is superseded or expired, and
then answers `unknown-proposal`. It never forgets a settled entry: for
an entry hash it holds as a settled entry, the single route answers
with the `settled` view, made from that entry, whether or not the
registrar ever held it as a proposal.

Note. A superseded or expired proposal that was approved is not
harmless. Its signatures stay valid, and the witness of that sequence
can still settle it if it is dishonest (§9.1, §9.3). Forgetting it at
the registrar removes nothing from the world.

Advice to tooling: before an owner approves an exit (§9.4), list the
proposals at the tip and show any that is approved.

Errors. The list: `unknown-group`, when the registrar holds nothing
for the XID. The single route: `unknown-proposal`, when the registrar
holds no proposal and no settled entry with that entry hash under that
XID, whether or not it holds the group.

### 5.7 `POST R/groups/{xid}/proposals/{entry}/signatures`

Request: a `Signature`. Response: the `ProposalView` after the
signature is added, status 200.

This is the merge of section 5.5 here for one signature, without
sending the entry again. The registrar takes these steps in order.

1. **An entry that is already settled.** When the registrar holds the
   entry hash as a settled entry, it answers 200 with the `settled`
   view and adds nothing, as step 2 of section 5.5 here.
2. **The proposal.** The registrar holds a proposal with that entry
   hash under that XID, or the request is refused
   (`unknown-proposal`). That is the answer also when the registrar
   holds nothing for the XID.
3. **The parent.** A proposal that is `superseded` is refused
   (`parent-not-tip`, with the tip).
4. **Expiry.** A proposal that is `expired` is refused (`expired`).
5. **A signature it already has.** The same key with the same bytes
   changes nothing and answers 200. A different signature by a key
   that has already signed is refused (`key-signed`).
6. **The signature.** `sig` verifies under `key` over the entry's
   `sign_digest` (§4.2), or the request is refused (`entry-rejected`,
   `signature-invalid`). `key` is a candidate key of the entry (§4.4),
   or the request is refused (`entry-rejected`,
   `signature-unattributable`).
7. **The check.** The entry with the signature added is open or
   approved, or the request is refused (`entry-rejected`, with the
   verifier's reason). A limit of §5.4 that the added signature breaks
   is one such reason. A fault that the missing signatures had hidden
   until now, such as a wrong state digest, is another (section 3
   here).
8. **Store.** The proposal gains the signature.

A refused request leaves the proposal as it was.

The registrar does not ask who the caller is. The signature says which
key approved. A member signing with a key in its own wallet, and an
operator signing with a key it holds for a member after that member's
consent, call this route the same way. How an operator gets that
consent is not in this document (section 10 here).

### 5.8 `POST R/groups/{xid}/entries`

Request: a `Settled` (§13). Response: a `Placed`, with status 201 when
the entry was stored and 200 otherwise.

This is how every settled entry reaches a registrar: a founding entry,
an entry the witness has just settled, an entry settled with an exit
receipt, and a rival.

1. **Decode.** The entry decodes as a signed entry (§14 step 1), or
   the request is refused (`entry-rejected`, with the verifier's
   reason). A founding entry's bytes hash to the XID in the path, or
   the request is refused (`entry-rejected`, `xid-mismatch`).
2. **An entry the registrar already holds**, in the chain or as a
   rival, answers 200 with `placed` `known`. The request's signatures
   and receipt are not checked and not merged: several receipts for
   one entry are one settlement record (§9), and which one a bundle
   carries does not change replay. A registrar signs nothing, so a
   second receipt tells it nothing it has to act on. A witness is
   different (section 6.7 here).
3. **The parent.** A founding entry has none and goes on. For any
   other entry the parent is an entry of the served chain, or the
   request is refused (`parent-unknown`, with the tip, or with no
   `tip` when the registrar holds no chain). A client delivers a run
   of entries in ascending sequence order.
4. **The check.** The entry is settled against the state at its
   parent, or with no state before it for a founding entry, or it is
   a checked unreadable entry (section 3 here). Otherwise the request
   is refused. A failure of steps 1 to 7 of §14 is `entry-rejected`
   with the verifier's reason. An approved entry whose receipt is not
   a settlement record is `not-settled` with the pending cause
   (§17.1). An unreadable entry that fails a check of §15 is
   `entry-rejected` with that reason.
5. **Place it.** One of three, and each is one write (rule 8 of
   section 5.2 here).
   - **A settled founding entry.** The registrar holds no chain for
     the XID, since step 2 did not answer and no second founding entry
     exists for an XID (§3). The entry becomes the chain, at sequence
     0: status 201, `placed` `chain`, and `tip` is sequence 0 with its
     entry hash. A founding proposal the registrar held for the XID
     becomes `settled`.
   - **A settled entry whose parent is the tip** extends the chain:
     status 201, `placed` `chain`, and it is the new tip. The
     proposals at the old tip that are not this entry become
     `superseded`.
   - **Anything else is a rival**: a settled entry whose parent is an
     earlier entry of the chain, and a checked unreadable entry
     whatever its parent. Status 201, `placed` `rival`, and the tip is
     as it was. Or the request is refused with `retired` under rule 4
     of section 5.2 here, and nothing is stored.

`tip` in the answer is the registrar's tip after the request.

A registrar judges a receipt as §9 says and compares its time with the
entry's `exp` only. It does not compare a receipt's time with its own
clock.

A delivery needs no caller authentication. The receipt is by an
admissible key or the entry is refused.

---

## 6. Witness

### 6.1 One party

A witness is one party, however many processes serve it and however
many witness keys it holds. Every rule below is on that party. It has
one register for a group (section 6.2 here), whichever of its keys the
group's rows were signed with, and every process shares it.

Two things are handled one at a time.

- **For one group**: a request to settle, a delivered entry, a request
  for a head, and the admission of the group. Each sees the whole
  result of those before it, and none sees part of one.
- **For one key**: the start of recovery (section 6.10 here) and every
  signature under that key, in whatever group. Once recovery has
  started for a key, no receipt for a new settlement decision and no
  head is signed with it, a request that had already passed its gates
  included.

### 6.2 What a witness holds

- Its witness keys.
- The groups it **serves** (section 6.3 here).
- For each group it serves, the **register**: one row for a sequence.
  A row holds the sequence, the entry hash, the receipt's time, which
  key settled the entry (the witness's own or another admissible key),
  and the entry itself with its keys. A row for another key's
  settlement also holds that receipt. A row is never changed and never
  removed for as long as the witness holds the key.
- The rows of a group, from sequence 0 with no gap, are the witness's
  **chain**. Every one is a settled entry. The last is its **tip**.
  The witness keeps the state at the tip.
- The stored record of §14 for the group, which the witness keeps as a
  verifier does. Until the record holds a finding, its tip is the
  witness's tip. Once it holds one, the record changes only as §14.1
  says: findings are merged, and its tip and head stay as they were.
  The register still takes rows after that (section 6.7 here).

**A row with the witness's own key is a decision, and its receipt is
not separate state.** The receipt is the Ed25519 signature of the
transcript of §9 over the XID and the row's sequence, entry hash, and
time. Ed25519 gives the same bytes each time. So a witness that has
the row and the key can produce the receipt whenever it is asked, and
there is no state in which a row exists and its receipt is lost.
Wherever this document says a witness returns a `Settled` for such a
row, it signs from the row if it has not kept the signature.

The row holds the entry and not only its hash. A witness that settled
an entry nobody else kept is then able to give it back (section 6.8
here). Without that, a group could be left with a sequence that is
settled and an entry nobody can show.

### 6.3 Which groups a witness serves

A witness comes to serve a group in one of two ways.

- **It settles the group's founding entry** (section 6.5 here). Its
  chain starts at that row.
- **Its operator admits the group.** The operator gives the witness a
  bundle of the group's log and a tip, a sequence and an entry hash,
  that the operator has learned from the group's owners. Admission is
  for a group the witness does not serve. A group it serves already
  has a register, and what the witness lacks comes by delivery
  (section 6.7 here). The witness
  verifies the bundle as §14 says, starting from a record that holds
  that tip and nothing else (§9.2). The verdict is accept, and the
  last entry of the bundle's chain is the admitted tip, or the group
  is not admitted. On admission the witness writes a row for every
  entry of that chain, all at once. A bundle that is not a well-formed
  container (rule 11 of section 6.4 here: over the cap, or failing
  `bundle-encoding` or `bundle-shape`) is not admitted, no receipt is
  read out of it, and it starts no recovery. In a well-formed bundle,
  every receipt, of the chain and of its rivals, is inspected first,
  before the verdict is acted on, as rule 11 says, including the
  receipts of entries the verifier's walk did not reach. The witness
  has no register for the group, so
  every receipt in it that verifies under one of the witness's keys is
  unexplained, and puts that key into recovery in the same write. Admission is not the
  operator's statement that a key's history is complete. Leaving
  recovery is a separate act (section 6.10 here).

Admission is an act of the operator and is not a route of this
document. No route builds a witness's first chain for a group. A
witness that does not serve a group answers every route for it with
`unknown-group`, and stores nothing for the group. Two things are not
covered by that sentence: a request to settle the group's founding
entry (section 6.5 here), and receipt inspection of a well-formed
delivery, which comes before the witness asks whether it serves the
group and can start recovery for a key (rule 11 of section 6.4
here).

The reason is the order of arrival. A witness that built its first
chain from entries delivered one at a time by any caller would hold a
prefix for a while. A rival made with keys the group has since
replaced counts against that prefix (§9.2), and a caller who delivered
it then would put a permanent finding into the witness, which could
never serve the group. The whole chain, with a tip the owners gave,
retires such a rival before the witness judges anything.

What is left is the trust in the admitted tip. An operator that admits
a group on a tip from the wrong source starts its witness on the wrong
chain, like any verifier started with a wrong tip (§9.2). A tip that
is behind the group's real end leaves the witness exposed, as a
verifier that is behind, to keys replaced after it.

### 6.4 Rules

1. **One entry for a sequence.** A witness signs a receipt for at most
   one entry at a sequence of a group (§9). That holds while it is in
   office, after the group has replaced it, and across restarts,
   restores, and changes of software. It holds for a sequence where
   another admissible key settled the entry: once the witness has a
   row there, it signs nothing else at that sequence.
2. **The row comes first, and it is one write.** Before a receipt
   signature exists, its row is written durably: it survives a crash
   of the process and of the machine. The row, the new tip, and the
   state at the tip change in that one write, or none of them does.
   The record's tip changes in the same write when the record holds no
   finding, and stays as it was when it holds one (§14.1). Two requests to settle different entries at one
   sequence race for one row, and the store lets one of them write it.
   A witness never signs and then records.
3. **It validates before it signs.** A witness writes a row with its
   own key only for an entry that is approved against the state at its
   tip (section 3 here), whose parent is the tip. It never settles an
   entry it cannot read.
4. **It is the witness in office.** The state at its tip names, as
   `policy.witness.key`, a key the witness holds. For a founding entry
   the entry itself names it. A witness signs a receipt and a head
   with that key and no other.
5. **Expiry against its own clock.** The witness reads its clock
   once for a settlement, after the check and before the write. That
   one reading is compared with the entry's `exp` and is the row's
   time. A witness does not settle an entry whose `exp` is earlier
   than it. It never writes a time other
   than its clock's: not the time of the request, and not a time a
   caller gives.
6. **It does not choose.** A witness settles the first approved entry
   at its tip that it is asked to settle. It does not prefer one
   approved entry to another by what they say, or by who asks. An
   operator's limits (section 9 here) are not a choice between
   entries.
7. **It stops under a finding.** A witness whose record holds a
   conflict or an unsupported sequence for a group (§9.3, §15) makes
   no new settlement decision and signs no head for that group. Under
   a finding nothing new is authorized, and a fresh head would tell a
   relying party otherwise. A row written before the finding stands,
   and its receipt can still be produced.
8. **A head is over its tip.** A witness signs a head only over the
   last entry of its chain, never over an earlier one (§10). The
   head's `time` is its clock at signing.
9. **Its clock is kept right.** An operator keeps a witness's clock
   synchronized with real time. The bound of §10.2 assumes it.
10. **It stops when its register is in doubt.** A witness that is in
    recovery for a key makes no new settlement decision and signs no
    head with that key, for any group, a group it does not serve yet
    included (section 6.10 here).
11. **It inspects every receipt it is shown in a well-formed
    container.** A witness inspects a receipt exactly when the
    container that carries it is well-formed. There are two
    containers.
    - *A delivered body* (section 6.7 here) is well-formed when the
      path decodes (section 2.2 here), the body is within the size
      limit and is one item of deterministic CBOR (section 2.1 here),
      and that item is a `Settled` by the closed shape of §13: what
      `bundle-shape` requires of a `Settled`, with no other key.
    - *A bundle at admission* (section 6.3 here) is well-formed when
      it passes step 1 of §14.1: it is under the
      cap, and it passes `bundle-encoding` and `bundle-shape`.

    A container that is not well-formed is refused, a delivered body
    with `malformed` and a bundle by not admitting the group. It is
    evidence of nothing. The witness reads no receipt out of it, and
    it starts no recovery, whatever bytes it holds. This is one test
    with one answer: the container decodes by its closed shape or it
    does not. A witness does not search a body that failed it for
    something that looks like a receipt.

    For every `Settled` of a well-formed container, the witness tests
    the receipt against each of its own keys before anything else is
    decided about the request, the question whether it serves the
    group included. An `op` that fails step 1 of §14 does not make
    the container malformed: `op` is a byte string, and that is all
    the shape asks of it.
    - *The entry hash* is that of the entry in `op`. An `op` from
      which no entry bytes can be read gives none, and the receipt is
      not tested.
    - *The sequence* is each of these that exists: 0 for a founding
      entry; the unsigned integer under `seq` in the body, read as
      step 2 of §14 reads it; and the sequence after the parent, when
      the parent is in the witness's chain.
    - *The transcript* is that of §9 and that of §9.4, both, whatever
      `by` says, over the XID in the path, a sequence, the entry hash,
      and the receipt's time.

    When the receipt verifies under a key the witness holds, for any
    of those sequences and either label, the witness's key signed it.
    The register **explains** it when it has a row for that group
    with that key, that sequence, that entry hash, and that time, and
    the label is that of §9. A receipt that verifies and is not
    explained puts the key into recovery, in a durable write, before
    the request is answered in any way: with a refusal, with `known`,
    or with `unknown-group`. A receipt that does not verify under a
    key the witness holds changes nothing: a claim is not evidence.

    Inspection is detection from what a witness is shown. Nobody is
    made to show a witness anything, and four things it is shown it
    does not test: a request its operator's own rule turned away
    unread (section 9 here), a body or a bundle that is not a
    well-formed container, an `op` that yields no entry hash, and an
    unreadable entry whose parent is not in its chain, which has no
    sequence the witness can name.

    Refusing to read a malformed container loses no detection against
    an adversary. A party that holds a witness's key and does not
    want the witness to learn of a signature does not send it, and a
    relay that wants to hide one drops it. Neither needs to spoil the
    body. A client built to this document sends well-formed bodies. A
    later version may have a witness inspect more. That would make a
    witness stricter, and no client depends on the difference.

Two words are used exactly from here on.

- A **new settlement decision** is a row written with the witness's
  own key by a request to settle. Rules 3 to 7 and 10 govern it.
- An **imported row** is a row for an entry that another key settled,
  or that an unexplained receipt under the witness's own key shows was
  settled, written by a delivery or at admission. It decides nothing
  and signs nothing. Rules 7 and 10 do not stop it, and rule 1 counts
  it: nothing else is signed at its sequence.

**The gates, in order.** Every route of a witness takes the gates
below in this order. The route sections say which gates a route does
not have and why. No route puts a gate in another place, and a branch
of a route skips a gate only where its section says so.

| | Gate | Refusal |
|---|---|---|
| G0 | The operator's own rule, where it has one (section 9 here). The request is not read. | `unauthorized`, `limit` |
| G1 | The request decodes. | `malformed`, `entry-rejected` |
| G2 | Receipt inspection (rule 11). | none: it may start recovery, and the request goes on |
| G3 | The witness serves the group. | `unknown-group` |
| G4 | The parent is in the chain, which gives the sequence. | `parent-unknown` |
| G5 | Answer again from an existing row. | none when the row answers. `sequence-settled` or `unknown-sequence` where the route says so |
| G6 | The key is not in recovery (rule 10). | `witness-recovering` |
| G7 | The record holds no finding (rule 7). | `group-conflict`, `group-unsupported` |
| G8 | The parent is the tip. | `sequence-settled` |
| G9 | The witness is in office (rule 4). | `not-witness`, `unauthorized` |
| G10 | The check (rule 3). | `not-approved`, `entry-rejected`, `unreadable`, `not-settled` |
| G11 | Expiry (rule 5): the one reading of the clock. | `expired` |
| G12 | The write (rules 2 and 10), then the answer. | the refusal of G6 or G7, when the write finds one |

On a route that carries a receipt, G1 has two parts, and G2 sits
between them. The first part is the container: the test of rule 11.
A request that fails it is refused (`malformed`) and is not
inspected. The second part is the entry: step 1 of §14 on `op`
(`entry-rejected`). It comes after G2, so a well-formed `Settled`
with an `op` that fails step 1 of §14 is still inspected when its
entry bytes can be read.

G6 comes before G7, so a witness that is in recovery and also holds a
finding answers `witness-recovering`. The two often come together. A
rival that counts against the chain of a witness in office has a
receipt under the witness's own key or under the exit key (§9.2). One
under the witness's own key is unexplained, because the register has
another entry at that sequence, and it starts recovery by rule 11 as
it makes the conflict. So does an unreadable entry that passes the
four checks of §15, whose receipt is by the witness's key by check 4.
A witness answers `group-conflict` or `group-unsupported` only where
the finding came with a receipt under another key, or after its
operator has ended recovery. The finding outlasts recovery.

G5 comes before G6 and G7 because answering again makes no decision:
the row was the decision. G6 comes before everything that leads to a
new decision or a head, so no branch reaches a signature past a key in
recovery.

What a witness does not do: judge whether an entry is wise, ask who
approved beyond checking the signatures, or hold an entry back for a
time. An honest witness that is asked to settle an approved entry at
its tip, within its operator's limits, settles it.

### 6.5 `POST W/groups/{xid}/settle`

Request: a `Proposal`. Response: a `Settled` whose `by` is `witness`,
status 200.

The request carries no receipt, so G2 does not apply. The witness
takes the other gates in order, after G0.

1. **G1.** The body is a `Proposal` (`malformed`), and its entry
   decodes (§14 step 1). A failure there is `entry-rejected` with the
   verifier's reason.
2. **G3.** The witness serves the group, or the request is refused
   (`unknown-group`). A founding entry is the one exception: the group
   does not exist yet, and the witness goes on. It skips nothing else.
3. **G4.** A founding entry has no parent, and its sequence is 0. For
   any other entry the parent is an entry of the witness's chain, or
   the request is refused (`parent-unknown`, with the witness's tip).
   The caller delivers the entries the witness lacks (section 6.7
   here) and asks again.
4. **G5.** When the register has a row with this entry hash and the
   witness's own key, the response is that row's `Settled`: the same
   time and the same receipt bytes as before, with the entry and keys
   the row holds. That holds under a finding and during recovery. When
   the register has a row with this entry hash that another key
   settled, the request is refused (`sequence-settled`, with the
   sequence and the entry hash), and the caller reads the entry
   (section 6.8 here). An unserved group has no row, and a founding
   entry goes on.
5. **G6.** The key that would sign is the witness key the state at the
   tip names, or the one a founding entry names. When the witness
   holds that key and it is in recovery, the request is refused
   (`witness-recovering`). A founding entry takes this gate like any
   other: a key in recovery does not take on a new group.
6. **G7.** A finding in the group's record refuses the request
   (`group-conflict` or `group-unsupported`, with the sequence). A
   group that does not exist yet has no record.
7. **G8.** The parent is the witness's tip. When it is an earlier
   entry of the chain, the register has another entry at the sequence
   after it, and the request is refused (`sequence-settled`, with that
   sequence and the entry hash the register holds). A founding entry
   has no parent and goes on.
8. **G9.** Rule 4 of section 6.4 here, or the request is refused
   (`not-witness`). For a founding entry a witness may also refuse a
   group its operator does not choose to serve (`unauthorized`).
9. **G10.** The entry is approved against the state at the tip, or
   with no state before it for a founding entry. An open entry is
   refused (`not-approved`, with the reason). A refused entry is
   `entry-rejected` with the reason. An entry the witness cannot read
   is refused (`unreadable`).
10. **G11.** The witness reads its clock once, as rule 5 of section
    6.4 here says. An entry whose `exp` is earlier is refused
    (`expired`). A founding entry has no `exp`. This reading is the
    row's time.
11. **G12, the row.** The witness writes the row as rule 2 of section
    6.4 here says: the sequence, the entry hash, the time of step 10,
    its own key, and the entry and keys as presented. The write
    succeeds only if the key is still not in recovery and the record
    still holds no finding: gates G6 and G7 are part of the one write,
    so a recovery or a finding that another request commits first is
    seen, in this group or, for recovery, in any other (section 6.1
    here). A write that fails for that reason answers with that gate's
    refusal. For a founding entry the witness serves the group from
    this write. A request that finds another row at its sequence starts
    again at step 4.
12. **The answer.** The `Settled` of the row, with its receipt.

From step 11 on, the entry is settled and is the witness's tip, whether
or not the answer reaches the caller. Nothing is left to finish after
a crash: the next request for the same entry gets the row's `Settled`
at step 4, the read route returns it (section 6.8 here), and a head is
over it (section 6.6 here), unless a gate of that route refuses.

The receipt covers the entry hash and not the signatures. The
`Settled` carries the signatures of the request that wrote the row.

Anyone who holds an approved entry may ask. The entry is
self-authenticating: its signatures are the owners' decision that it
may be settled, and an approval cannot be withdrawn (§8.6). A member, a
registrar, and an operator acting for a member call this route the
same way. The response goes to the registrar by section 5.8 here.

### 6.6 `POST W/groups/{xid}/head`

Request: `{ ? "nonce": bstr }`. The nonce is 32 bytes. An absent nonce
is 32 zero bytes, which answers no challenge (§10). Response: the head
map of §13, status 200.

The route has no receipt, no entry, no parent, no row to answer from,
and no write, so gates G2, G4, G5, G8, G10, G11, and G12 do not apply.
The witness takes the rest in order, after G0.

1. **G1.** The body is the map above (`malformed`).
2. **G3.** The witness serves the group (`unknown-group`).
3. **G6.** The key the state at the tip names is not in recovery
   (`witness-recovering`).
4. **G7.** The record holds no finding (`group-conflict`,
   `group-unsupported`).
5. **G9.** The state at the witness's tip names a key the witness
   holds (`not-witness`).
6. The witness signs the head of §10 over its tip, with its clock and
   the nonce given (rule 8 of section 6.4 here). It signs a new head
   for each request, and stores nothing. The signature is made only
   while the key is still not in recovery and the record still holds
   no finding: signing is serialized with the start of recovery for
   the key and with the group's register (section 6.1 here), so a
   recovery that began in another group after step 3 is seen.

A head can name an entry the caller's registrar does not have yet,
because the witness's tip moves when the row is written. Every entry a
head can name is one the witness can return in full (section 6.8
here). Section 8.2 here says what a client does then.

### 6.7 `POST W/groups/{xid}/entries`

Request: a `Settled`. Response: a `Placed`, whose `tip` is the
witness's tip after the request.

This is how a witness that serves a group learns of a settled entry it
did not settle, above all one settled with an exit receipt (§9.4). It
is also how a witness is shown a rival. It is not how a witness comes
to serve a group (section 6.3 here).

A delivery makes no new settlement decision and signs nothing. It
writes at most an imported row, a finding, or the start of recovery.
So gates G6 and G7 do not apply: a witness in recovery or under a
finding still takes deliveries. G8, G9, and G11 do not apply either:
the entry need not be at the tip, the witness need not be in office,
and expiry is part of the check of a receipt (§9). The witness takes
the rest in order, after G0.

1. **G1, the container.** The request is a well-formed container as
   rule 11 of section 6.4 here defines it: the path decodes, and the
   body is one item of deterministic CBOR that is a `Settled` by the
   closed shape of §13. Otherwise it is refused (`malformed`). A
   request refused here is not inspected, and it starts no recovery.
2. **G2, receipt inspection.** Rule 11 of section 6.4 here, on the
   request's receipt. An unexplained receipt under one of the
   witness's keys puts that key into recovery (section 6.10 here),
   durably, now. The request then goes on through the steps below and
   gets the answer it would have got. Recovery is not undone if a
   later step refuses.
3. **G1, the entry.** The entry in `op` decodes as a signed entry
   (§14 step 1), or the request is refused (`entry-rejected`, with the
   verifier's reason).
4. **G3.** The witness serves the group (`unknown-group`).
5. **G4.** The parent is an entry of the witness's chain, or the
   request is refused (`parent-unknown`, with the tip). A founding
   entry has no parent: it is the chain's own first entry, at sequence
   0, or the request is refused (`entry-rejected`, `xid-mismatch`).
6. **G5.** An entry of the witness's chain answers 200 with `placed`
   `known`. The row is not changed: not its time, its key, or its
   receipt. That is so also when step 2 has just started recovery for
   a second receipt on that entry, for example a receipt under the
   witness's key on an entry the register holds as settled by the exit
   key.
7. **G10, the check**, as step 4 of section 5.8 here, with the same
   errors.
8. **G12, a settled entry whose parent is the tip.** The witness
   writes an imported row, with the key that settled it and its
   receipt, as rule 2 of section 6.4 here says. Status 201, `placed`
   `chain`. Under a finding the row is still written, and the record's
   tip stays as §14.1 says. When the receipt is under the witness's
   own key, step 2 has already started recovery, and the row records
   that key.
9. **G12, anything else is a rival**: a settled entry beside an entry
   of the chain, and an unreadable entry whatever its parent. The
   witness judges it as a verifier judges a rival in a bundle built on
   the witness's chain, against the witness's record (§13, §9.2,
   §14.1).
   - A rival that is retired evidence shows nothing: status 200,
     `placed` `ignored`.
   - A settled rival beside an entry of the chain is a conflict. An
     established unreadable rival is an unsupported sequence. The
     witness merges the finding into its record as §14.1 says, a
     finding at a lower sequence replacing a stored one of its kind
     and both kinds kept side by side. `placed` is `rival`, with
     status 201 when the record changed and 200 when it did not. From
     then on rule 7 of section 6.4 here applies.

Two returns of this route come before receipt inspection, and no
other: the operator's own refusal of a request it did not read (G0),
and `malformed` at step 1 for a request that is not a well-formed
container. Rule 11 of section 6.4 here says why neither is inspected,
and what inspection cannot test in a request that is.

A rival that was delivered before is not a row, so step 6 does not
answer for it. It is judged again at step 9 and gets the same `placed`
as before, with status 200, because the record does not change.

A witness does not stop taking deliveries under a finding. A later
delivery can show a finding at a lower sequence, and §14.1 has it
govern.

A finding stops a witness for a group for good (§9.3). It takes
evidence that counts against the chain the witness holds: keys that
are in office at the end of that chain (§9.2). That is the freeze of
the group standard, reaching one more verifier. Who delivers the
evidence makes no difference to it.

**What an unexplained receipt means.** Either the witness lost a row
or its key signs somewhere else. A receipt under another key never
starts recovery. Neither does a receipt that fails to verify, however
it is labelled.

### 6.8 `GET W/groups/{xid}/entries/{seq}`

Returns the `Settled` of the register's row at that sequence: the
entry and keys the row holds, with the receipt the row holds for
another key's settlement, or the witness's own receipt, signed from
the row. The route makes no decision and stores nothing. It takes G0,
G1 (the path decodes), G3, and G5, and no other gate: it answers the
same under a finding and during recovery.

A caller uses it when the witness has settled an entry that the
caller's registrar lacks: after `sequence-settled`, or when a head
names a sequence past the registrar's tip. The caller delivers what it
gets to the registrar (section 5.8 here).

Errors: `unknown-group`. `unknown-sequence`, with the witness's tip,
when the register has no row there.

### 6.9 When a witness is replaced

A witness **has verified its replacement** when the state at its tip
names a witness key it does not hold.

- It settles nothing at a later sequence. It is not the witness there
  (`not-witness`).
- It signs no head for the group. A head by a replaced key authorizes
  nothing for a verifier that has verified the replacement, and for a
  verifier that has not, it hides what came after (§9.1).
- It keeps the register. Rule 1 of section 6.4 here holds for as long
  as it has the key: a request to settle another entry at an old
  sequence is refused (`sequence-settled`).
- Advice to operators: destroy the key once no group's state at the
  witness's tip names it (§9.2). A destroyed key needs no register.

A witness that is replaced through the exit path takes no part in its
own replacement and may not know of it (§9.2). Until it is shown the
exit entry it may settle another approved entry at that sequence in
good faith, and sign heads over the old prefix. A client that delivers
an exit-settled entry to a registrar also delivers it to the outgoing
witness (section 6.7 here). The incoming witness comes to serve the
group by admission (section 6.3 here), and the owners give its
operator the log and the tip.

### 6.10 A register in doubt: recovery

A witness cannot keep rule 1 of section 6.4 here by remembering what a
lost row said. A witness is **in recovery** for a key from the moment
either of these is true:

- its operator knows, or cannot rule out, that the register is older
  than the last receipt the key signed: a restore, a lost volume, a
  store started empty;
- it is shown a receipt under that key that its register does not
  explain, on a route or at admission (rule 11 of section 6.4 here).

Nothing here helps a witness that has lost rows and does not know it.
Such a witness can sign a second entry at a sequence. That is why
rule 2 of section 6.4 here asks for a durable write, and why an
operator that cannot rule a loss out treats it as one.

In recovery the witness makes no new settlement decision and signs no
head with that key (`witness-recovering`). That holds for every group
the key serves and for a founding entry that names the key: a key in
recovery does not take on a new group. The witness still takes
deliveries and writes imported rows, still returns the rows it has,
and still answers again for an entry it has a row for. A rebuilt
prefix is not evidence of what is current, so it signs no head over
one.

The start of recovery is one durable write for the key. From that
write on, no request in any group passes gate G6 for that key, and a
settlement in another group that has not yet written its row does not
write it (step 11 of section 6.5 here), and a head not yet signed is
not signed (step 6 of section 6.6 here).

**What recovery costs a group.** A witness in recovery cannot settle
anything, and that includes the entry that would replace it. So while
the key is in recovery, a group it serves can leave it only by the
exit path (§9.4). A group with no exit key, or with one it cannot use,
cannot leave and cannot make any other change until the operator ends
recovery. Its last state stands, and it gets no fresh head.

A witness leaves recovery only by an act of its operator, after the
operator has established both of these:

- the register holds a row for every receipt the key has signed.
  Published logs show the receipts that were delivered somewhere. They
  do not show one the witness signed and nobody delivered. Importing
  the one receipt that exposed the gap does not show there is no
  other, at the next sequence or in another group;
- no other process or party can sign with the key.

An operator that cannot establish both does not resume. It tells the
owners of the groups the key serves. Each group that has a usable exit
key replaces the witness by the exit path (§9.4), and the key is
destroyed. Section 6.9 here then applies. A group with no usable exit
key is stranded with that witness. Advice to tooling: this is one more
reason to say at founding what a group without `exit` depends on
(§9.4).

---

## 7. Errors

A server that refuses a request answers with an HTTP status and an
`Error` map.

```
Error := { "error": tstr,        ; a name from the table below
           ? "reason": tstr,     ; a name from §17.1 of the group standard
           ? "seq": uint,
           ? "entry": bstr,      ; an entry hash
           ? "tip": Tip,
           ? "detail": tstr }    ; for a person. A client does not parse it.
```

A client acts on `error`, and on `reason` where the table says one is
given. The status is fixed by `error`. A client that meets an `error`
it does not know treats it by its status class: a 4xx as a refusal it
cannot repair by retrying, a 5xx as `unavailable`.

| `error` | Status | Means | Carries |
|---|---|---|---|
| `malformed` | 400 | The path or the body is not what the route takes: not deterministic CBOR, not the shape, an unknown key, a path value that does not decode. | |
| `unauthorized` | 403 | The operator does not serve this caller or this group (section 9 here). | |
| `unknown-group` | 404 | The registrar holds nothing for the XID, or the witness does not serve the group. | |
| `not-founded` | 404 | The registrar holds a founding proposal and no settled founding entry. | |
| `unknown-proposal` | 404 | The registrar holds no proposal with that entry hash. | |
| `unknown-sequence` | 404 | The witness's register has no row at that sequence. | `tip` |
| `parent-not-tip` | 409 | The entry's parent is not the registrar's tip. Build the proposal again on the tip. | `tip` |
| `parent-unknown` | 409 | The entry's parent is not in the server's chain. Deliver the entries it lacks, in ascending order. | `tip`, absent when the server has no chain |
| `sequence-settled` | 409 | The witness's register has a row at that sequence and will sign nothing else there. The row is for another entry, or for this entry as another key settled it. | `seq`, `entry`: the row's |
| `key-signed` | 409 | The proposal already has a different signature by that key. | |
| `not-witness` | 409 | The state at the witness's tip, or the founding entry, names no key this witness holds. | |
| `witness-recovering` | 409 | The witness is in recovery for its key and signs nothing new (section 6.10 here). | |
| `group-conflict` | 409 | The witness's record holds a conflict for the group, and it is the governing finding (§9.3, §14.1). | `seq` |
| `group-unsupported` | 409 | The witness's record holds an unsupported sequence for the group, and it is the governing finding (§15, §14.1). | `seq` |
| `retired` | 409 | The registrar declined a rival that is retired evidence against its tip (§9.2). | |
| `entry-rejected` | 422 | The entry fails the check for a reason more signatures do not cure. | `reason`: a rejection name of §17.1. `seq` where the verifier names one. |
| `not-approved` | 422 | The witness was asked to settle an open entry. | `reason`: one of the four names of section 3 here |
| `not-settled` | 422 | A delivered entry is approved and its receipt is not a settlement record. | `reason`: a pending cause of §17.1 |
| `unreadable` | 422 | The server does not implement the entry's kind or mechanism, on a route where it has to read it. | |
| `expired` | 422 | The entry's `exp` is earlier than the server's clock. | |
| `limit` | 429 | A limit of the operator's. | |
| `unavailable` | 503 | The server cannot answer now. Asking again later is safe on every route. | |

`reason` is the name the group standard gives the failing rule. A
server reports the first step of §14 that fails, as a verifier does,
and where one step breaks several rules it may report any of them. A
client does not depend on which.

A refusal changes nothing on the server, with one exception: a
witness that is given an unexplained receipt under its own key starts
recovery whatever the answer to that request is, `unknown-group`
included (rule 11 of section 6.4 here). A delivered rival that makes a finding is not a refusal: it
is stored and answers with a `Placed` (section 6.7 here).

---

## 8. What a client does

### 8.1 Asking twice, and asking at the same time

Every route may be called again with the same request. The second
call changes nothing that the first did not.

| Request | Asked again | Two at once |
|---|---|---|
| Submit a proposal | 200, the stored view. Signatures the stored proposal lacks are merged. | One proposal, with the signatures of both. |
| Two proposals at one sequence | | Both are stored. An honest witness settles one. |
| Add a signature | 200, nothing added. | Both are added. Two different signatures by one key: the first is kept and the second refused (`key-signed`). |
| Ask the witness to settle | The same receipt, with the same time. | For one entry: one row, one receipt. For two entries at a sequence: one is settled, the other is refused (`sequence-settled`). |
| Deliver a settled entry | An entry the server stored: 200, `known`. At a witness, a rival: the same `placed` as before, with 200. A rival a registrar refused as `retired`: refused again. | For one entry: stored once. For two entries with one parent: the first extends the chain and the second is a rival. |
| Read a settled entry from the witness | The same bytes. | |
| Ask for a head | A new head each time. | |

"Asked again" is for a request repeated while nothing else has
changed. A proposal can change under a client between two calls. Once
it is settled, a repeated submission or signature answers 200 with the
`settled` view and adds nothing, however far the chain has grown since
and whether or not its `exp` has passed (step 2 of section 5.5 here,
step 1 of section 5.7 here). Once it is `superseded` or `expired`, the
repeat is refused (`parent-not-tip` or `expired`). A repeated request
to settle is answered from the row whatever has happened since, a
finding and recovery included.

### 8.2 Reading a group

1. Fetch the bundle (section 5.4 here) and give it to the verifier
   with the stored record, as §14 says. Keep the record the verifier
   returns. Keep the bundle a tip came from (§14.1).
2. For an action that needs a current head (§10), ask the witness for
   a head with a fresh random nonce (section 6.6 here), put that head
   in the bundle in place of any the registrar attached, and verify
   with the nonce. A bundle is one dCBOR map, and replacing its `head`
   member is not tampering: the head is signed, and the bundle as a
   whole is not.
3. When the verifier rejects the head as `head-past-chain`, the
   witness has settled entries the registrar does not serve yet. The
   client catches the registrar up:
   - Fetch the bundle again. The registrar may have them by now.
   - If not, let `r` be the sequence of the registrar's tip and `h`
     the sequence the head names. For each sequence from `r + 1` to
     `h`, in ascending order, read the entry from the witness (section
     6.8 here) and deliver it to the registrar (section 5.8 here). An
     entry delivered out of order is refused (`parent-unknown`).
   - Fetch the bundle again, ask the witness for a new head with a new
     nonce, and verify. The chain may have moved again in the
     meantime. The client repeats this step until the head names the
     last entry of the bundle's chain, or gives up and reports that it
     has no current head.

   The client verifies everything it relays, as it verifies any
   bundle. A witness's answer on the read route is not taken on
   trust.

A client learns the witness's base URL from its own configuration or
from a registrar's `witnesses` hint (section 2.3 here). Either way it
trusts only what verifies under the key the group's state names.

### 8.3 Proposing and signing

- A client builds a proposal on a log it has verified, with the
  verdict accept and no settled rival past the end of the chain. The
  parent is the last entry of that chain.
- Before it signs a proposal it fetched, a client decodes the entry
  from `op`, checks that its parent is the tip of the log the client
  has verified, runs the check of section 3 here itself, and computes
  `sign_digest` from the entry (§4.2). It never signs a digest a
  server gave it. A registrar's `status` is not a check.
- Tooling shows the person who approves what the entry does: its
  kind, what it changes in the roster or the policy, the grant digest,
  and its `exp`. An approval cannot be withdrawn (§8.6).
- A client adds its signature by section 5.7 here, or submits the
  proposal with it by section 5.5 here.

### 8.4 Settling

When a proposal is approved, any client may ask the witness to settle
it (section 6.5 here). The client checks that the `Settled` it gets
back is a settlement record for that entry (§9), and delivers it to
the registrar (section 5.8 here). A registrar may do both steps itself
for a proposal that becomes approved.

When the witness answers `sequence-settled`, its register has a row
at that sequence: another entry, or the same entry as another key
settled it. The client reads it from the witness (section 6.8 here),
delivers it to the registrar if the registrar lacks it, catching the
registrar up in ascending order as section 8.2 here says, and reads
the group again.

### 8.5 Founding

A founding entry is signed by every key of its roster (§8.1). The
signatures are collected as a founding proposal, under the group's
XID, or outside any registrar. The proposer submits the entry with
its own signature (section 5.5 here), and each other key's signature
is added by section 5.7 here. The entry is then settled by the witness
it names (section 6.5 here), which serves the group from then on, and
is delivered to the registrar (section 5.8 here). The group has a log
at a registrar from that delivery. Before it, the log route answers
`not-founded`, or `unknown-group` when the registrar was never given
the proposal.

Tooling runs the independence test of section 10.4 here on the founding
roster and policy before the founders sign.

### 8.6 Leaving a witness, and a registrar that is behind

**Exit.** The owners approve a witness-only replacement as any other
proposal. The holder of the exit key signs the exit receipt of §9.4
itself, with its own clock as the time, and no later than the entry's
`exp`. No service takes part in that signature. The client delivers
the `Settled`, whose `by` is `exit`, to the registrar and to the
outgoing witness (sections 5.8 and 6.7 here). The owners give the
incoming witness's operator the log and its tip, and that operator
admits the group (section 6.3 here).

**A registrar that lacks the client's tip.** When the verifier refuses
a registrar's bundle for the stored tip (`tip-rollback`), the client
holds entries the registrar does not serve. The client delivers the
entries of the bundle it kept, in order (section 5.8 here). Those that
extend the registrar's chain are added to it. One that is beside the
registrar's chain is stored as a rival, and the two chains have parted
there. The client does not move to the registrar's chain (§10). It can
show its own verifier the conflict by building the bundle on its own
chain with the registrar's entry at that sequence as a rival (§14.1).

---

## 9. Who may call what

No route needs to know who its caller is for a group to be safe.

- What a server stores is checked first: an entry by its signatures,
  a settled entry by its receipt, a signature by its key.
- What a server serves is public. v1 groups have `visibility`
  `public` (§5.3), and a bundle is as good from one place as from
  another (§13).
- What a witness signs depends on the entry and its own register, and
  not on who asked.

So a caller can do to a group only what the bytes it holds can do in
anyone's hands. Two things follow from the bytes and not from the
caller, and this document does not count them as harm by a caller.

- **An approved entry can be settled by whoever holds it.** The
  owners' signatures authorize that (§8.6).
- **Evidence that counts makes a finding.** A rival that counts
  against the chain a witness holds stops that witness for the group
  (rule 7 of section 6.4 here), and the same rival in a registrar's
  bundle gives its readers a conflict or an unsupported sequence. That
  takes keys in office at the end of that chain (§9.2). It is the
  freeze and the stop of the group standard. A registrar is never
  stopped by evidence. It stores it.

One request would be harm by a caller if it were allowed: a rival
delivered to a witness while a caller is still building that witness's
first chain for the group. No route does that. A witness comes to
serve a group by settling the founding entry or by its operator's
admission of the whole chain (section 6.3 here). A witness can still
be behind: one admitted on a stale tip, and an outgoing witness not
yet shown its exit entry. Section 6.3 here and section 6.9 here say
what that exposes.

The exposure that is left is load: storage at a registrar, and signing and
storage at a witness. Three things bound it without authentication.
Putting an entry after the founding one into a service takes a
member's key (section 3 here). A rival takes keys that met a rule of
the group and a key that could settle at that sequence. A founding
entry takes nothing but its own keys, so founding is where an operator
most needs a limit.

An operator may require a caller to authenticate on any route, limit
rates and sizes, and choose which groups it serves. This document does
not say how. A server that refuses for such a rule answers
`unauthorized` or `limit`. The rule is applied before the request is
read (gate G0 of section 6.4 here, and before step 1 of each registrar
route), so a request it turns away has no other effect: a witness does
not inspect a receipt in a request it did not read. The only other
request a witness does not inspect is one that is not a well-formed
container (rule 11 of section 6.4 here). An operator's rule never changes what a
route does for a caller it admits, and it is never a reason to accept
an entry that fails its check.

A witness that refuses to settle approved entries for a group it
serves is the refusing witness of §9.1, whatever its reason. The
group's answer is the exit key (§9.4).

---

## 10. Keys an operator holds

An operator may hold a member's approval key for that member: the
managed key of a hosted account. It signs with that key only as its
product allows, after whatever act of consent that product requires.
That ceremony is the operator's product and is not specified here. Its
output is an ordinary signature, added by section 5.7 here.

This section is about what such an operator says, and about what
anyone can conclude from it.

### 10.1 What "holds" means

An operator **holds** a key when it, or a party acting for it, has the
private key or is able to cause a signature under it. A consent step
that the operator's own software enforces does not change that: the
operator could remove the step. A key whose private half is wrapped
under a secret that the operator never has is not held by it.

### 10.2 `POST W/custody`

Request: `{ "keys": [+ Key] }`, at most 2,049 keys, which is a full
roster and an exit key (§5.4). Response:

```
{ "held": [* Key],     ; those of the request's keys the operator holds
  "time": uint }       ; the operator's clock
```

Status 200. A request with more than 2,049 keys, or with an element
that is not a `Key`, is refused (`malformed`). The route reads no
group, makes no decision, and signs nothing: of the gates of section
6.4 here it takes G0 and G1 only, and it answers the same during
recovery.

The witness answers for its operator: every requested key that the
operator of this witness holds, in any of its services, is in `held`.
The route takes keys and not a group, so it can be asked before a
group exists and about keys a proposal would add.

The statement is not signed. Section 10.3 here says why it does not
need to be.

Note. The route says which public keys are managed by this operator.
A group's log is public and lists its keys, so this links a member's
key to an operator's hosted service. An operator that wants to limit
who may ask uses section 9 here.

### 10.3 What can be concluded

The statement is evidence in one direction.

- A key in `held` is held by the operator. The operator said so, and
  saying so falsely could only make a group look more dependent on it.
- A key that is absent from `held` is not shown to be outside the
  operator's hands. The operator may be wrong, may be lying, or may
  not have been the party that answered. **No statement by an operator
  shows that it does not hold a key.**

A signature would not change this. It would show who made the
statement, and the weakness is in what the statement can establish.
An answer from the wrong server can add keys to `held`, which makes a
group look dependent when it is not. That is a false alarm.

What shows that a key is outside the operator's hands is knowledge of
where the key is, and only one party has it.

- **A person knows their own keys.** A key that a person made in a
  store the operator cannot use, and never gave to the operator, is
  outside. Only that person knows it. This is the one kind of
  knowledge the test below counts toward `independent`.
- **Another member's word is not that knowledge.** One member may tell
  another that a key of its seat is held that way. The other member
  may be mistaken or may not be telling the truth, and a signature by
  the key does not settle it, because an operator that held the key
  could make that signature. The test reports such keys on their own
  line and never counts them toward `independent`.
- Nothing else counts. A key is not outside because it is new, because
  it was added by the route of section 5.7 here, or because a
  registrar says so.

### 10.4 The independence test

The question is: can the group's `policy` rule be met using only keys
that the witness's operator does not hold? If it cannot, the group
cannot leave that witness without the operator, whatever its exit key
(§9.4).

The test is run by a client for the person using it, on a state: the
founding roster and policy before founding, the state at the tip
afterwards, and the resulting state of a proposal that changes the
roster, the `policy` rule, the witness, or the exit key.

**What the client keeps.** For each operator, the client keeps three
sets of keys for the person. It keeps them durably, beside the
verifier's record.

- `H`, keys held by the operator. A key enters `H` when a custody
  answer of section 10.2 here lists it, or when the person says the
  operator holds it. A key leaves `H` only by the person's explicit
  act. An answer that omits a key it once listed removes nothing: the
  operator's silence is not evidence, now or later.
- `O`, the person's own keys that are outside the operator's hands,
  as the first point of section 10.3 here says. A key enters `O` only
  by the person's own statement about a key that is in their own
  store. No server's answer and no signature puts a key in `O`.
- `V`, keys that another member has told the person are outside. A
  key enters `V` only by the person's explicit act, and the client
  records whose word it is.

A key that is in `H` counts as held, whatever else it is in. When a
key the person put in `O` or `V` turns up in `H`, the client tells the
person: one of the two statements is wrong.

Every key that is in none of the sets is unknown.

**The result.** Let `n` be the number of members the `policy` rule
needs in the state (§8). Among the members who hold the rule's role:

- a member is **inside** when every one of its keys is in `H`;
- a member is **outside** when at least one of its keys is in `O` and
  not in `H`;
- a member is **vouched** when it is not outside and at least one of
  its keys is in `V` and not in `H`;
- otherwise it is **unknown**.

The client takes the first row that fits.

| Result | When | Meaning |
|---|---|---|
| `independent` | at least `n` members are outside | The rule can be met with keys this person holds outside the operator. |
| `dependent` | fewer than `n` members are not inside | The rule cannot be met without the operator. The operator's own statement, or the person's knowledge, shows it. |
| `on-word` | at least `n` members are outside or vouched | The rule could be met without the operator if what other members said is true. Not shown. |
| `not-shown` | otherwise | Nobody has shown this person enough keys that are outside. |

Only `independent` is a pass. A person holds the keys of one seat, or
of a few, so the test passes for a person only where the `policy` rule
can be met by seats that person holds: a sole owner, or a rule that
needs one member. For a group whose rule needs several people, the
honest result for each of them is `on-word` at best. That is not a
shortfall of tooling. No party can know that another's key is outside
an operator's hands.

The test fails safe in each input.

- An operator that reports fewer keys than it holds moves members from
  inside to unknown. That can turn `dependent` into `not-shown` or
  `on-word`. It cannot produce `independent`.
- An operator's answer adds to `H` and never takes from it. So no
  answer, and no change from one answer to the next, moves a result
  toward `independent`. An answer can move a result away from it.
- A member's word reaches `on-word` and no further.
- When the witness cannot be asked, `H` is what the client already
  keeps, and the result is computed the same way.

The exit key is reported beside the result, because a rule that can
be met is not enough to leave: the entry also needs an exit receipt
(§9.4).

| Exit | When |
|---|---|
| `none` | The policy has no `exit`. The group depends on its witness to leave its witness. |
| `held` | The exit key is in `H`. |
| `outside` | The exit key is in `O` and not in `H`. |
| `unknown` | otherwise, a key in `V` included |

A group can leave its witness without the operator, as far as a person
can know, when the result is `independent` and the exit is `outside`.

Requirements on tooling:

- It runs the test at founding, before the founders sign, and before
  a person approves a proposal that changes the roster, the `policy`
  rule, the witness, or the exit key. It shows the result and the exit
  line.
- It treats `on-word` and `not-shown` as it treats `dependent`
  wherever it warns or asks for confirmation. It never shows either as
  a pass, and it says for `on-word` whose word each vouched seat rests
  on.
- It does not put a key in `O` or `V` on an operator's statement, a
  registrar's statement, or the key's own signature.
- It does not take a key out of `H` because a later custody answer
  omits it.

The test asks about the `policy` rule because that rule is the root
(§8.2) and is the rule an exit has to meet (§9.4). It says nothing
about the other rules.

---

## 11. Conformance cases

This section names the cases an implementation is tested against.
They are not filled as vector files in this version: the payloads
inside these requests are those of the group standard, whose vectors
fix their bytes (§17). A registrar and a witness each carry these
cases in their own test suites, under these names. A name is not
changed once an implementation uses it.

Registrar:

| Case | Expect |
|---|---|
| `path-forms` | An XID or entry hash that is not base58 of 32 bytes, and a sequence with a leading zero. `malformed`. |
| `request-closed` | A request map with an unknown key. `malformed`. |
| `log-chain-and-rivals` | A group with a settled rival beside its chain. The bundle carries the chain and the rival, and a verifier with no record gives conflict. |
| `log-no-proposals` | A group with an approved, unsettled proposal. The bundle does not carry it. |
| `log-head-over-tip-only` | A registrar given a head over an earlier entry does not attach it. |
| `proposal-open` | An entry with the proposer's signature and too few approvals. Stored, `open`. |
| `proposal-not-member` | An entry signed only by a key that is no member's. `entry-rejected`, and nothing is stored. |
| `proposal-stale-parent` | An entry whose parent is not the tip. `parent-not-tip`, with the tip. |
| `proposal-twice` | The same proposal twice. One proposal, 201 then 200. |
| `proposal-merge` | A proposer submits an entry with its signature. A second member submits the same entry with the proposer's signature and its own. One proposal with both. |
| `proposal-without-proposer` | The same entry submitted with the second member's signature alone. `entry-rejected`, `actor-not-signer`, and the stored proposal is unchanged. |
| `proposal-merge-atomic` | A submission that is open as it stands, with the proposer's signature as stored, one new valid signature, and a second, different signature by a third key that the stored proposal already has. `key-signed`, and nothing is merged. |
| `proposal-status-order` | A proposal whose parent is no longer the tip and whose `exp` has passed. `superseded`. |
| `signature-reveals-fault` | The last signature an open proposal lacked, on an entry whose state digest is wrong. `entry-rejected`, `state-digest-mismatch`, and the proposal is unchanged. |
| `proposal-repeat-after-settle` | A proposal, not a founding one, submitted again right after it settled, when its parent is no longer the tip. 200, `settled`, nothing added. The same after the chain has grown by three more entries, and the same after its `exp` has passed. The same by the signature route. |
| `proposal-settled-never-held` | An entry delivered as settled that the registrar never held as a proposal, then submitted as a proposal and read by the single route. 200, `settled`, both times. |
| `proposal-other-at-settled-sequence` | A different entry whose parent is the old tip, submitted after another entry settled there. `parent-not-tip`. |
| `proposal-two-at-sequence` | Two entries with one parent. Both stored and both listed. |
| `proposal-expired` | An entry whose `exp` has passed. `expired`. |
| `proposal-unreadable` | An entry of a kind the registrar does not implement. `unreadable`. |
| `founding-proposal` | A founding entry signed by one of three keys. Stored under its XID, `open`, and the log route answers `not-founded`. |
| `founding-wrong-xid` | A founding entry under another XID. `entry-rejected`, `xid-mismatch`. |
| `founding-delivered` | A settled founding entry delivered to a registrar that holds nothing for the XID. 201, `chain`, tip at sequence 0. The same where the registrar held the founding proposal, which becomes `settled`. |
| `group-unknown` | For an XID the registrar holds nothing for: the tip route, the log route, and the list of proposals answer `unknown-group`. A proposal that is not a founding entry answers `unknown-group`. The single proposal route and the signature route answer `unknown-proposal`. An entry after the founding one delivered there. `parent-unknown`, with no `tip`. |
| `signature-added` | A second owner's signature makes an open proposal approved. |
| `signature-twice` | The same signature again. 200, nothing added. |
| `signature-other-by-key` | A different signature by a key that has signed. `key-signed`. |
| `signature-invalid` | A signature that does not verify. `entry-rejected`, `signature-invalid`. |
| `signature-stranger` | A signature by a key that is not a candidate key. `entry-rejected`, `signature-unattributable`. |
| `entry-extends` | A settled entry whose parent is the tip. `chain`, the tip moves, and the other proposals at the old tip are `superseded`. |
| `entry-twice` | The same settled entry again. 200, `known`. |
| `entry-rival` | A second settled entry at a sequence the chain already has. `rival`, and every later bundle carries it. |
| `entry-exit` | A witness-only replacement with an exit receipt. `chain`. |
| `entry-not-settled` | An approved entry with a receipt by another key. `not-settled`, `receipt-invalid`. |
| `entry-parent-unknown` | A settled entry whose parent is not in the chain. `parent-unknown`. |
| `entry-unreadable-rival` | A checked unreadable entry whose parent is the tip. `rival`, the tip does not move, and every later bundle carries it in `rival`. A verifier with no record gives unsupported at its sequence. |
| `entry-after-unreadable` | After that, a settled entry that extends the tip is `chain`, and a second settled entry beside an earlier entry of the chain is `rival`. A verifier with no record, given the bundle, stores the conflict and the unsupported sequence, and the lower governs. |
| `entry-unreadable-successor` | An entry whose parent is the unreadable entry. `parent-unknown`. |
| `entries-out-of-order` | A registrar at sequence 2 is delivered the entry at 5. `parent-unknown`, with the tip at 2. Delivered 3, 4, 5 in order, each is `chain`. |
| `chain-grows-only` | After any sequence of requests, every bundle served has every entry that an earlier bundle had in `entries`. |
| `rival-retired` | A rival that is retired evidence against the tip. Stored, or `retired`. Never a different answer. |
| `refusal-changes-nothing` | After any refused request, the bundle, the list of proposals, and each proposal are as they were. |

Witness:

| Case | Expect |
|---|---|
| `settle-approved` | An approved entry at the tip. A `Settled` that is a settlement record, and the tip moves. |
| `settle-twice` | The same entry again. The same time and the same receipt bytes. |
| `settle-second-entry` | Another approved entry at a settled sequence. `sequence-settled`, with the first entry's hash. No signature is made. |
| `settle-race` | Two different approved entries at one sequence, asked at once, many times. Exactly one receipt exists each time. |
| `settle-row-before-receipt` | The witness is stopped after the row is written and before it answers. On restart the same entry is settled with the row's time, and another entry at that sequence is refused. |
| `settle-resume-by-read` | Stopped the same way. On restart, with no further request to settle, the read route returns the `Settled` at that sequence, and its receipt is a settlement record. |
| `settle-resume-by-head` | Stopped the same way. On restart a head is over the entry of the row, and the read route returns that entry. |
| `settle-row-is-one-write` | The witness is stopped at every point of a settlement. On restart either no row exists and the tip is the parent, or the row exists and the tip, the state, and the record's tip are at it. |
| `settle-then-finding` | A row is written, and before any answer a rival that counts, with an exit receipt, is delivered. The record holds the finding. The read route and a repeated request to settle still return the row's `Settled`. A request to settle the next entry is refused, `group-conflict`. |
| `settle-open` | An entry that lacks an approval. `not-approved`, `rule-not-met`. |
| `settle-expired` | An approved entry whose `exp` has passed on the witness's clock. `expired`. |
| `settle-time-is-clock` | The receipt's time is the witness's clock, whatever the request carries. |
| `settle-parent-unknown` | An entry whose parent the witness lacks. `parent-unknown`. After the missing entries are delivered, it is settled. |
| `witness-not-serving` | Settle, for an entry after the founding one, head, a delivered entry, and the read route, for a group the witness does not serve. `unknown-group`, and nothing is stored for the group. |
| `own-receipt-unserved-group` | A founding entry of a group the witness does not serve, delivered with a receipt that verifies under the witness's key K. `unknown-group`, nothing is stored for the group, and K is in recovery. |
| `own-receipt-wrong-label` | A receipt that verifies under K over the transcript of §9, delivered with `by` `exit`. The request is refused, `not-settled`, and K is in recovery. |
| `own-receipt-parent-unknown` | A readable entry whose parent the witness lacks, with a receipt that verifies under K at the sequence its body names. `parent-unknown`, and K is in recovery. |
| `head-recovery-race` | A head request in group B has passed its gates when K enters recovery through group A. No head is signed, and the answer is `witness-recovering`. |
| `admission-served-group` | Admission of a group the witness already serves. Refused, and the register is unchanged. |
| `witness-admission` | The example of §9.2. A witness admitted with the whole log to 5 and the tip at 5, then delivered the second entry at sequence 1 made with the replaced keys. `ignored`, and the witness goes on serving. Admission with a bundle whose chain does not end at the tip given. Not admitted. |
| `witness-no-partial-chain` | No sequence of requests to the routes leaves a witness serving a group whose founding entry it did not settle and its operator did not admit. |
| `settle-unreadable` | An entry of a kind the witness does not implement, approved under `policy`. `unreadable`. |
| `settle-founding` | A founding entry that names the witness's key. Settled. One that names another key. `not-witness`. |
| `settle-after-replacement` | The chain has replaced the witness. An entry at the new tip. `not-witness`. An entry at an old sequence. `sequence-settled`. |
| `settle-after-exit-delivered` | An exit-settled replacement is delivered. Another approved entry at that sequence is then refused, `sequence-settled`. |
| `settle-under-finding` | A rival that counts, a witness-only replacement with an exit receipt beside an entry of the chain, is delivered. Settle and head are then refused, `group-conflict`. |
| `finding-with-own-receipt` | A rival that counts and whose receipt is under the witness's own key is delivered. `rival`, the record holds the conflict, and the key is in recovery. Settle and head answer `witness-recovering`. After the operator ends recovery they answer `group-conflict`. |
| `settle-clock-once` | The witness's clock passes an entry's `exp` between the expiry gate and the write. The row's time is the reading the gate used, and the receipt is a settlement record. |
| `head-tip` | A head over the tip, with the nonce given, that verifies under §10. |
| `head-no-nonce` | No nonce. The head carries 32 zero bytes. |
| `head-never-earlier` | No request yields a head over an entry before the tip. |
| `head-after-replacement` | The chain has replaced the witness. `not-witness`. |
| `entries-own-receipt-unknown` | A delivered entry with a receipt under the witness's key that the register lacks, extending the tip. The row is written, another entry there is refused, and the witness is in recovery: settle and head answer `witness-recovering` for every group of that key. |
| `recovery-founding` | Key K is in recovery because of group A. An otherwise valid founding entry for a new group B that names K is asked to be settled. `witness-recovering`, no row, and the witness does not serve B. |
| `recovery-race` | A settlement in group B under K has passed its gates and not yet written its row when K enters recovery through group A. The row is not written, and the answer is `witness-recovering`. |
| `own-receipt-on-known-entry` | The register holds a witness-only replacement E as settled by the exit key. E is delivered again with a valid receipt under the witness's key K. 200, `known`, the row for E is unchanged, and K is in recovery: settle and head under K answer `witness-recovering` in every group. |
| `own-receipt-other-time` | An entry the witness settled at time T is delivered with a receipt under K at another time. `known`, the row keeps T, and K is in recovery. |
| `own-receipt-malformed-container` | A `Settled` with one more outer key that this document does not name, carrying a receipt that verifies under K and that the register does not explain. `malformed`, no row is written, and K is not in recovery: settle and head under K answer as before. The same with a `keys` that is an empty array, and with a body that is not deterministic CBOR. |
| `own-receipt-well-formed` | The same `op` and receipt in a well-formed `Settled`. K is in recovery, whatever the answer to the delivery. The same in a well-formed `Settled` whose `op` fails step 1 of §14 and whose entry bytes can be read: `entry-rejected`, and K is in recovery. |
| `own-receipt-forged-well-formed` | A well-formed `Settled` whose receipt does not verify under any key the witness holds, with `by` `witness`. No recovery. |
| `admission-malformed-bundle` | Admission with a bundle that has an unknown key in one `Settled`, and that holds a receipt that verifies under K. Not admitted, nothing is written, and K is not in recovery. The same receipt in a bundle that passes `bundle-encoding` and `bundle-shape` and is not admitted for another reason: K is in recovery. |
| `own-receipt-claimed` | A delivered receipt that does not verify under K, on an entry of the chain and on a new entry. No recovery. |
| `own-receipt-on-refused-entry` | A delivered entry that fails its check, whose parent is in the chain, with a receipt that verifies under K. The request is refused, and K is in recovery. |
| `admission-own-receipt` | A group is admitted with a log that holds a receipt under the witness's key K. The witness had no register for the group, so the receipt is unexplained. The rows are written and K is in recovery. |
| `recovery-exit-only` | A witness in recovery is asked to settle the entry that replaces it. `witness-recovering`. The same entry with an exit receipt, delivered. `chain`. |
| `recovery-not-left-by-import` | In recovery, the visible receipt has been imported and an unpublished receipt at the next sequence is unaccounted for. No request makes the witness settle or sign a head. Only the operator's act ends recovery. |
| `recovery-still-reads` | In recovery, the read route and a repeated request to settle an entry with a row answer as before. |
| `entries-other-key-receipt` | A delivered exit-settled entry that extends the tip. `chain`, and the witness is not in recovery. |
| `entries-statuses` | A delivery that writes a row answers 201 `chain`. The same again answers 200 `known`. A rival that changes the record answers 201 `rival`. A rival that counts and changes nothing in the record answers 200 `rival`. Each `tip` is the witness's tip afterwards. |
| `entries-lower-finding` | Under a stored conflict at 4, a rival that counts at 2 is delivered. The record's conflict is at 2. |
| `entries-unreadable` | An established unreadable entry whose parent is the tip. Its receipt is by the witness's own key (§15 check 4). `rival`, no row is written, the tip does not move, the record holds the unsupported sequence, and the key is in recovery: settle and head answer `witness-recovering`, and `group-unsupported` once the operator has ended recovery. |
| `entries-rival-retired` | A delivered rival that is retired evidence. `ignored`, and the witness goes on serving. |
| `entry-by-sequence` | The settled entry at a sequence, as the register holds it. A sequence past the tip. `unknown-sequence`. |
| `custody-subset` | `held` is a subset of the keys asked about. A request with 2,050 keys. `malformed`. The route answers the same during recovery. |

Client:

| Case | Expect |
|---|---|
| `client-verifies` | A registrar that reports a tip its bundle does not support. The client acts on the verifier's verdict. |
| `client-nonce-head` | The client replaces the bundle's head with the witness's answer to its nonce and verifies with the nonce. |
| `client-head-past-chain` | The witness's head is three entries past the registrar's tip. The client reads each missing entry from the witness and delivers them in ascending order, then verifies with a new head and a new nonce. |
| `client-signs-own-digest` | A registrar serves a proposal whose `op` is not what its `entry` names. The client does not sign. |
| `client-tip-rollback` | A registrar serves a chain without the client's tip. The client keeps its record and delivers its entries. |
| `independence-under-report` | The operator reports no key, and the person holds none outside. `not-shown`. |
| `independence-own-key` | A sole owner with a managed key and a self-held key, `policy` `1 of owner`. `independent`, whatever the operator reports about the managed key. |
| `independence-on-word` | Two owners, `policy` `2 of owner`. The person holds a key outside on its own seat and has the other owner's word for a key on the other seat. `on-word`, and tooling does not show a pass. The other owner's word was mistaken and the operator reports that key. `dependent` if the seat has no other key, and the person is told of the contradiction. |
| `independence-held-is-kept` | The operator reports key K as held, and in a later answer omits it. K is still counted as held, and the result does not move toward `independent`. |
| `independence-dependent` | Two owners, `policy` `2 of owner`, and the operator reports every key of one. `dependent`. |
| `independence-held-wins` | A key the person lists as outside and the operator reports as held. It is not counted as outside. |
| `independence-exit` | `independent` with no `exit`, and with an exit key the operator holds. The exit line says so, and tooling does not say the group can leave. |

---

## 12. Out of scope

- Any rule of the group standard. This profile carries its payloads
  and adds none of its checks.
- The managed approval ceremony: how an operator that holds a member's
  key gets that member's consent to sign. Product behaviour of the
  operator.
- How a caller is authenticated, and an operator's limits.
- How a client finds a registrar for a group it has only an XID for.
- Partial fetch of a log, paging, and notification of new entries.
- A registrar that serves more than one chain of a group.
- Grant bodies. A holder carries a grant and presents it (§11). No
  service here stores one.
- A signed or attributable custody statement, and any proof that a key
  is outside an operator's hands.
- The anchor (§9.5), quorum exit, halt and recover, secrets, and
  private logs.
- A witness that settles under a mechanism other than `witness-v1`.
