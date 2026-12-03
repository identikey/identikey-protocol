# IdentiKey Group Service v1

**Status:** Draft spec.
**Date:** 2026-12-02
**Profile of:** [`identikey-group-v1.md`](identikey-group-v1.md), called
"the group standard" here. A section sign with no document name (§9.2,
§14.1) is a section of the group standard. A section of this document
is written "section 6.3 here".
**Does not specify:** any rule a verifier applies, an approval
ceremony, how a caller is authenticated, the anchor, or quorum exit.
**Implemented by:** nothing yet. identikey-core is to host a registrar
and a witness, and `ikey group` is to be the client.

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

Placed    := { "tip": Tip,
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
is a member and has signed (§4.4). Nobody but a member can put an
entry after the founding one into a service.

The group standard does not fix which rule is reported when one step
breaks several (§14). So an entry that lacks signatures and also
breaks the lockout guard may be reported either way, and one whose
state digest is wrong is not found out until its signatures are
complete, because the digest is step 7. A registrar may therefore hold
an open proposal that can never be approved. That costs storage and
nothing else: the proposal lapses at its `exp`. A client does not take
"open" as a promise (section 8.3 here).

A **settled** entry is an approved entry with a settlement record
(§9), or an unreadable entry that passes the four checks of §15.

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
  whose parent is.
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
catches one that withholds what a client never saw. A client meeting a
group for the first time fetches from more than one place (§9.2).

A registrar does these things.

1. **It checks before it stores.** It stores a proposal only when the
   entry is open or approved against the state at its tip. It stores a
   settled entry only when the entry is settled against the state at
   its parent, and the parent is an entry of the served chain. It
   stores a founding entry only when the entry bytes hash to the XID
   in the path (§3). This is not trust. One invalid entry in a served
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
   does not stores every rival.
5. **It serves one chain.** A settled entry whose parent is not in the
   served chain is refused (`parent-unknown`). A client whose stored
   tip is on another chain is refused by its own verifier
   (`tip-rollback`), and section 8.6 here says what it does.
6. **It stops at an entry it cannot read.** A settled entry that the
   registrar cannot read and that passes the four checks of §15 is
   stored like any other, in the chain or as a rival. When it is the
   tip, the registrar cannot check anything after it. It refuses
   proposals and further entries for the group (`group-unsupported`)
   and goes on serving the log.
7. **Its limits are its operator's.** A registrar may refuse a request
   for a limit of its own (`limit`). A registrar that turns away a
   rival for a limit hides a finding from its readers, and its operator
   says so where it documents the limit.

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
- `rival` is every stored rival, ordered by sequence and then by entry
  hash. It is absent when there is none.
- `head` is optional. A registrar may attach a head it got from the
  witness (section 6.5 here). It attaches only a head that names its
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

The registrar decodes the entry and takes these steps in order.

1. **A founding entry** (`group.found`). Its entry bytes hash to the
   XID in the path, or the request is refused (`entry-rejected`,
   `xid-mismatch`). It is checked with no state before it (§8.1). When
   the registrar already holds the settled founding entry, it answers
   with that entry's view, status `settled`, and stores nothing.
2. **Any other entry.** The group has a tip, or the request is refused
   (`not-founded`, or `unknown-group`). The entry's one parent is the
   tip, or the request is refused (`parent-not-tip`, with the tip). A
   client that gets this fetches the log and builds the proposal again
   on the new tip.
3. **The check.** The entry is open or approved (section 3 here), or
   the request is refused: `entry-rejected` with the verifier's
   reason, or `unreadable` when the registrar does not implement the
   entry's kind or mechanism.
4. **Expiry.** An entry whose `exp` is earlier than the registrar's
   clock is refused (`expired`). A founding entry has no `exp`.
5. **Store or merge.** A new entry is stored. For an entry the
   registrar already holds as a proposal, the signatures are merged:
   the stored proposal gains each signature of the request whose key
   it does not yet have. A key that the stored proposal has with a
   different signature refuses the request (`key-signed`), and nothing
   is merged. The merged entry is checked again as in step 3.

So submitting the same proposal twice changes nothing and answers 200,
and two members who each submit the same entry with their own
signature end with one proposal that has both.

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

A registrar may forget a proposal that is settled, superseded, or
expired, and then answers `unknown-proposal`.

Note. A superseded or expired proposal that was approved is not
harmless. Its signatures stay valid, and the witness of that sequence
can still settle it if it is dishonest (§9.1, §9.3). Forgetting it at
the registrar removes nothing from the world.

Advice to tooling: before an owner approves an exit (§9.4), list the
proposals at the tip and show any that is approved.

Errors: `unknown-group`, `unknown-proposal`.

### 5.7 `POST R/groups/{xid}/proposals/{entry}/signatures`

Request: a `Signature`. Response: the `ProposalView` after the
signature is added, status 200.

This is the merge of section 5.5 here for one signature, without
sending the entry again. The registrar holds the proposal, its status
is `open` or `approved`, and:

- `sig` verifies under `key` over the entry's `sign_digest` (§4.2), or
  the request is refused (`entry-rejected`, `signature-invalid`);
- `key` is a candidate key of the entry (§4.4), or the request is
  refused (`entry-rejected`, `signature-unattributable`);
- the entry with the signature added is open or approved. A limit of
  §5.4 that the added signature breaks refuses the request
  (`entry-rejected`, with that reason).

A signature the proposal already has, by the same key with the same
bytes, changes nothing and answers 200. A different signature by a key
that has already signed is refused (`key-signed`).

A proposal that is `settled` answers 200 with its view and adds
nothing. One that is `superseded` or `expired` refuses the request
(`parent-not-tip` with the tip, or `expired`).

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

1. The registrar finds the entry's parent. A founding entry has none,
   and its entry bytes hash to the XID in the path. For any other
   entry the parent is an entry of the served chain, or the request is
   refused (`parent-unknown`, with the tip). A client delivers a run
   of entries in sequence order.
2. An entry the registrar already holds, in the chain or as a rival,
   answers 200 with `placed` `known`. The request's signatures and
   receipt are not merged: several receipts for one entry are one
   settlement record (§9), and which one a bundle carries does not
   change replay.
3. The entry is settled against the state at its parent (section 3
   here), or the request is refused. A failure of steps 1 to 7 is
   `entry-rejected` with the verifier's reason. An approved entry
   whose receipt is not a settlement record is `not-settled` with the
   pending cause (§17.1). An unreadable entry that fails a check of
   §15 is `entry-rejected` with that reason.
4. When the parent is the tip, the entry extends the chain: `placed`
   is `chain`. The proposals at the old tip that are not this entry
   become `superseded`.
5. Otherwise the entry is a rival: `placed` is `rival`, or the request
   is refused with `retired` under rule 4 of section 5.2 here.

A registrar judges a receipt as §9 says and compares its time with the
entry's `exp` only. It does not compare a receipt's time with its own
clock.

A delivery needs no caller authentication. The receipt is by an
admissible key or the entry is refused.

---

## 6. Witness

### 6.1 One party

A witness is one party for each key it holds, however many processes
serve it. Every rule below is on that party. Processes that share a
witness key share one register (section 6.2 here), and a write to it
is seen by all of them before any of them signs.

### 6.2 What a witness holds

- Its witness keys.
- For each group, the **register**: one row for a sequence, holding the
  sequence, the entry hash, the receipt's time, which key settled it
  (the witness's own or another admissible key), and the settled entry
  itself. A row is never changed and never removed for as long as the
  witness holds the key.
- The rows of a group, from sequence 0 with no gap, are the witness's
  **chain**. The last is its **tip**. The witness keeps the state at
  the tip.
- The stored record of §14 for the group, which the witness keeps as a
  verifier does. Its tip is the witness's tip.

The register holds the entry and not only its hash. A witness that
settled an entry nobody else kept is then able to give it back
(section 6.7 here). Without that, a group could be left with a
sequence that is settled and an entry nobody can show.

### 6.3 Rules

1. **One entry for a sequence.** A witness signs a receipt for at most
   one entry at a sequence of a group (§9). That holds while it is in
   office, after the group has replaced it, and across restarts,
   restores, and changes of software. It holds for a sequence where
   another admissible key settled the entry: once the witness has a
   row there, it signs nothing else at that sequence.
2. **The row comes first.** Before a receipt signature exists, the row
   for it is written durably: it survives a crash of the process and
   of the machine. Two requests to settle different entries at one
   sequence race for one row, and the store lets one of them write it.
   The other is refused. A witness never signs and then records.
3. **It validates before it signs.** A witness signs a receipt only
   for an entry that is approved against the state at its tip (section
   3 here), whose parent is the tip. It never settles an entry it
   cannot read.
4. **It is the witness in office.** The state at its tip names, as
   `policy.witness.key`, a key the witness holds. For a founding entry
   the entry itself names it. A witness signs a receipt and a head
   with that key and no other.
5. **Expiry against its own clock.** The receipt's `time` is the
   witness's clock when it writes the row. A witness does not settle
   an entry whose `exp` is earlier than that time. It never writes a
   time other than its clock's: not the time of the request, and not a
   time a caller gives.
6. **It does not choose.** A witness settles the first approved entry
   at its tip that it is asked to settle. It does not prefer one
   approved entry to another by what they say, or by who asks. An
   operator's limits (section 9 here) are not a choice between
   entries.
7. **It stops under a finding.** A witness that holds a conflict or an
   unsupported sequence for a group (§9.3, §15) signs no receipt and
   no head for that group. Under a finding nothing new is authorized,
   and a fresh head would tell a relying party otherwise.
8. **A head is over its tip.** A witness signs a head only over the
   last entry of its chain, never over an earlier one (§10). The
   head's `time` is its clock at signing.
9. **Its clock is kept right.** An operator keeps a witness's clock
   synchronized with real time. The bound of §10.2 assumes it.

What a witness does not do: judge whether an entry is wise, ask who
approved beyond checking the signatures, or hold an entry back for a
time. An honest witness that is asked to settle an approved entry at
its tip, within its operator's limits, settles it.

### 6.4 `POST W/groups/{xid}/settle`

Request: a `Proposal`. Response: a `Settled` whose `by` is `witness`,
status 200.

The witness takes these steps in order.

1. It decodes the entry (§14 step 1). A failure is `entry-rejected`
   with the verifier's reason.
2. **A stored finding.** Refused (`group-conflict` or
   `group-unsupported`, with the sequence).
3. **An entry the register already has.** When the register has a row
   with this entry hash and the witness's own receipt, the response is
   that row's `Settled`: the same time and the same receipt as before.
   Asking twice is harmless. When the row was settled by another key,
   the request is refused (`sequence-settled`, with the sequence and
   the entry hash), and the caller fetches the entry (section 6.7
   here).
4. **The parent.** A founding entry has none. For any other entry:
   - the parent is the witness's tip, or
   - the parent is an earlier entry of its chain. The register has
     another entry at the sequence after it, and the request is
     refused (`sequence-settled`, with the sequence and the entry hash
     the register holds), or
   - the parent is not in its chain. The request is refused
     (`parent-unknown`, with the witness's tip). The caller delivers
     the entries the witness lacks (section 6.6 here) and asks again.
5. **In office.** Rule 4 of section 6.3 here, or the request is
   refused (`not-witness`). For a founding entry a witness may also
   refuse a group its operator does not choose to serve
   (`unauthorized`).
6. **The check.** The entry is approved against the state at the tip.
   An open entry is refused (`not-approved`, with the reason). A
   refused entry is `entry-rejected` with the reason. An entry the
   witness cannot read is refused (`unreadable`).
7. **Expiry.** Rule 5 of section 6.3 here, or `expired`.
8. **The row.** The witness writes the row durably: the sequence, the
   entry hash, the time, its own key, and the entry as presented. A
   request that loses the race for the row starts again at step 3.
9. **The receipt.** The witness signs the receipt of §9 over the XID,
   the sequence, the entry hash, and the row's time. The entry is now
   the tip, and the witness's stored record and state follow.

From step 8 on the entry is settled as far as the witness is
concerned, whether or not the response reaches the caller. A crash
between steps 8 and 9 loses nothing: the receipt is signed from the
row when the entry is asked for again, and Ed25519 gives the same
bytes.

The receipt covers the entry hash and not the signatures. The
`Settled` the witness returns carries the signatures of the request
that wrote the row.

Anyone who holds an approved entry may ask. The entry is
self-authenticating: its signatures are the owners' decision that it
may be settled, and an approval cannot be withdrawn (§8.6). A member, a
registrar, and an operator acting for a member call this route the
same way. The response goes to the registrar by section 5.8 here.

### 6.5 `POST W/groups/{xid}/head`

Request: `{ ? "nonce": bstr }`. The nonce is 32 bytes. An absent nonce
is 32 zero bytes, which answers no challenge (§10). Response: the head
map of §13, status 200.

The witness signs the head of §10 over its tip, with its clock and the
nonce given, under rules 4, 7, and 8 of section 6.3 here. It signs a
new head for each request.

Errors: `unknown-group`. `not-witness` when the state at the witness's
tip does not name a key it holds. `group-conflict` and
`group-unsupported` under a stored finding.

A head can name an entry the caller's registrar does not have yet,
because the witness's tip moves when the row is written. Section 8.2
here says what a client does then.

### 6.6 `POST W/groups/{xid}/entries`

Request: a `Settled`. Response: a `Placed`.

This is how a witness learns of a settled entry it did not settle:
the entries of a group before the witness took office, and an entry
settled with an exit receipt (§9.4). It is also how a witness is shown
a rival.

The witness checks the entry as a registrar does (steps 1 to 3 of
section 5.8 here, against its own chain), and then:

- **It extends the tip.** The witness writes the row, with the key
  that settled it, and the entry is the tip. `placed` is `chain`.
- **It is beside an entry of the chain.** The witness judges it as a
  verifier judges a rival of a bundle built on its chain (§13, §9.2).
  A rival that is retired evidence is ignored: `placed` is `ignored`.
  A settled rival, or an established unreadable one, is a finding. The
  witness stores it in its record (§14.1): `placed` is `rival`. From
  then on rule 7 of section 6.3 here applies.
- **It is unreadable and extends the tip.** When it passes the four
  checks of §15 the witness writes the row and stores the unsupported
  sequence. It can check nothing after that entry and settles nothing
  more for the group.

A receipt under the witness's own key, on an entry the register does
not have, is handled the same way. If the entry extends the tip, the
witness writes the row and from then on treats the entry as one it
settled. If it is beside the chain and counts, it is a conflict. Either
the witness lost a row or its key is in other hands. Advice to
operators: raise an alarm on both.

A witness that is new to a group is given the chain from sequence 0
by this route before its first settlement. It is then in the position
of any verifier on first contact (§9.2). Advice to operators: take a
group's log from a source its owners name.

### 6.7 `GET W/groups/{xid}/entries/{seq}`

Returns the `Settled` of the register's row at that sequence.

A caller uses it when the witness has settled an entry that the
caller's registrar lacks: after `sequence-settled`, or when a head
names a sequence past the registrar's tip. The caller delivers what it
gets to the registrar (section 5.8 here).

Errors: `unknown-group`. `unknown-sequence`, with the witness's tip,
when the register has no row there.

### 6.8 When a witness is replaced

A witness **has verified its replacement** when the state at its tip
names a witness key it does not hold.

- It settles nothing at a later sequence. It is not the witness there
  (`not-witness`).
- It signs no head for the group. A head by a replaced key authorizes
  nothing for a verifier that has verified the replacement, and for a
  verifier that has not, it hides what came after (§9.1).
- It keeps the register. Rule 1 of section 6.3 here holds for as long
  as it has the key: a request to settle another entry at an old
  sequence is refused (`sequence-settled`).
- Advice to operators: destroy the key once no group's state at the
  witness's tip names it (§9.2). A destroyed key needs no register.

A witness that is replaced through the exit path takes no part in its
own replacement and may not know of it (§9.2). Until it is shown the
exit entry it may settle another approved entry at that sequence in
good faith, and sign heads over the old prefix. A client that delivers
an exit-settled entry to a registrar also delivers it to the outgoing
witness (section 6.6 here), and to the incoming one with the chain
before it.

### 6.9 Losing the register

A witness that has lost rows cannot keep rule 1 of section 6.3 here by
remembering. An operator does not start a witness from a store that
may be older than its last receipt.

- A witness rebuilt from a group's published log writes a row for
  every entry of that log (section 6.6 here), and its own receipts
  among them become its rows again.
- That recovers only what was published. A receipt the witness signed
  and nobody delivered is not in any log. A witness that cannot rule
  that out settles nothing more for the group. Its operator tells the
  group's owners, and the group replaces the witness, through the exit
  path if it must (§9.4).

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
| `unknown-group` | 404 | The server holds nothing for the XID. | |
| `not-founded` | 404 | The registrar holds a founding proposal and no settled founding entry. | |
| `unknown-proposal` | 404 | The registrar holds no proposal with that entry hash. | |
| `unknown-sequence` | 404 | The witness's register has no row at that sequence. | `tip` |
| `parent-not-tip` | 409 | The entry's parent is not the registrar's tip. Build the proposal again on the tip. | `tip` |
| `parent-unknown` | 409 | The entry's parent is not in the server's chain. Deliver the entries it lacks, in order. | `tip`, absent when the server has no chain |
| `sequence-settled` | 409 | The witness's register has an entry at that sequence, and will sign for no other. | `seq`, `entry` |
| `key-signed` | 409 | The proposal already has a different signature by that key. | |
| `not-witness` | 409 | The state at the witness's tip, or the founding entry, names no key this witness holds. | |
| `group-conflict` | 409 | The server holds a conflict for the group (§9.3). | `seq` |
| `group-unsupported` | 409 | The server holds an unsupported sequence for the group (§15). | `seq` |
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

A refusal changes nothing on the server, with one exception that is
not an error: a delivered rival that makes a finding is stored and
answers 200 (section 6.6 here).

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
| Deliver a settled entry | 200, `known`. | For one entry: stored once. For two entries with one parent: the first extends the chain and the second is a rival. |
| Ask for a head | A new head each time. | |

### 8.2 Reading a group

1. Fetch the bundle (section 5.4 here) and give it to the verifier
   with the stored record, as §14 says. Keep the record the verifier
   returns. Keep the bundle a tip came from (§14.1).
2. For an action that needs a current head (§10), ask the witness for
   a head with a fresh random nonce (section 6.5 here), put that head
   in the bundle in place of any the registrar attached, and verify
   with the nonce. A bundle is one dCBOR map, and replacing its `head`
   member is not tampering: the head is signed, and the bundle as a
   whole is not.
3. When the verifier rejects the head as `head-past-chain`, the
   witness has settled an entry the registrar does not serve yet.
   Fetch the bundle again. If the registrar still lacks the entry,
   fetch it from the witness by its sequence (section 6.7 here),
   deliver it to the registrar (section 5.8 here), and start again.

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
it (section 6.4 here). The client checks that the `Settled` it gets
back is a settlement record for that entry (§9), and delivers it to
the registrar (section 5.8 here). A registrar may do both steps itself
for a proposal that becomes approved.

When the witness answers `sequence-settled`, another entry holds that
sequence. The client fetches it (section 6.7 here), delivers it to
the registrar if the registrar lacks it, and reads the group again.

### 8.5 Founding

A founding entry is signed by every key of its roster (§8.1). The
signatures are collected as a founding proposal, under the group's
XID, by sections 5.5 and 5.7 here, or outside any registrar. The entry
is then settled by the witness it names (section 6.4 here) and
delivered (section 5.8 here). The group exists at a registrar from
that delivery.

Tooling runs the independence test of section 10.4 here on the founding
roster and policy before the founders sign.

### 8.6 Leaving a witness, and a registrar that is behind

**Exit.** The owners approve a witness-only replacement as any other
proposal. The holder of the exit key signs the exit receipt of §9.4
itself, with its own clock as the time, and no later than the entry's
`exp`. No service takes part in that signature. The client delivers
the `Settled`, whose `by` is `exit`, to the registrar, to the outgoing
witness, and to the incoming witness after the chain before it
(sections 5.8 and 6.6 here).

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

So an unauthenticated caller can do nothing to a group that a member
could not have had done by handing the same bytes to anyone. The
exposure that is left is load: storage at a registrar, and signing and
storage at a witness. Three things bound it without authentication.
Putting an entry after the founding one into a service takes a
member's key (section 3 here). A rival takes keys that met a rule of
the group and a key that could settle at that sequence. A founding
entry takes nothing but its own keys, so founding is where an operator
most needs a limit.

An operator may require a caller to authenticate on any route, limit
rates and sizes, and choose which groups it serves. This document does
not say how. A server that refuses for such a rule answers
`unauthorized` or `limit`. An operator's rule never changes what a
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
group look dependent when it is not. That is a false alarm. It can
never make a group look independent, because nothing in an answer
does.

What shows that a key is outside the operator's hands is knowledge of
where the key is.

- **A member knows its own keys.** A key that a member made in a store
  the operator cannot use, and never gave to the operator, is outside.
  Only that member knows it.
- **A member's word to another.** One member may tell another that a
  key of its seat is held that way. That is a person's word. A
  signature by the key does not prove it, because an operator that
  held the key could make that signature. Tooling that lets a person
  rely on another's word says whose word it is.
- Nothing else. A key is not outside because it is new, because it
  was added by the route of section 5.7 here, or because a registrar
  says so.

### 10.4 The independence test

The question is: can the group's `policy` rule be met using only keys
that the witness's operator does not hold? If it cannot, the group
cannot leave that witness without the operator, whatever its exit key
(§9.4).

The test is run by a client for the person using it, on a state: the
founding roster and policy before founding, the state at the tip
afterwards, and the resulting state of a proposal that changes the
roster, the `policy` rule, or the witness. Its inputs are:

- the state: its roster and its `policy` rule;
- `H`, the keys taken as held by the operator: the `held` of section
  10.2 here from the witness the state names, and any key the person
  knows the operator holds;
- `O`, the keys taken as outside: the person's own keys that meet the
  first point of section 10.3 here, and keys taken on another member's
  word. A key in `H` is not in `O`.

Every other key is unknown.

Let `n` be the number of members the `policy` rule needs in that state
(§8). Among the members who hold the rule's role:

- a member is **outside** when at least one of its keys is in `O`;
- a member is **inside** when every one of its keys is in `H`;
- otherwise it is **unknown**.

The result is one of three.

| Result | When | Meaning |
|---|---|---|
| `independent` | at least `n` members are outside | The rule can be met with keys the operator does not hold, as far as this person knows. |
| `dependent` | fewer than `n` members are outside or unknown | The rule cannot be met without the operator. The operator's own statement shows it. |
| `not-shown` | otherwise | Nobody has shown this person enough keys that are outside. |

The test fails safe. An operator that reports fewer keys than it holds
moves members from inside to unknown. That can turn `dependent` into
`not-shown`. It cannot produce `independent`, which is reached only
through `O`. When the witness cannot be asked, `H` is what the person
knows, and the result is `independent` or `not-shown` on the same
terms.

The result is per person. Two members of one group can get different
results, because each knows its own keys. A group of several owners is
shown independent to one of them only when that owner has the word of
enough others, or when the rule needs one member and the owner is it.

The exit key is reported beside the result, because a rule that can
be met is not enough to leave: the entry also needs an exit receipt
(§9.4).

| Exit | When |
|---|---|
| `none` | The policy has no `exit`. The group depends on its witness to leave its witness. |
| `held` | The exit key is in `H`. |
| `outside` | The exit key is in `O`. |
| `unknown` | otherwise |

A group can leave its witness without the operator, as far as a person
can know, when the result is `independent` and the exit is `outside`.

Requirements on tooling:

- It runs the test at founding, before the founders sign, and before
  a person approves a proposal that changes the roster, the `policy`
  rule, the witness, or the exit key. It shows the result and the exit
  line.
- It treats `not-shown` as it treats `dependent` wherever it warns or
  asks for confirmation. It never shows `not-shown` as a pass.
- It does not put a key in `O` on an operator's statement, a
  registrar's statement, or the key's own signature.
- It says, for `independent`, which seats were counted on the person's
  own keys and which on another's word.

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
| `proposal-merge` | One entry submitted by two members, each with its own signature. One proposal with both. |
| `proposal-two-at-sequence` | Two entries with one parent. Both stored and both listed. |
| `proposal-expired` | An entry whose `exp` has passed. `expired`. |
| `proposal-unreadable` | An entry of a kind the registrar does not implement. `unreadable`. |
| `founding-proposal` | A founding entry signed by one of three keys. Stored under its XID, `open`, and the log route answers `not-founded`. |
| `founding-wrong-xid` | A founding entry under another XID. `entry-rejected`, `xid-mismatch`. |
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
| `entry-unreadable-established` | An established unreadable entry at the tip. Stored and served. A later proposal is refused, `group-unsupported`. |
| `chain-grows-only` | After any sequence of requests, every bundle served has every entry that an earlier bundle had in `entries`. |
| `rival-retired` | A rival that is retired evidence against the tip. Stored, or `retired`. Never a different answer. |

Witness:

| Case | Expect |
|---|---|
| `settle-approved` | An approved entry at the tip. A `Settled` that is a settlement record, and the tip moves. |
| `settle-twice` | The same entry again. The same time and the same receipt bytes. |
| `settle-second-entry` | Another approved entry at a settled sequence. `sequence-settled`, with the first entry's hash. No signature is made. |
| `settle-race` | Two different approved entries at one sequence, asked at once, many times. Exactly one receipt exists each time. |
| `settle-row-before-receipt` | The witness is stopped after the row is written and before it answers. On restart the same entry is settled with the row's time, and another entry at that sequence is refused. |
| `settle-open` | An entry that lacks an approval. `not-approved`, `rule-not-met`. |
| `settle-expired` | An approved entry whose `exp` has passed on the witness's clock. `expired`. |
| `settle-time-is-clock` | The receipt's time is the witness's clock, whatever the request carries. |
| `settle-parent-unknown` | An entry whose parent the witness lacks. `parent-unknown`. After the missing entries are delivered, it is settled. |
| `settle-unreadable` | An entry of a kind the witness does not implement, approved under `policy`. `unreadable`. |
| `settle-founding` | A founding entry that names the witness's key. Settled. One that names another key. `not-witness`. |
| `settle-after-replacement` | The chain has replaced the witness. An entry at the new tip. `not-witness`. An entry at an old sequence. `sequence-settled`. |
| `settle-after-exit-delivered` | An exit-settled replacement is delivered. Another approved entry at that sequence is then refused, `sequence-settled`. |
| `settle-under-finding` | A rival that counts is delivered. Settle and head are then refused, `group-conflict`. |
| `head-tip` | A head over the tip, with the nonce given, that verifies under §10. |
| `head-no-nonce` | No nonce. The head carries 32 zero bytes. |
| `head-never-earlier` | No request yields a head over an entry before the tip. |
| `head-after-replacement` | The chain has replaced the witness. `not-witness`. |
| `entries-own-receipt-unknown` | A delivered entry with a receipt under the witness's key that the register lacks, extending the tip. The row is written, and another entry there is refused. |
| `entries-rival-retired` | A delivered rival that is retired evidence. `ignored`, and the witness goes on serving. |
| `entry-by-sequence` | The settled entry at a sequence, as the register holds it. A sequence past the tip. `unknown-sequence`. |
| `custody-subset` | `held` is a subset of the keys asked about. |

Client:

| Case | Expect |
|---|---|
| `client-verifies` | A registrar that reports a tip its bundle does not support. The client acts on the verifier's verdict. |
| `client-nonce-head` | The client replaces the bundle's head with the witness's answer to its nonce and verifies with the nonce. |
| `client-head-past-chain` | The witness's head is past the registrar's tip. The client fetches the entry from the witness and delivers it. |
| `client-signs-own-digest` | A registrar serves a proposal whose `op` is not what its `entry` names. The client does not sign. |
| `client-tip-rollback` | A registrar serves a chain without the client's tip. The client keeps its record and delivers its entries. |
| `independence-under-report` | The operator reports no key, and the person holds none outside. `not-shown`. |
| `independence-own-key` | A sole owner with a managed key and a self-held key, `policy` `1 of owner`. `independent`, whatever the operator reports about the managed key. |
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
