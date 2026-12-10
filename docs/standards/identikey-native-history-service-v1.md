# IdentiKey native history service v1

**Status:** standard, transcribed from the accepted quf.7 design
(`identikey-core` `groups/identikey-core-quf.7/design-draft.md`, r5,
with the owner's decisions of 2026-12-09). Where this file and that
design differ, the design is right and this file has a defect.

**Scope.** This file is the wire between a wallet and a host
(sections 1 to 7), and the rules a publisher and a reader follow on
that wire (sections 8 to 10). It does not carry the wallet's own
storage rules: the conflict file and what it blocks, the signing gate,
the login-ready mark, the former-host list, and the wallet's commands.
Those are sections 7.4, 7.5, 7.6, 8.4, 8.5 and 9 of the design and
stay there. A client is not complete without them.

The host is `identikey-core`
`crates/identikey-server/src/native_history.rs`. The reader and the
publisher are not implemented at the time of writing, and the `reader`
vectors have not been run by any reader.

A native history host stores and returns the public signed history of
a native identity ([`identikey-native-identity-v2.md`](identikey-native-identity-v2.md)).
It is a copy of public signed bytes. A host signs nothing, states no
time, and never says that a head is current. A reader gets freshness
from agreement between declared hosts (section 9), and from nothing a
single host says.

The service adds no identity derivation, no signature domain, and no
record shape. It carries three existing byte forms, and on one route
the transcript and signature of
[`identikey-browser-approval-v1.md`](identikey-browser-approval-v1.md),
unchanged.

## 1. Encoding

Every body is canonical CBOR with content type `application/cbor`:
definite lengths, shortest integer forms, map keys sorted by their
encoded bytes, no tag, no float. A map has no key twice, also when the
two values are equal. A receiver decodes a body, checks that no map at
any depth repeats a key, encodes the value again, and refuses the body
when the bytes differ. Unknown map keys are refused. These rules apply
to the body and to every map inside it that this file defines. The
`record` bytes of a signed record are the verifier's to judge.

`{xid}` in a path is the 32-byte XID in base58btc.

A **signed record** is the signed record of native identity v2
section 6:

    signed = { "record": bstr, "sigs": [ * { "alg": tstr, "sig": bstr } ] }

Its **digest** is SHA-256 of the `record` bytes. Two signed records
are the same record when their `record` bytes are equal. `record` is
at most 65,536 bytes and `sigs` has at most 4 entries. Every `alg` is
`ed25519` with a 64-byte `sig` or `ml-dsa-87` with a 4,627-byte `sig`.

## 2. The bundle

    bundle = { "format": "identikey-native-history/1",
               "xid": bstr(32),
               "chain": [ + signed ],
               "other": [ * signed ],
               "head": bstr(32),
               ? "document": bstr }

- `chain` is the authority chain from sequence 1, in order.
- `other` is a handoff, if there is one, followed by records the
  verifier kept as evidence, in the order they were stored.
- `head` is the digest of the last `chain` record.
- `document` is the XID document whose SHA-256 the last `chain` record
  commits to. It is absent when the holder lacks those bytes. A
  document is at most 8,192 bytes.

A bundle is valid for a XID when `xid` is that XID, `head` is the
digest of the last chain record, and a new verifier state that
observes `chain` in order and then `other` in order answers `accepted`
for every chain record and `superseded`, `conflict`, or `retained` for
every `other` record. The status of that state (`active`,
`superseded`, `conflict`) is the status of the bundle. The same bytes
are the wallet's history file.

## 3. Declared hosts

A declared host is one URI in the `resolution_methods` of the document
the head commits to. It is a base. The service lives at
`{base}/native-history/v1`.

A URI is a valid declared host only when all of these hold:

- it is at most 255 bytes, and every byte is printable ASCII
  (`0x21` to `0x7e`);
- the scheme is `https`, in any letter case;
- there is no userinfo (`@` in the authority), no query (`?`), and no
  fragment (`#`);
- the path has no dot segment (`.` or `..`, also written with `%2e` in
  either case), no empty segment (`//`), and no backslash;
- the host is a DNS name: one or more labels separated by `.`, each
  label 1 to 63 bytes of ASCII letters, digits, and `-`, not starting
  or ending with `-`; at most 253 bytes; no trailing `.`;
- the host is not an IP literal, and its labels are not all digits;
- the host is not `localhost` and does not end in `.localhost`;
- a port, when present, is 1 to 5 ASCII digits and at most 65535. A
  `:` with nothing after it is not a port, and neither is a number
  written with more than 5 digits, whatever its value:
  `https://example.com:` and `https://example.com:000443` are refused.
  A check must read the port from the written text. A URL library that
  repairs either form is not the rule.

Two URIs are **compared** in this form: scheme `https`, the host in
lower case, the port as a number without leading zeros and left out
when it is 443, the path as written, and one trailing `/` dropped. A declared set has 2 to 5 entries, and no
two entries have the same host name.

A writer refuses to sign a document that breaks any rule. A reader
counts an entry that breaks a rule as a declared host that never
answers: it stays in the count of declared hosts and is never a vote.
So a document with one valid host can never reach two votes, and its
identity refuses every consequential read.

Two different host names are the only independence software can check.
Whether two hosts are run by different parties is a statement a person
makes.

## 4. Routes

| Route | Body | Answer |
|---|---|---|
| `GET {base}/native-history/v1` | none | 200 `{ "service": "identikey-native-history-service-v1", ? "base": tstr }` |
| `GET {base}/native-history/v1/{xid}` | none | 200 bundle, or 404 |
| `POST {base}/native-history/v1/{xid}/records` | `{ "entry": signed, ? "document": bstr }` | a result (section 5) |
| `PUT {base}/native-history/v1/{xid}` | a bundle with a `document` and an empty `other` | a result (section 5) |
| `POST {issuer}/native-history/v1/issuer-sync` | section 7 | `synced` or `not-synced` |

There is no other route. Nothing lists, counts, or searches XIDs, and
nothing takes part of a XID.

### 4.1 Service description

`base` is the host's own configured base, absent when none is set. A
wallet reads it before it signs a document that names the host, and
refuses when it is absent or differs from the URI the person gave. A
host with no base serves no XID.

### 4.2 Served

A host **serves** a XID when it holds, for that XID, document bytes
that a stored chain record commits to and whose `resolution_methods`
contain the host's own base (compared as in section 3). Once a host
serves a XID it keeps serving it, also after a later document stops
naming the host. A reader restored at an old head needs that. The fact
is bound to the base it was proved for: a host whose base is changed
does not serve, under the new base, a XID that named only the old one.

For a XID the host does not serve, GET and POST do no work that depends
on what the host holds for that XID, and their status and body are
those of a XID the host has never seen. "Not served" covers an unknown
XID, a XID in another authority mode, a native XID the host holds
records for and that never named it, and every XID on a host with no
base.

### 4.3 GET

200 with the bundle for a XID the host serves. Otherwise 404 with an
empty body, also for a path segment that is not a XID. 404 means *this
host does not serve this XID* and nothing else. It does not mean the
host holds nothing, and a publisher must not act as if it did.

The bundle holds every chain record, the handoff, all evidence, and
the document when the host holds the bytes the head commits to. The
record and signature bytes are the ones the host was given. The
response carries `Cache-Control: no-store`, and no `ETag`,
`Last-Modified`, or CORS header. A bundle is never cut short: over a
limit the host answers 429 or 503 with nothing.

### 4.4 POST one record

One signed record, and optionally the document that record commits to,
for a XID the host already serves. The record's own `xid` must be the
path XID.

A record whose digest the host already holds is `duplicate`, and no
signature is verified for it. A record at sequence 2 or more must be
at most one past the host's head, and its `prev` must be the digest of
the host's chain record before it; otherwise the answer is
`refused:not-linked`. The verifier's `unlinked` and
`rejected:pin-required` are answered `refused:not-linked` as well.

When the request carries a document, the host stores it only when,
after the record has been handled, the host's head record commits to
its SHA-256 and the bytes are a valid document for the XID. This runs
for a `duplicate` too, so a lost answer is repaired by sending the same
record and document again.

### 4.5 PUT, the seed

One request that makes a host start to serve a XID. It is the only way
records for a XID the host does not yet serve reach it through this
service. The host answers `refused:not-declared` unless all of these
hold, checked from the request alone, with no signature work and
nothing the host holds for the XID:

- every record's `xid` is the path XID, the sequences are 1 to n with
  no gap, `other` is empty, and `head` is the digest of the last
  record;
- SHA-256 of `document` is the document commitment of the last record,
  and the document is a valid document for the XID;
- the document's `resolution_methods` contain this host's own base.

Then the host verifies the chain on a new verifier state. A record
that is not `accepted` there is answered `rejected:<reason>`. Only
after that does the host read or write what it holds. It stores each
record of the bundle it lacks, in order. A record the verifier does
not answer `accepted` or `duplicate` for stops the seed and that
answer is the outcome: `conflict` or `retained` when the host held a
different record at that sequence, `refused:authority-mode-hosted` for
a XID in the hosted mode. The outcome is `seeded` when every record of
the bundle is in the host's chain afterward and the document is
`stored` or `held`.

A seed may be stored in part: records before the one that stopped it
stay. Such a XID is not served, and the same seed sent again finishes
the job. A seed does not need the newest head: a wallet seeds a former
host with the part of its chain that named that host, and the document
rule then applies to the bundle's last record. A seed for a XID the
host already serves stores whatever the host lacks.

**`duplicate` on PUT (an amendment to the design's table, accepted
2026-12-10).** The design gave PUT the outcomes `seeded`, `conflict`
and `retained` among the 200 answers. This standard adds `duplicate`
to them for one case: a seed record that the host already holds as
evidence, byte for byte. The verifier's answer for it is `duplicate`
and nothing is stored, so `conflict` or `retained` would claim a write
that did not happen. The outcome is `duplicate`, there is no `have`
that moved, and the host does not start to serve. The caller has
already proved a signed chain that names this host, so the answer is
given only after that proof (section 6).

A publisher that gets `duplicate` to a seed treats it as it treats
every answer other than `seeded` (8.1): the host is
`failed:duplicate` in this run, nothing more is sent to it, and the
seed is not sent again in this run, because the same seed gets the
same answer. It means the host holds another chain for the XID, keeps
the publisher's record beside it as evidence, and does not serve the
XID. The identity is not published while a declared host is in that
state.

## 5. Results

    result = { "outcome": tstr,
               ? "have": { "seq": uint, ? "digest": bstr(32) },
               ? "document": tstr }

`have` is the host's head after the call: a statement by the host,
with no signature, and not freshness. It is present only with status
200. `document` is `stored`, `held` (already there),
`document-head-moved`, or `refused:<reason>`. `document-head-moved`
means the record the document rule applies to (4.4, 4.5) does not
commit to these bytes: on a POST, the head is another record. The
reasons a host gives today are `too-large`, `not-committed` and
`not-a-document`; a client treats any `refused:` word as "not stored".

| Outcome | HTTP | Stored | Given for |
|---|---|---|---|
| `accepted`, `superseded`, `conflict`, `retained` | 200 | one record | a served XID. On PUT, `conflict` or `retained` is the outcome of a verified seed that a held record stopped |
| `duplicate` | 200 | nothing | a served XID on POST. On PUT, a verified seed whose record the host already holds as evidence (4.5); the host does not start to serve |
| `seeded` (PUT only) | 200 | the records the host lacked, the document | a bundle that proves the XID names this host |
| `refused:not-linked` | 409 | nothing | any XID. For a XID the host does not serve it is the only POST answer that is not decided from the request alone or from the load on the host |
| `refused:not-declared` (PUT only) | 409 | nothing | any XID, from the request alone |
| `rejected:malformed` from the parse stage | 422 | nothing | any XID, from the request alone: an unknown `alg`, a signature of the wrong length, a record the verifier's parser refuses |
| other `rejected:<verifier reason>` | 422 | nothing | a served XID on POST; from the request alone on PUT |
| `refused:authority-mode-hosted` | 409 | nothing | PUT, after the bundle verified |
| `refused:evidence-full` | 409 | nothing | a served XID at the host's evidence cap |
| `refused:xid-busy` | 429, `Retry-After` | nothing | a served XID, or PUT after the bundle verified |
| `refused:rate` | 429, `Retry-After` | nothing | the source; and, for a served XID, its evidence rate; and, on PUT after the bundle verified, the host's rate of new XIDs |
| `refused:busy`, `refused:host-full` | 503, `Retry-After` | nothing | the whole host |
| empty body | 400 | nothing | a body that breaks section 1 or is not the request's map, or a record whose `xid` is not the path XID |
| empty body | 413 | nothing | a body over the cap |

The verifier reasons are those of native identity v2. A client must
treat an outcome it does not know as a failure.

**Limits.** A host bounds requests by source address, by XID, and in
total. Every number is the host operator's and may differ between
hosts. None is a constant of this wire. The defaults of the reference
host: a POST body of 94,208 bytes; a seed or an issuer-sync of 16 MiB
and 1,024 records; 64 evidence records kept for one XID; 12 new
evidence records an hour for one XID. A chain over a host's seed cap
cannot be seeded or synced there at all. A client that gets 429 or
503 follows section 8's retry rule.

## 6. What a caller can learn

Stated as who can get an answer that depends on what the host holds
for a XID:

- GET and POST: anyone, and only for a XID the host serves. That XID's
  own signed document names the host, so the fact is already public.
- PUT: a caller who sends a verified chain whose last document names
  this host. Before that proof every PUT answer comes from the request
  bytes, the host's own base, and the load on the host. After it, the
  answers of section 5 that depend on the store (`seeded`, `conflict`,
  `retained`, `duplicate`, `have`, `refused:xid-busy`,
  `refused:authority-mode-hosted`) are given, also for a XID the host
  held and did not serve.
- `refused:authority-mode-hosted`: only after a seed's chain verified,
  so only for a genesis made with that XID's inception key.
- issuer-sync: section 7.

For GET, for POST, and for a PUT that has not passed that proof, a XID
the host does not serve gets no `duplicate`, no `have`, no
`refused:xid-busy`, and no read whose time depends on what is stored.

A host is not constant time. For a served XID, `refused:xid-busy`
shows that a request for it is in flight, and answer times grow with
the stored chain. PUT and issuer-sync spend time that depends on the
bytes the caller sent, until the proof has passed.

A host must not offer any other call that says whether it holds an
identity, except to an authenticated caller whose role permits it, and
by default only to the owner of that information.

## 7. Issuer-sync

This is how a wallet brings a provider up to date after the provider
answered `stale-state` to a browser approval. It exists only on a host
that also runs the browser approval routes. Elsewhere the path is 404.

The request carries `Authorization: Bearer <unpadded base64url of the
app secret>`, as the approval calls do. The body:

    { "tkt": bstr(16),
      "transcript": bstr,
      "sig": bstr,
      "chain": [ + signed ] }

- `tkt`: the ticket id of a browser approval in progress;
- `transcript`, `sig`: the approval the app has already signed and
  sent to `approve` for that ticket, byte for byte;
- `chain`: the wallet's whole chain, in order. No document and no
  `other`.

The provider does these in order. A failure of step 1 has a transport
answer. From step 2 on, every failure is the one answer `not-synced`.
Nothing before step 7 reads what the provider holds for the XID, so
for a caller who fails earlier the answer and the work do not depend
on whether the provider holds it.

1. Transport, decided from the request alone, before any ticket or
   identity is looked at: the body cap in bytes (413, empty body), the
   source's rate (429 `refused:rate`, `Retry-After`), the host's cap
   on requests in flight (503 `refused:busy`, `Retry-After`). A body
   that is not the request's map, and a missing or malformed bearer
   value, are `not-synced`.
2. Ticket. `tkt` names a ticket, SHA-256 of the bearer secret equals
   its stored hash (compared in constant time), the ticket and its
   request are both `attached`, and the provider's clock is at or
   before the request's `exp`.
3. Transcript. It decodes by the approval standard's codec, every
   field the provider fixed equals the stored request, and its `xid`
   is the ticket's XID.
4. Signature. It verifies under the key inside the transcript, by the
   approval standard's rule. One request may pass this step for each
   ticket. A second is `not-synced`. The ticket's one sync is spent
   here, also when a later step fails.
5. Shape of the chain, no signature work: at most the host's seed cap
   in records (the cap in bytes was step 1); every record's `xid` is
   the transcript's; the
   sequences are 1 to n; SHA-256 of the last record is the
   transcript's authority state; the last record lists the
   transcript's key, by exact `alg` and exact key bytes, as an
   operational entry that has the `auth` privilege and whose validity
   window (`not_before` ≤ now < `not_after`, each bound when present)
   contains the provider's clock.
6. Verify the chain on a new verifier state, outside any lock: every
   record `accepted`, the final status `active`, and the authority the
   last record. A host that cannot give the request a worker in time
   answers `not-synced`.
7. Read what the provider holds for the XID. Go on only when there is
   nothing, or an `active` chain that is a prefix of the sent chain or
   equal to it, with no pin that the sent chain does not satisfy. A
   longer chain, a different record at any sequence, a handoff, or
   evidence is `not-synced` and nothing is stored. A pin does not
   refuse by itself: an identity whose stored prefix is `active` under
   a pin that the sent chain satisfies is extended like any other.
8. Store each record the provider lacks, in order. All of them are
   stored or none is. A XID in another authority mode, a host at its
   limit of new XIDs, another request in flight for the XID, and a
   store failure are `not-synced`.
9. Answer `synced`.

An over-long chain is refused at step 5, after the ticket's one sync
was spent at step 4. A wallet whose chain is over a provider's cap in
records cannot sync there, and trying costs it that ticket's sync.

The provider changes no approval row: not the ticket, not the request,
not a mismatch or attempt counter. It stores no document, so it does
not start to serve the XID (4.2) and does not learn which hosts the
identity uses. The route never stores a record as evidence and never
makes a provider `conflict`.

From the moment the ticket is looked at there are two answers. 200
`{ "outcome": "synced" }`: the provider's head is now the chain's last
record. 409 `{ "outcome": "not-synced" }`: every other case, with the
same status, the same body, no reason, no `have` and no `Retry-After`,
also when the host ran out of workers after the ticket was spent. The
only other answers are those of step 1: 413, 429 `refused:rate`, and
503 `refused:busy`. They are decided before the ticket and the chain
are read, depend on the source and the load on the host, and never on
a ticket or a XID. A wallet retries them by the rule of 8.1; the
ticket's sync is not spent by them.

**What `not-synced` says about the store.** Storage is one database
transaction, and the provider does no work that can fail between that
transaction's commit and the answer `synced`. So `not-synced` means
nothing was stored, with one exception no database can remove: if the
connection to the database is lost while the commit is being
acknowledged, the provider cannot know whether the commit took effect.
It answers `not-synced`, and the records may be stored. A wallet
therefore treats `not-synced` as "not known to be synced", never as
proof that the provider holds nothing more than before. It loses
nothing by this: the next approval at that provider answers
`stale-state` or does not.

The signature reused here is the approval signature. This service adds
no signing domain and asks the key for nothing new.

A key the identity has since removed still passes step 5 with the
older chain. Its holder learns `synced` (the provider held nothing, or
a prefix) or `not-synced`, and on `synced` has brought the provider to
that older head. That is the provider's missing freshness read, not a
property this route adds.

## 8. Publisher

`publish` runs only after the record is durable in the wallet's own
history file. The bytes sent are the entries of that file as stored.

**The one rule.** A record is sent to a host to be stored *as chain*
only when it is a chain record of the publisher's own authority chain.
Every other record the publisher holds (an `other` entry of its
history, any record of an evidence set) is sent only to a host it has
just seen holding the sequence that record would occupy, so that the
verifier can only store it as evidence. A verifier answers `accepted`
to a rival that arrives at an empty sequence (vector `order`), so a
publisher that sent one would pick a winner.

**A publisher that knows of a fork extends no host to it.** Let F be
the lowest sequence at which the publisher holds evidence: the lowest
f of any evidence set it holds, and the lowest sequence of any `other`
entry of its own history. With none, F is unbounded. It sends chain
records only below F, and sends no seed while F is bounded.

### 8.1 The history

For each declared host of the held head's document:

1. GET the bundle.
   - 404: the host does not serve the XID. The publisher does not POST
     from genesis. It sends one seed: PUT of the local chain and the
     local document. `seeded` goes on to step 3. Anything else is
     `failed:<outcome>` for this host. When F is bounded no seed is
     sent: `failed:not-served`.
   - 200 with a valid bundle for this XID whose chain is a prefix of
     the local chain or equal to it: POST each local chain record the
     host lacks whose sequence is below F, in order, with the document
     on the head record when the host's document differs. Each answer
     must be `accepted` or `duplicate`. Any other answer stops this
     host: `failed:<outcome>`.
   - 200 with a chain that is longer than the local chain and has it
     as a prefix: nothing is sent. Go to step 3.
   - 200 with a chain that differs from the local chain at a sequence
     both have: nothing is sent. `failed:host-differs`.
   - anything else: `failed:<why>`.
2. The history's own `other` records are evidence the publisher
   holds. They are sent by the rule of 8.2 step 3 and no other.
3. GET the bundle again. The host is **done** only when every local
   chain record is in the bundle's chain at its sequence, every local
   `other` record is in the bundle's chain or `other`, each with the
   same `record` bytes and the same signature bytes, and the document
   bytes equal the local document. The host may hold more. Whole-bundle
   equality is not required.
4. The result is also **exact** when the bundle read back is `active`
   and its chain has the same length as the local chain. A host that
   is done and not exact holds something this wallet does not: a
   rival, a handoff, or a longer chain.

An answer that is not a result (a 500, a dropped connection, a
timeout) says nothing about what the host stored. A host can store a
record and then fail before it answers. The publisher counts such a
request neither as stored nor as not stored. It learns the truth from
the read-back of step 3, or by sending the same record again:
`duplicate` means it was stored, and a document sent with it is then
stored too. A receipt that says a host is `done`, and the mark, are
never written from an error. A receipt may record the failure.

A 429 or 503 is retried up to five times, waiting `Retry-After`, up to
60 seconds. A `Retry-After` over 60 seconds is not waited for, and
that request is not retried in this run. A host that is missing,
refuses, or reads back differently is `failed`. The history file does
not change either way.

Publish takes nothing from a host: it does not import a host's
evidence and writes no conflict file. A receipt states what was read
back and nothing else, and it is not freshness: it proves the hosts
hold what this wallet holds, and nothing about a newer record from
another copy of the wallet. The wallet counts an identity as published
only when every declared host is done and exact (design 7.4).

### 8.2 Evidence sets

For a set (section 10), f is the sequence of its first `other` record.
The **prefix** is the set's `chain` records 1 to f − 1. The **fork
records** are the set's `chain` record at f, when it has one, and
every record of its `other`. The publisher treats them alike.

After 8.1, for each declared host and each set in the order the wallet
holds them, using the bundle the host last returned:

1. The host must serve the XID (a 200 bundle that is valid). If not,
   the set is `not-held:not-served`.
2. The bundle's chain records 1 to f − 1 must equal the prefix, by
   `record` bytes. A shorter chain is `not-held:host-behind`. A
   different record is `not-held:host-differs`. Nothing is sent.
3. For each fork record the bundle does not already hold, in the
   order "the set's `chain` record at f, then `other`":
   - a record that is not a handoff is sent only when sequence f is
     occupied in the bundle: the bundle's chain has a record at f, or
     it ends at f − 1 and the bundle has a handoff. Otherwise it is
     not sent and the set is `not-held:host-behind`;
   - a handoff is sent when the bundle's chain reaches f − 1.

   A sequence also counts as occupied once this run has had a stored
   answer (`superseded`, `conflict`, `retained`) or `duplicate` for
   another record at it on this host. That is how a record after a
   handoff follows the handoff it was found with.

   The answers this can produce are `conflict`, `retained`,
   `superseded`, and `duplicate`. None makes a record part of a host's
   chain.
4. If a host answers `accepted` to a fork record, the publisher stops
   sending to that host, marks the set `not-held:host-accepted`, and
   reports that host by name as having taken a rival as its head.
5. After all sets, GET the bundle. A set is `held` at that host only
   when every record of the set, from `chain` and from `other`, is in
   the bundle's `chain` or `other` with the same `record` bytes and
   the same signature bytes. Otherwise it is `not-held` with the
   reason above, or with the last outcome for the first missing
   record.

The prefix is never sent by this step. A host that lacks part of it is
brought along the wallet's own chain by 8.1, as far as the record
before the fork, and not to the fork.

## 9. Reader

The declared set comes only from the document bytes that the held,
verified head commits to, passed through the rules of section 3. Never
from a result, a `have`, a host's suggestion, the hosts typed at setup,
a former host, a pinned issuer, or a file. The connection is TLS with
the platform's web roots to the exact declared host name, and no
redirect is followed. TLS answers one question: which declared host
replied. It is trusted for nothing about the content.

### 9.1 Reading the declared hosts

1. GET the bundle from every declared host at once. Connect timeout
   5 s, 20 s for each reply, reply cap 64 MiB.
2. A **reply** is a response that is a valid bundle (section 2) for
   the held XID. One reply for each declared host at most. Anything
   else is not a reply: a 404, a TLS failure, a response over the cap,
   a bundle that fails verification, a bundle for another XID.
3. **Evidence, before any counting.** Build the evidence sets of
   section 10 (shapes A to D) from the replies: from every reply's own
   `other`, and from every pair of replies whose chains differ. If
   there is at least one, the read ends with those sets. One reply is
   enough: evidence carries its own signatures.
4. Now every reply is `active`, and any two reply chains are equal or
   one is a prefix of the other. Each reply is a **vote**. Fewer than
   two votes: `unavailable`. The held chain is a checkpoint. It is not
   a vote.
5. Take the longest chain. Every vote is a prefix of it. A shorter
   vote is staleness and still counts.
6. If that head commits to a different document than the held one,
   take the bytes from a vote that carries them. No vote carries
   them: `document-missing`, and nothing is stored. When the bytes are
   a valid document and the declared set differs, repeat from step 1
   against the new set. At most four rounds. Each round needs its own
   two votes from that round's set and runs its own evidence scan.
7. The read returns the final chain, and the final document when it
   differs from the held one.

Evidence is returned at the round and the step where it is found. No
later step and no later round runs after it, so a missing document, a
silent host, or a failed later round cannot replace it.

### 9.2 After the read

On sets: the reader checks each by the rule of section 10. Every valid
set is kept. If none is valid the result is `freshness-invalid`. If at
least one is valid the result is `conflict`, or `superseded` when
every valid set ends in that status.

On a chain and document, in this order:

1. The returned chain and the held chain differ at a position both
   have: build shape E, check it, keep it, result `conflict`.
2. The returned chain is a strict prefix of the held chain:
   `unpublished-records`. The held head is never moved back.
3. Otherwise the result is `fresh`: the extension and the document
   are stored together.

These checks come after 9.1, so when the head the hosts agree on
commits to a new document and no vote carries it, the result is
`document-missing`, also when the held chain differs from the agreed
one.

## 10. Evidence sets

    set = { "chain": [ + signed ], "other": [ + signed ] }

`chain` is the supporting chain: the records from genesis that the
evidence stands on. `other` is what conflicts with it.

A set is valid when all of these hold on a new verifier state, with
nothing taken from the reader's held chain:

- every `chain` record, observed in order, is `accepted`;
- every `other` record, observed in order after them, is `conflict`,
  `retained`, or `superseded`. `duplicate` is not allowed: a set holds
  nothing twice;
- the final status is `conflict` or `superseded`;
- every record's `xid` is the held XID;
- `other` is not empty.

n is the length of a reply's chain.

| Shape | Source | `chain` | `other` |
|---|---|---|---|
| A | Replies X and Y (X from the host whose declared URI, in its compared form, sorts first as bytes; a document gives its hosts no order) first differ at position f | X's records 1 to f | Y's record f |
| B | Reply X, `other` entry e, `conflict` or `retained`, seq(e) ≤ n | X's records 1 to seq(e) | e |
| C | Reply X, `other` entry h, `superseded` | all of X's chain | h |
| D | Reply X, `other` entry e, `conflict` or `retained`, seq(e) = n + 1 | all of X's chain | h, then e |
| E | The agreed chain L and the held chain first differ at position f (9.2) | L's records 1 to f | the held record f |

An `other` entry that would be `duplicate` gives no set. Sets that are
byte-equal are kept once. In shape A with f = 1 the two records are
two genesis records for one XID, and `chain` is one record. A set
holds the records at the fork and nothing after them on the losing
side: a record further along cannot be verified by anyone.

Which of two fork records sits in `chain` says nothing about which is
right: a state with evidence has no authority.

## 11. Vectors

[`vectors/native-history-service-v1/native-history-service-v1.json`](vectors/native-history-service-v1/native-history-service-v1.json).
Byte strings are lower-case hex. All signatures are Ed25519, so the
file is reproducible from the seeds it names. It is generated by
`identikey-core`
`crates/identikey-server/src/native_history_vectors.rs`, which drives
the host's real routes, and the same test fails when the file is
missing or differs. Values that can be worked out by hand (canonical
bytes of fixed bodies, statuses, URI results) are also asserted there
against constants written by hand, so the file does not only mirror
the host.

| Key | Content |
|---|---|
| `identity`, `host` | the seeds, XID, documents, and the host's service description |
| `declared_uris` | single URIs with the reason for each refusal; sets |
| `bundles` | four bundles as the host served them, with their status |
| `publish` | POST bodies and whole answers, in order, one for each outcome a verifier produces |
| `not_served` | five POST bodies and the one answer they all get |
| `seeds` | PUT bodies and answers: each refusal, accepted, accepted again |
| `issuer_sync` | bodies and answers for the rules of section 7 |
| `order` | the verifier's answer for each order in which a host can receive a prefix, two rivals, and a handoff |
| `evidence_sets` | one valid set for each shape, and one refused set for each rule |
| `reader` | held bundle, each host's reply (and, where the agreed document changes the declared set, the replies of the new set under `then_the_new_set`), and the expected result. Written from sections 9 and 10 and run by the desktop client's tests |
