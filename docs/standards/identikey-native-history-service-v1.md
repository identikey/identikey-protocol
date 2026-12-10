# IdentiKey native history service v1

**Status:** standard, transcribed from the accepted quf.7 design
(`identikey-core` change `add-native-history-resolution`, design r5,
sections 3 to 8). The host is `identikey-core`
`crates/identikey-server/src/native_history.rs`. The reader and the
publisher (sections 8 to 10) are specified here and are not yet
implemented; their vectors were written from the rules and no reader
has run them.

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
encoded bytes, no duplicate key, no tag, no float. A receiver decodes a
body, encodes the value again, and refuses the body when the bytes
differ. Unknown map keys are refused.

`{xid}` in a path is the 32-byte XID in base58btc.

A **signed record** is the signed record of native identity v2
section 6:

    signed = { "record": bstr, "sigs": [ * { "alg": tstr, "sig": bstr } ] }

Its **digest** is SHA-256 of the `record` bytes. Two signed records
are the same record when their `record` bytes are equal.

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

- the scheme is `https`;
- the host is a DNS name: no IP literal and not `localhost`;
- it has no userinfo, no query, no fragment, and no dot segment;
- it is at most 255 bytes.

Two URIs are compared with the host in lower case and one trailing `/`
ignored. A declared set has 2 to 5 entries, and no two entries have the
same host name.

A writer refuses to sign a document that breaks any rule. A reader
counts an entry that breaks a rule as a declared host that never
answers: it stays in the count of declared hosts and is never a vote.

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
contain the host's own base. Once a host serves a XID it keeps serving
it, also after a later document stops naming the host. A reader
restored at an old head needs that.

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
host holds nothing.

The response carries `Cache-Control: no-store`, and no `ETag`,
`Last-Modified`, or CORS header. The record and signature bytes are
the ones the host was given.

### 4.4 POST one record

One signed record, and optionally the document that record commits to,
for a XID the host already serves. The record's own `xid` must be the
path XID.

### 4.5 PUT, the seed

One request that makes a host start to serve a XID. It is the only way
records for a XID the host does not yet serve reach it through this
service. The host answers `refused:not-declared` unless all of these
hold, checked from the request alone:

- every record's `xid` is the path XID, the sequences are 1 to n with
  no gap, `other` is empty, and `head` is the digest of the last
  record;
- SHA-256 of `document` is the document commitment of the last record,
  and the document is a valid document for the XID;
- the document's `resolution_methods` contain this host's own base.

Then the host verifies the chain on a new verifier state. A record
that is not `accepted` there is answered `rejected:<reason>`. Only
after that does the host read or write what it holds. The outcome is
`seeded` when every record of the bundle is in the host's chain
afterward and the document is stored.

A seed does not need the newest head. A seed for a XID the host
already serves stores whatever the host lacks, so a lost answer is
repaired by sending the same bytes again. When a record of the seed is
one the host already holds as evidence, the outcome is `duplicate` and
the host does not start to serve.

## 5. Results

    result = { "outcome": tstr,
               ? "have": { "seq": uint, ? "digest": bstr(32) },
               ? "document": tstr }

`have` is the host's head after the call: a statement by the host,
with no signature, and not freshness. It is present only with status
200. `document` is `stored`, `held` (already there),
`document-head-moved` (the bytes are for a record that is not the
head), or `refused:too-large`, `refused:not-committed`,
`refused:not-a-document`.

| Outcome | HTTP | Stored | Given for |
|---|---|---|---|
| `accepted`, `superseded`, `conflict`, `retained` | 200 | one record | a served XID. On PUT, `conflict` or `retained` is the outcome of a verified seed that a held record stopped |
| `duplicate` | 200 | nothing | a served XID; PUT as in 4.5 |
| `seeded` (PUT only) | 200 | the records the host lacked, the document | a bundle that proves the XID names this host |
| `refused:not-linked` | 409 | nothing | any XID. It is the one POST answer for a XID the host does not serve |
| `refused:not-declared` (PUT only) | 409 | nothing | any XID, from the request alone |
| `rejected:malformed` | 422 | nothing | any XID, from the request alone: an unknown `alg`, a signature of the wrong length, a record that does not parse |
| other `rejected:<verifier reason>` | 422 | nothing | a served XID on POST; from the request alone on PUT |
| `refused:authority-mode-hosted` | 409 | nothing | PUT, after the bundle verified |
| `refused:evidence-full` | 409 | nothing | a served XID that already holds 64 evidence records |
| `refused:xid-busy` | 429, `Retry-After` | nothing | a served XID, or PUT after the bundle verified |
| `refused:rate` | 429, `Retry-After` | nothing | the source; and, for a served XID, its evidence rate |
| `refused:busy`, `refused:host-full` | 503, `Retry-After` | nothing | the whole host |
| empty body | 400 | nothing | a body that is not canonical CBOR, or a record whose `xid` is not the path XID |
| empty body | 413 | nothing | a body over the cap |

The verifier reasons are those of native identity v2. A client must
treat an outcome it does not know as a failure.

A host bounds requests by source, by XID, and in total. The bounds are
the host's own and are not part of this wire, except: a POST body is
at most 94,208 bytes, a seed is at most 16 MiB and 1,024 records, and a
host keeps at most 64 evidence records for one XID. A client that gets
429 or 503 waits for `Retry-After` seconds.

## 6. What a caller can learn

- GET and POST: anyone, and only for a XID the host serves. That XID's
  own signed document names the host, so the fact is already public.
- PUT: a caller who sends a verified chain whose last document names
  this host. Before that proof every answer is computed from the
  request bytes, the host's own base, and the load on the host.
- `refused:authority-mode-hosted`: only after a seed's chain verified,
  so only for a genesis made with that XID's inception key.
- issuer-sync: section 7.

For a XID a host does not serve there is no `duplicate`, no `have`, no
`refused:xid-busy`, and no read whose time depends on what is stored.

A host is not constant time. For a served XID, `refused:xid-busy`
shows that a request for it is in flight, and answer times grow with
the stored chain.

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
- `transcript`, `sig`: the approval the app has already signed for
  that ticket, byte for byte;
- `chain`: the wallet's whole chain, in order.

The provider stores the chain only when all of these hold:

1. the secret is the ticket's, the request is attached and not
   finished, and no sync has been taken for this ticket;
2. the transcript is the one the provider issued for the ticket, and
   the signature verifies under the key inside the transcript;
3. the chain's records carry the transcript's XID, with sequences 1 to
   n and no gap;
4. the transcript's authority state is the digest of the chain's last
   record, and that record lists the transcript's key as an
   operational `auth` key;
5. the chain verifies on a new verifier state, every record
   `accepted`;
6. what the provider already holds for the XID is a prefix of the
   chain or equal to it.

There are two answers. 200 `{ "outcome": "synced" }`: the provider's
head is now the chain's last record. 409 `{ "outcome": "not-synced" }`:
every other case, with no reason and no `have`, also for a body that
does not parse and a missing or wrong bearer value. The only others
are 413, 429 `refused:rate`, and 503 `refused:busy`, which depend on
the source and the host and never on the XID.

A provider that received a history this way does not serve it
(4.2). The route adds no signing domain and asks the key for nothing
new.

A key the identity has since removed still passes rule 4 with the
older chain. Its holder learns `synced` or `not-synced` and can bring
an empty provider to that older head. That is the provider's missing
freshness read, not a property this route adds.

## 8. Publisher

A record is sent to a host to be stored *as chain* only when it is a
chain record of the publisher's own authority chain. Every other
record the publisher holds is sent only to a host it has just seen
holding the sequence that record would occupy, so that the verifier
can only store it as evidence. A verifier answers `accepted` to a
rival that arrives at an empty sequence (vector `order`), so a
publisher that sent one would pick a winner.

Let F be the lowest sequence at which the publisher holds evidence,
unbounded when it holds none. For each declared host:

1. GET the bundle.
   - 404: send one seed, when F is unbounded. A publisher does not
     POST from genesis.
   - a valid bundle whose chain is a prefix of the local chain or
     equal to it: POST each local chain record the host lacks whose
     sequence is below F, in order, with the document on the head
     record when the host's document differs. Each answer must be
     `accepted` or `duplicate`.
   - a chain that is longer and has the local chain as a prefix: send
     nothing.
   - a chain that differs at a sequence both have: send nothing.
2. Evidence. For each evidence set (section 10), f is the sequence of
   its first `other` record and its fork records are its `chain`
   record at f, when it has one, and every `other` record. The host's
   chain records 1 to f − 1 must equal the set's. A fork record that
   is not a handoff is sent only when sequence f is occupied at the
   host. A handoff is sent when the host's chain reaches f − 1. The
   answers are `conflict`, `retained`, `superseded`, or `duplicate`.
   A host that answers `accepted` to a fork record has taken a rival
   as its head: the publisher stops and reports that host.
3. GET the bundle again. A host holds what was published only when the
   bundle read back contains it, byte for byte.

## 9. Reader

The declared set comes only from the document bytes that the held,
verified head commits to. Never from a result, a `have`, a host's
suggestion, or a file. The connection is TLS with the platform's web
roots to the exact declared host name, and no redirect is followed.
TLS answers one question: which declared host replied.

1. GET the bundle from every declared host.
2. A **reply** is a response that is a valid bundle (section 2) for
   the held XID. Anything else is not a reply: a 404, a TLS failure, a
   response over the reader's cap, a bundle that fails verification, a
   bundle for another XID.
3. **Evidence, before any counting.** Build the evidence sets of
   section 10 from the replies. If there is one, the result is
   `conflict` (or `superseded` when every valid set ends in that
   status). One reply is enough: evidence carries its own signatures.
4. Now every reply is `active`, and any two reply chains are equal or
   one is a prefix of the other. Each reply is a **vote**. Fewer than
   two votes: `unavailable`. The held chain is never a vote.
5. Take the longest chain. A shorter vote is staleness and still
   counts.
6. If that chain differs from the held chain at a sequence both have:
   evidence shape E, result `conflict`. If it is a strict prefix of
   the held chain: `unpublished-records`, and the held head is not
   moved back.
7. If the head commits to a different document than the held one, take
   the bytes from a vote that carries them. No vote carries them:
   `document-missing`, and nothing is stored. When the new document
   declares a different set, repeat from step 1 against that set. At
   most four rounds. Each round needs its own two votes and runs its
   own evidence scan.
8. The result is `fresh` with the final chain and document.

Evidence wins at the round and step where it is found. A missing
document, a silent host, or a failed later round does not replace it.

## 10. Evidence sets

    set = { "chain": [ + signed ], "other": [ + signed ] }

A set is valid when all of these hold on a new verifier state, with
nothing taken from the reader's held chain:

- every `chain` record, observed in order, is `accepted`;
- every `other` record, observed in order after them, is `conflict`,
  `retained`, or `superseded`;
- the final status is `conflict` or `superseded`;
- every record's `xid` is the held XID;
- `other` is not empty.

n is the length of a reply's chain.

| Shape | Source | `chain` | `other` |
|---|---|---|---|
| A | Replies X and Y (X from the host named earlier in the document) first differ at position f | X's records 1 to f | Y's record f |
| B | Reply X, `other` entry e, `conflict` or `retained`, seq(e) ≤ n | X's records 1 to seq(e) | e |
| C | Reply X, `other` entry h, `superseded` | all of X's chain | h |
| D | Reply X, `other` entry e, `conflict` or `retained`, seq(e) = n + 1 | all of X's chain | h, then e |
| E | The agreed chain L and the held chain first differ at position f | L's records 1 to f | the held record f |

Sets that are byte-equal are kept once. Which of two fork records sits
in `chain` says nothing about which is right: a state with evidence
has no authority.

## 11. Vectors

[`vectors/native-history-service-v1/native-history-service-v1.json`](vectors/native-history-service-v1/native-history-service-v1.json).
Byte strings are lower-case hex. All signatures are Ed25519, so the
file is reproducible from the seeds it names. It is generated and
checked by `identikey-core`
`crates/identikey-server/src/native_history_vectors.rs`, which drives
the host's real routes.

| Key | Content |
|---|---|
| `identity`, `host` | the seeds, XID, documents, and the host's service description |
| `declared_uris` | single URIs with the reason for each refusal; sets |
| `bundles` | four bundles as the host served them, with their status |
| `publish` | POST bodies and whole answers, in order, one for each outcome a verifier produces |
| `not_served` | five POST bodies and the one answer they all get |
| `seeds` | PUT bodies and answers: each refusal, accepted, accepted again |
| `issuer_sync` | bodies and answers for each rule of section 7 that is decided from the chain. Rules 1 and 2 need a live ticket and are covered by host tests |
| `order` | the verifier's answer for each order in which a host can receive a prefix, two rivals, and a handoff |
| `evidence_sets` | one valid set for each shape, and one refused set for each rule |
| `reader` | held bundle, each host's reply, and the expected result. Not yet run against a reader |
