# IdentiKey browser approval v1

**Status:** standard, transcribed from the accepted quf.2 contract
(`identikey-core` change `add-native-browser-approval-profile`, design
SIG-1 and sections 3, 6, 8, and 11). This file names the calls that
design left unnamed. It does not add a journey.

A browser approval is a signature by one operational key over a
transcript. It is not an identikey-auth Challenge and it is not a
grant. The same key may also sign Challenges. Those bytes do not
verify here, and these bytes do not verify as a Challenge Response.

The profile is same-computer only. `mode` is the text `local`. There
is no pairing code, no check value, and no remote opt-in.

## 1. Transcript

A transcript is one dCBOR value, encoded and decoded with the
`dcbor` crate, the same verifiable structure as a group record and a
Dreamball envelope. A verifier accepts the bytes only when `dcbor`
decodes them and re-encoding that value is the same bytes. Unknown
keys are refused. A `v` other than 1 is a version error. `exp - iat`
is at most 300. `exp`
is greater than or equal to `iat`. `iat` and `exp` are at most
2^53 − 1, so they survive a JSON number. The determinism rules are
[`dcbor-determinism.md`](dcbor-determinism.md).

Text is Unicode NFC. `dcbor` rejects a non-NFC text string, so a
transcript that contains one does not decode. At request creation the
issuer refuses a non-NFC `client_id`, `redirect_uri`, `scope`,
`nonce`, or any other text it would copy into the transcript, with
`400` `{ "error": "not-canonical" }`, and stores nothing. An empty
`nonce` key is not the same as an absent one. The issuer stores those
two differently.

A transcript is at most 16,384 bytes. Each text field (`iss`,
`client_id`, `redirect_uri`, `code_challenge`, `scope`, `nonce`) is
at most 2,048 UTF-8 bytes. Six fields of that length, a 2,592-byte
ML-DSA-87 key, and the fixed fields fit inside 16,384. The issuer
refuses a longer text when the request is created, with `400`
`{ "error": "text-length" }`, and stores nothing, so an attachable
request cannot produce an oversize transcript. Nesting deeper than
the transcript map, one nested map (`key` or `oidc`), and a scalar
is refused. The vector `oidc-text-at-field-limit` is four 2,048-byte
OIDC texts and is accepted. `iss-too-long` is a 2,049-byte `iss` inside
the size limit. `oversize` is 16,385 bytes; reaching that length also
makes `iss` longer than 2,048, because a transcript that obeys the text
limits cannot.

An empty `iss` decodes. It matches no issuer at the comparison.

```
ApprovalTranscript := {
  "v":       1,
  "iss":     tstr,      ; issuer, exactly discovery `issuer`
  "purpose": tstr,      ; "first-party-session" | "oidc-authorization"
  "mode":    "local",
  "req":     bstr(16),  ; request id
  "srv":     bstr(32),  ; issuer randomness, fresh for this request
  "tkt":     bstr(16),  ; ticket id
  "bind":    bstr(32),  ; SHA-256 of the browser binding secret
  "iat":     uint,      ; issuer clock, when the request was attached
  "exp":     uint,      ; issuer clock, last second completion may happen
  "xid":     bstr(32),
  "ast":     bstr(32),  ; SHA-256 of the accepted head's unsigned record
  "key":     PublicKey, ; { "alg": tstr, "key": bstr } as in challenge v1
  "oidc": {             ; present if and only if purpose is oidc-authorization
    "client_id":      tstr,
    "redirect_uri":   tstr,
    "code_challenge": tstr,
    "scope":          tstr,
    "nonce":          tstr,     ; absent when the RP sent none
    "rp_state":       bstr(32)  ; SHA-256 of the OAuth state, absent when none
  }
}
```

`code_challenge_method` is not a field. Only S256 exists. A
first-party transcript has no `oidc` map. An OIDC transcript has the
`oidc` map and no other extra key.

The issuer fixes every field except `xid`, `ast`, and `key`. The app
adds those three, encodes, shows `iss`, `purpose`, `mode`, and for
OIDC `client_id` and the host of `redirect_uri`, and signs.

## 2. What is signed

```
ApprovalPayload := dcbor([
  "identikey-auth/v1",
  "browser-approval",
  bstr(canonical ApprovalTranscript bytes)
])
```

The third element is a byte string. An array whose third element is
the transcript map is a different payload and is rejected.

One operational key signs the payload bytes, with that entry's
algorithm. There is no second signature.

| `alg` | Public key | Signature |
|---|---|---|
| `ed25519` | exactly 32 bytes | 64 bytes, Ed25519 |
| `p256` | exactly 33 bytes, compressed SEC1, first byte `02` or `03` | ECDSA P-256, raw `r \|\| s`, low-S |
| `ml-dsa-87` | exactly 2,592 bytes | 4,627 bytes, FIPS 204 pure ML-DSA, context empty |

`ml-dsa-44` and `ml-dsa-65` do not decode. ML-DSA-87 uses the same
construction as a native-identity control signature and as recrypt:
one signature over these payload bytes, no context string, no second
algorithm. The codec cannot tell an operational ML-DSA-87 key from
`control.pq`. Both are the same algorithm and the same sizes. The
issuer's authority list is what refuses a control key. A control key
SHALL NOT approve. The issuer matches the authority entry by exact
`alg` and exact key bytes, and it accepts the entry only when that
entry is operational and `auth` is inside its window. An Ed25519
control key is likewise the same algorithm as an Ed25519 operational
key, and the same rule refuses it.

A P-256 signature with `s` greater than the group order over 2 does
not verify. The approval signer replaces such an `s` with `n - s`
before it returns the signature. The login signer is unchanged and
still emits RFC 6979, which may be high-S. A 65-byte uncompressed
P-256 point does not decode. An Ed25519 key of any length other than
32 does not decode.

A signature over `dcbor(["identikey-auth/v1", "challenge", …])` does
not verify as an approval. An approval signature does not verify as
a Challenge Response. A signer that only implements Challenge signing
does not produce an approval: the purpose string differs, and the
third element is the transcript's own bytes, not a Challenge.

The app submits the transcript bytes and the signature. The public
key is inside the transcript. The issuer keeps those exact transcript
bytes and the first signature. It decodes the transcript, compares
each field it fixed with the stored request, and checks the signature
against the key inside the transcript.

The app refuses to sign when its own clock is past `exp`.

## 3. Ticket

| Value | Size | Held by | Use |
|---|---|---|---|
| `tkt` | 16 bytes | both sides | names the ticket |
| app secret | 32 bytes | the app, in memory only | read, approve, deny |
| attach secret | 32 bytes | the browser, once | claim and attach |

The issuer stores only SHA-256 of each secret. Minting is unsigned.
The declared XID is enforced at approval, not at mint. A ticket that
is not attached expires 120 seconds after mint. A request lives at
most 300 seconds after attachment and at most 600 seconds after
creation. `srv` and `req` are never reissued.

Text form of an id or a secret, on the wire and in the URL, is
unpadded base64url (RFC 4648 §5, no `=`). That is a named exception
to [`encoding-conventions.md`](encoding-conventions.md), which
otherwise keeps these values as raw bytes inside CBOR and as
base58btc where the value is an XID. `tkt` is not a secret. It is in
the poll URL and confers nothing by itself.

Minting is limited per source. The declared XID is not a quota key.
Over the limit the issuer returns `429` `{ "error": "rate-limited" }`
and stores nothing. `rate-limited` does not count as a mismatch.

## 4. Attach URL and wake link

The app asks the operating system to open:

```
<issuer>/native-approval/attach#<tkt>.<attach-secret>
```

`<issuer>` is the discovery `issuer` value with no trailing slash, so
an issuer that has a path is not cut down to its host. `<tkt>` and
`<attach-secret>` are the unpadded base64url forms. The secret is in
the fragment, not the query. The loopback issuer for this profile is
`http://127.0.0.1:8070` (the `identikey-local` service), and only when
the app's developer setting is on. A dev server on
`http://localhost:8080` is a different process and is not this issuer.

The page reads the fragment, removes it from the address bar, and
posts the claim at once.

The wake link is:

```
identikey://native-approval?iss=<issuer>
```

`iss` is percent-encoded. After decoding, the app compares it exactly
with a pinned issuer (`https://auth.identikey.me`, or
`http://127.0.0.1:8070` when the developer setting is on). Every other
parameter is ignored. The link carries no request id.

## 5. HTTP

Mounted at `/native-approval` only when the deployment flag is exactly
`1`. Any other value fails boot. Unset, the path is absent and
discovery says nothing about it.

Bodies are JSON. Binary fields are unpadded base64url strings. The
browser calls are same-origin and send the binding cookie. The app
calls send no cookie. After mint, the app sends

```
Authorization: Bearer <unpadded base64url of the 32-byte app secret>
```

Errors are `{ "error": "<code>" }`. The app treats these codes:

| `error` | HTTP | Meaning | Row |
|---|---|---|---|
| `mismatch` | 409 | A transcript field the issuer fixed does not match the stored request. The first and the second leave the request and ticket states as they are and increment a counter. | unchanged |
| `cancelled` | 409 | This submission is the third mismatch on that ticket, or the eighth counted approve on it, or the ticket or the request is already `cancelled`. Also the answer when a browser `claim` or `attach` cancels the ticket (section 5.2). The third mismatch and the eighth counted approve cancel the ticket and any attached request. | `cancelled` |
| `bad-transcript` | 400 | The transcript bytes do not decode: size, depth, canonical form, NFC, unknown key, window, or key encoding. | unchanged |
| `bad-signature` | 409 | The signature does not verify, including a high-S P-256 signature or a signature for another purpose. | unchanged |
| `xid-mismatch` | 409 | The transcript `xid` is not the ticket's XID. | unchanged |
| `not-attached` | 409 | Approve arrived before the request was attached, or `complete` arrived for a request that is `created`. | unchanged |
| `rate-limited` | 429 | The source is over the mint limit. | nothing stored |
| `stale-state` | 409 | `ast` is not the accepted head of an active identity. An unknown XID, an active identity with a different head, a conflicted identity, and a superseded identity all answer this, in the same timing class. | stays `attached` |
| `busy` | 503 | The issuer could not take the lock on the XID value. The lock is taken whether or not a row exists. The client resends the same bytes, backs off, and stops at `exp`. | unchanged |
| `expired` | 409 | The issuer clock is past `exp`, or the ticket was not attached within 120 seconds. Also the answer when `attach` names a `req` this browser cannot attach; that case changes nothing. | `expired`, or unchanged on `attach` |
| `key-not-authorized` | 409 | Returned only after `ast` has matched the head of an active identity, and the key is not an operational `auth` entry in its window. | stays `attached` |
| `bad-secret` | 401 | The app secret, or an attach secret, does not match. An unknown `tkt` is the same answer. On `status`, `cancel`, and `complete`: the cookie is missing, is not the request's `bind`, or the issuer does not hold `req`. | unchanged |
| `already-approved` | 409 | The request is `approved` or `completed` and these transcript bytes are not the stored ones. | unchanged |
| `failed` | 409 | Approve retried after the request became `failed`. The app reads the ticket. | unchanged |
| `denied` | 409 | Approve retried after the app denied the request. This is the answer even when the ticket is already `cancelled`. The app reads the ticket. | unchanged |
| `terminal` | 409 | Deny, or a browser `cancel`, arrived for a terminal ticket or a terminal request. | unchanged |
| `cross-site` | 403 | A browser call without `Sec-Fetch-Site: same-origin` and without an `Origin` equal to the issuer. | not read |
| `already-completed` | 409 | `complete` arrived for a request that is already `completed`. | unchanged |
| `not-canonical` | 400 | A text the issuer would copy is not NFC. | nothing stored |
| `text-length` | 400 | A text the issuer would copy is longer than 2,048 bytes. | nothing stored |
| `malformed` | 400 | The JSON body does not parse, or a base64url field, including the bearer value, is not valid base64url or has the wrong length. | unchanged |
| `authority-changed` | 409 | `complete` found the key no longer authorized under the head as it is now. | request `failed` |
| `not-approved` | 409 | `complete` arrived for a request that is `attached` and not yet approved. | unchanged |
| `start-again` | 409 | `complete` committed `completed` and the session or the code could not be issued. Nothing is issued later. The page offers a new sign-in. | stays `completed` |

Only `mismatch` counts toward the three. `bad-transcript`,
`bad-signature`, `xid-mismatch`, `not-attached`, `rate-limited`,
`stale-state`, `busy`, `expired`, `key-not-authorized`, and
`bad-secret` do not.

A separate limit stops unlimited approve attempts on one ticket. It
is counted only after the app secret has matched, so a caller who
knows `tkt` alone cannot spend it. `stale-state`, `bad-signature`,
`bad-transcript`, `xid-mismatch`, and `key-not-authorized` count.
`busy`, `not-attached`, and a resend of the stored transcript do not.
Nothing else counts: `mismatch` has its own counter, and
`already-approved`, `denied`, `failed`, `expired`, and `cancelled`
are answers about a row that is already settled.
The eighth counted answer is `cancelled`, and it cancels the ticket
and any attached request together.

`stale-state` covers both directions. The app's head may be behind
the issuer's, or ahead of the head the issuer has accepted. The app
compares the heads through the history interface, then refreshes or
publishes, and retries. An unknown XID is the same response. There
is no `unknown-xid` code. The honest app publishes its history and
retries in either case.

A mint for a XID the issuer has never stored has the same status, the
same body shape, and the same timing class as a mint for a XID it
knows. The mint body does not say whether an authority row exists.

### 5.1 App calls

`POST /native-approval/tickets`

```
{ "xid": "<base58btc>", "mode": "local" }
```

`xid` is the 32-byte XID in base58btc, the text form in
[`encoding-conventions.md`](encoding-conventions.md). A malformed
`xid` is `400` `{ "error": "malformed" }` and stores nothing. `mode`
other than `local` is `400` `{ "error": "mode" }` and stores nothing.
Malformed JSON or base64url on any app call is `malformed`.

`201`, with `Cache-Control: no-store`:

```
{ "tkt": "<b64url>", "app_secret": "<b64url>", "attach_secret": "<b64url>", "exp": <uint> }
```

`exp` is the mint time plus 120 seconds, issuer clock.

`GET /native-approval/tickets/{tkt}`

`tkt` in the path is unpadded base64url. Requires the bearer secret.
`Cache-Control: no-store`. The response is `200` for every request
outcome, including `denied`, `failed`, and `completed`. Ticket state
and request state are separate fields.

```
{
  "ticket_state": "minted" | "claimed" | "attached" | "used" | "cancelled" | "expired",
  "request_state": null | "attached" | "approved" | "completed" | "denied" | "cancelled" | "expired" | "failed",
  "exp": <uint>
}
```

Before a request is attached, `exp` is the ticket's mint expiry
(mint time plus 120 seconds) and `request_state` is null. Once a
request is or has been attached, `exp` is the transcript `exp` and
the body also carries the issuer's fields, not including `xid`,
`ast`, or `key`:

```
"iss", "purpose", "mode", "req", "srv", "tkt", "bind", "iat", "exp", "oidc"
```

The app builds the transcript from these fields. It does not reuse
the mint response's `exp`. An unknown `tkt` and a wrong app secret
are both `401` `{ "error": "bad-secret" }`.

`oidc` is present only for `oidc-authorization`. `nonce` and
`rp_state` are present only when the request has them. `rp_state` is
unpadded base64url of the 32-byte hash. `ticket_state` `used` means
completion consumed the ticket. `request_state` `approved` means the
app must not sign a different transcript. The same transcript may be
submitted again.

`POST /native-approval/approve`

Bearer secret. Body:

```
{
  "tkt": "<b64url>",
  "transcript": "<b64url of the canonical transcript bytes>",
  "sig": "<b64url>"
}
```

There is no `sig.alg`. The algorithm is the transcript key's `alg`.
The signature is over `ApprovalPayload`, not over the JSON body.

`200` `{ "state": "approved" }` after the issuer has committed the
approval. The issuer does not mint a session in this call.

Approve is idempotent for one request and one transcript. A lost
response is retried by sending the same transcript bytes again. A
Secure Enclave P-256 signature is randomized, so the idempotency key
is the request and the transcript bytes, not the signature bytes.
The same stored transcript returns `200` `{ "state": "approved" }`
while the request is `approved` or `completed`, and writes nothing
more. That `200` is the answer for a `completed` request even when
the issuer clock is past `exp`. The request does not become
`expired` after it is `completed`. Any other transcript in those
states returns `already-approved`
and changes nothing. A retry while the request is `failed` returns
`failed`. A retry while it is `denied` returns `denied`. The app
then reads the ticket for the outcome. The app keeps the signed body
and resends the transcript byte for byte.

`POST /native-approval/deny`

Bearer secret. `{ "tkt": "<b64url>" }`.

`200` `{ "state": "denied" }` when the ticket is `minted` or
`claimed`, and when the request is non-terminal, including
`approved`. The ticket becomes `cancelled`. A request that was
attached becomes `denied`. Deny before attach has no request to
change. Deny on a terminal ticket, or on a request that is already
`denied`, `cancelled`, `expired`, `failed`, or `completed`, returns
`terminal` and changes nothing. An unknown `tkt` is `bad-secret`.

### 5.2 Browser calls

These carry the binding cookie. `claim` and `attach` also carry the
attach secret, once, in the body.

| Call | Body | Success |
|---|---|---|
| `GET /native-approval/attach` | the page. It reads the fragment. | HTML |
| `POST /native-approval/requests` | `{ "purpose": "first-party-session" }` only. Any OIDC field is `400` `{ "error": "purpose" }` and stores nothing. | `200` `{ "req": "<b64url>" }` and sets the cookie when it is absent |
| `POST /native-approval/claim` | `{ "tkt": "<b64url>", "attach_secret": "<b64url>" }` | `200` `{ "state": "claimed", "xid": "<base58btc>" }` |
| `POST /native-approval/attach` | `{ "tkt": "<b64url>", "req": "<b64url>", "attach_secret": "<b64url>" }` | `200` `{ "state": "attached" }` |
| `POST /native-approval/status` | `{ "req": "<b64url>" }` and the binding cookie. `req` is not a query parameter. | `200` `{ "state": "<request state>" }` |
| `POST /native-approval/cancel` | `{ "req": "<b64url>" }` | `200` `{ "state": "cancelled" }` |
| `POST /native-approval/complete` | `{ "req": "<b64url>" }` | `200` only after the session or the code has been issued: `{ "state": "completed", "session": true }` for a first-party request, `{ "state": "completed", "redirect": "<url>" }` for an OIDC request |
| `POST /native-approval/park` | no body. The request URL carries the `/authorize` query, unchanged. The issuer's sign-in page posts it with a form whose action is that URL | the waiting page, HTML, and sets the cookie when it is absent |

Every call in this table except the `GET` page is refused with `403`
`{ "error": "cross-site" }` unless `Sec-Fetch-Site` is `same-origin`
or `Origin` is the issuer. A call with neither header is refused.
The check runs before any row is read.

An OIDC request is created only by `park`. The person reaches it from
the issuer's sign-in page, which `/authorize` shows after it has
validated the client, the redirect URI, the scope, and PKCE. `park`
validates the same query again and stores the validated values, not
the posted text. It is a `POST` so that a link, an image, or another
site's page cannot create a request. `/authorize` alone creates no
row. The browser's `POST /native-approval/requests` creates a
first-party request and nothing else. A source over the limit on
unexpired `created` requests gets `rate-limited`. A store error is
`503`, not `rate-limited`. There is no call that lists this browser's
pending requests. The page keeps `req` in storage scoped to the issuer
origin, and the attach tab reads it from there. The issuer is not
asked which requests a browser has. The page removes `req` from that
storage when the request completes, when the person cancels, and when
`status` answers a terminal state or `bad-secret`. Before the attach
page offers a stored `req`, it reads `status` and offers it only when
the state is `created`.

The attach page shows the ticket's declared identity, from the claim
response, and which sign-in will be attached, before the click. For
an OIDC request that is the client. The page that parked the request
stores the `client_id` beside `req` in the same origin storage, and
the attach page shows the one stored with the `req` it will attach.
The claim response does not carry a client, because the issuer is not
asked which requests a browser has. The identity is shown so the
person can compare it with the one the app shows. A holder of the
attach secret therefore learns the ticket's declared XID. The page that created or parked a
request polls `status` and calls `complete`. For a first-party request
that is the attach page itself.

Claim checks the attach secret first. A wrong secret, or a secret
that is not 32 bytes, returns `bad-secret` and changes nothing.
Claim then binds the ticket to the binding cookie. It sets that
cookie when the browser does not already have one, and stores
SHA-256 of the cookie as the ticket's claim binding. A second claim,
including a retry from the same browser, cancels the ticket and any
request attached to it. That is deliberate. A claim that arrives
after the ticket's 120 seconds returns `expired` and cancels nothing.

The binding cookie is `__Host-identikey-bind`, with `Max-Age` 600. The
issuer sends it again, with the same value, on `requests`, `park`,
and `claim`, so it outlives any request it binds. A successful
`complete` replaces it with a new value. A `req` from before that
replacement is then one this browser cannot attach.

Attach checks the secret first. A wrong attach secret returns
`bad-secret` and changes nothing. `tkt` alone cannot cancel a ticket.
When the secret is right and the cookie is not the one that claimed
the ticket, the issuer cancels the ticket and any attached request
and returns `cancelled`. With the claiming cookie, a `req` that this
browser cannot attach returns `expired` and changes nothing: one the
issuer does not hold, one whose `bind` is not this cookie's hash, one
past its own `exp`, or one already in a terminal state. A browser
whose cookie was replaced after an earlier sign-in therefore cannot
kill a new ticket with an old `req`.
A request attaches once. A repeat of the same attach, with the same
ticket, request, secret, and cookie, returns `200` `attached` and
changes nothing, so a second click is harmless. An attach of an
attached request to a different ticket cancels that request and the
ticket it was attached to, and attaches nothing. The app then reads
`cancelled` for that ticket.
A passing first attach moves the request to `attached` and the ticket
to `attached`. It sets `exp` to 300 seconds from now, and no later
than 600 seconds after the request was created.

`status` and `cancel` require the binding cookie, and SHA-256 of that
cookie must equal the request's `bind`. A missing cookie or a
different one does not read or change the row. `cancel` on a request
that is already terminal returns `terminal` and changes nothing.

`complete` runs only from `approved`, only with the cookie whose
SHA-256 is `bind`, and at most once. A second complete returns
`already-completed` and does not issue again. The move to `completed`
commits first, and the session or the code is issued once, after
that commit (section 6). A crash before the commit leaves the request
`approved`, and complete is retried. When the commit succeeded and
the session or the code could not be issued, complete returns
`start-again`. The request stays `completed`, nothing is issued
later, and the page offers a new sign-in. The app reads `used` for
that ticket and cannot tell this case from a sign-in that finished.
The page's message is the one that is right.

`complete` for a request in any other state returns that state's
code and changes nothing: `not-attached` for `created`,
`not-approved` for `attached`, and `denied`, `cancelled`, `expired`,
or `failed` for those states.

A `req` that the issuer does not hold, on `status`, `cancel`, or
`complete`, is the same answer as a missing or different cookie:
`bad-secret`.

## 6. States

```
request:  created -> attached -> approved -> completed
          any non-terminal -> denied | cancelled | expired | failed
ticket:   minted -> claimed -> attached -> used
          any non-terminal -> cancelled | expired
```

No arrow goes backward. Each arrow is a conditional update on the
prior state.

Approve, in one transaction: the request is `attached`, or it is
`approved` or `completed` for this same transcript. The clock is at
or before `exp`, the transcript decodes, the fixed fields match,
`mode` is `local`, and `xid` is the ticket's XID. The issuer takes a
lock on that XID value whether or not a row exists. `key-not-authorized`
is returned only after `ast` has matched the accepted head of an
active identity and the key is not an operational `auth` entry.
Anything else about the authority, including no row, a conflict, or
a different head, is `stale-state`. The signature is checked after
that. Then a new approval sets the row to `approved`.

Complete, in one transaction: the request is `approved`, the cookie
matches `bind`, the clock is in window, and the key is still
authorized under the head as it is now. A newer head is fine when the
key is still listed. Otherwise `complete` returns `authority-changed`,
the request becomes `failed`, and the ticket becomes `cancelled`.
`request_state` `failed` has that one cause.
Browser `cancel` sets the request to `cancelled` and the ticket to
`cancelled`. Request expiry sets the request and the ticket to
`expired`.
`completed` means the request was consumed. It does not mean a
session or a code exists. The issuer does not mint a second time.

The app abandons its tickets on restart. The app secret is not
stored. Those tickets expire.

## 7. Vectors

[`vectors/browser-approval-v1/browser-approval-v1.json`](vectors/browser-approval-v1/browser-approval-v1.json)
is generated from two BLAKE3 `derive_key` calls. The context string
is `identikey-browser-approval-v1 ed25519` or `identikey-browser-approval-v1 p256`,
and the key material is `vector`:

- label `identikey-browser-approval-v1 ed25519`
- label `identikey-browser-approval-v1 p256`

The P-256 signature is plain RFC 6979 from
`p256::ecdsa::SigningKey::sign`, additional data empty, then low-S
normalized. There is no separate nonce seed. ML-DSA-87 is `keygen_from_seed` of 32 bytes of
`0x87` and `try_sign_with_seed` of 32 bytes of `0x5a`. The file holds
the first-party Ed25519 approval, two OIDC P-256 approvals (one
without `nonce` and `rp_state`), the 300-second window, an ML-DSA-87
approval, and the rejections: 301 seconds, `exp` before `iat`,
unknown keys, `oidc` present or absent against the purpose, wrong
lengths, non-canonical encodings, a nested array, an oversize input,
key-length and point-form failures, a Challenge signature, a wrong
key, an embedded transcript map carrying a signature, a high-S P-256
signature, and a DER P-256 signature. The embedded-map case is
checked with `verify_approval`.

## 8. Decisions made in this standard

The accepted design says the endpoint table is a shape, not final
names, and it does not pin several wire details the two
implementations have to share.

1. **Paths.** The four app calls are `POST /native-approval/tickets`,
   `GET /native-approval/tickets/{tkt}`, `POST /native-approval/approve`,
   and `POST /native-approval/deny`. The browser calls are
   `POST /native-approval/requests`, `POST /native-approval/claim`,
   `POST /native-approval/attach`, `POST /native-approval/status`,
   `POST /native-approval/cancel`, `POST /native-approval/complete`, and
   `POST /native-approval/park`.
2. **JSON bodies, unpadded base64url.** The transcript itself stays
   canonical dCBOR, carried as one base64url field on approve. HTTP
   bodies are JSON so the attach page and the app share one encoding.
3. **App secret in `Authorization: Bearer`.** Not a query parameter
   and not a cookie.
4. **XID text is base58btc** on mint and on the claim response. Inside
   the transcript the XID stays 32 raw bytes.
5. **Third mismatch returns `cancelled`.** The design says "Three
   mismatches cancel" and also says a mismatched approval leaves both
   rows unchanged (BIND-1). Reading those together: mismatches 1 and 2
   return `mismatch` and leave the states unchanged (the counter is
   the exception). Mismatch 3 returns `cancelled` and cancels the
   ticket and any attached request, so the response that causes the
   terminal state is the one that names it.
6. **A caller who does not know the current head digest cannot learn
   from approve whether the XID exists.** History is public
   verification data, and quf.7 publishes it to independent hosts, so
   a caller who presents the true head digest already knows the
   identity exists. `key-not-authorized` is returned only after `ast`
   matches that head on an active identity. That is the contract's
   RELAY-9 answer. Every other authority outcome, including an unknown
   XID and a conflicted identity, is `stale-state` and leaves the
   request `attached`. There is no `unknown-xid` on the wire. This
   does not claim that a caller who already holds the head learns
   nothing.
7. **The authority lock is on the XID value, whether or not a row
   exists.** `busy` does not depend on a row. How long an
   implementation waits is its own budget, not a wire fact. The client
   resends the same bytes, backs off, and stops at `exp`. Lock
   contention (`busy`, or a slow answer the caller did not cause) is
   not covered by the non-disclosure claim in decision 6.
8. **An ML-DSA-87 operational key produces one ML-DSA-87 signature.**
   SIG-1 was read, in an earlier draft of this file, as "Ed25519 and
   P-256 only." That reading is rejected. The native identity's
   operational algorithms include ML-DSA-87, and this standard does
   too.
   The signature is FIPS 204 pure ML-DSA over the approval payload,
   context empty, 4,627 bytes. There is no second signature. ML-DSA-44
   and ML-DSA-65 are rejected. `control.pq` is the same algorithm, so
   this codec will verify it when that key is the transcript key. The
   issuer refuses it unless that exact key is an operational entry
   with `auth`. The same split applies to Ed25519 control and Ed25519
   operational keys.
9. **Deny terminals.** The design says the app may deny from any
   non-terminal state. It does not name the ticket state after a
   deny. Here the request becomes `denied` and the ticket becomes
   `cancelled`.
10. **Window check in the codec.** A transcript with `exp - iat` over
    300, or `exp` before `iat`, does not decode. The design states the
    300 second bound as a fact about issuer-built transcripts. A
    window of exactly 300 decodes.
11. **Claim binds the ticket to the cookie.** Attach requires the
    attach secret, that cookie, and the request's `bind` to be the
    same binding. `tkt` alone attaches nothing.
12. **Low-S is required for an approval.** A high-S P-256 signature
    does not verify as an approval. Login verification is a different
    function and is not changed here.
13. **Base64url is a named exception** to `encoding-conventions.md`
    for ticket ids, request ids, secrets, and signatures on this
    HTTP surface. XIDs on this surface stay base58btc.
