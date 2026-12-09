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
keys are refused. `exp - iat` is at most 300. `exp` is greater than
or equal to `iat`. The determinism rules are
[`dcbor-determinism.md`](dcbor-determinism.md).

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
| `ed25519` | 32 bytes | 64 bytes, Ed25519 |
| `p256` | 33-byte compressed SEC1 | ECDSA P-256, raw `r \|\| s` |
| `ml-dsa-87` | 2,592 bytes | 4,627 bytes, FIPS 204 pure ML-DSA, context empty |

`ml-dsa-44` and `ml-dsa-65` do not decode. ML-DSA-87 uses the same
construction as a native-identity control signature and as recrypt:
one signature over these payload bytes, no context string, no second
algorithm. The codec cannot tell an operational ML-DSA-87 key from
`control.pq`. Both are the same algorithm and the same sizes. The
issuer's authority list is what refuses a control key. An Ed25519
control key is likewise the same algorithm as an Ed25519 operational
key.

A signature over `dcbor(["identikey-auth/v1", "challenge", …])` does
not verify as an approval. An approval signature does not verify as
a Challenge Response. A signer that only implements Challenge signing
does not produce an approval: the purpose string differs, and the
third element is the transcript's own bytes, not a Challenge.

The app submits the transcript bytes, the public key, and the
signature. The issuer decodes the transcript, compares each field it
fixed with the stored request, and checks the signature against the
key inside the transcript.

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
unpadded base64url (RFC 4648 §5, no `=`).

## 4. Attach URL and wake link

The app asks the operating system to open:

```
https://<issuer-host>/native-approval/attach#<tkt>.<attach-secret>
```

`<tkt>` and `<attach-secret>` are the unpadded base64url forms. The
secret is in the fragment, not the query. A loopback issuer uses
`http://127.0.0.1:8070` in place of `https://<issuer-host>` only when
the app's developer setting is on. The path is the same.

The page reads the fragment, removes it from the address bar, and
posts the claim at once.

The wake link is:

```
identikey://native-approval?iss=<issuer>
```

`iss` is the issuer origin (`https://auth.identikey.me`, or the
loopback origin above). The app uses it only to choose a pinned
issuer. Every other parameter is ignored. The link carries no
request id.

## 5. HTTP

Mounted at `/native-approval` only when the deployment flag is exactly
`1`. Otherwise the whole path is absent.

Bodies are JSON. Binary fields are unpadded base64url strings. The
browser calls are same-origin and send the binding cookie. The app
calls send no cookie. After mint, the app sends

```
Authorization: Bearer <unpadded base64url of the 32-byte app secret>
```

Errors are `{ "error": "<code>" }`. The app treats these codes:

| `error` | HTTP | Meaning | Row |
|---|---|---|---|
| `mismatch` | 409 | A transcript field the issuer fixed does not match the stored request. The first and the second mismatch on that ticket leave the rows as they are. | unchanged, then see below |
| `cancelled` | 409 | The ticket or the request is `cancelled`, including when this submission is the third mismatch on that ticket. | `cancelled` |
| `stale-state` | 409 | `ast` is not the issuer's accepted head. The app refreshes history and may try again. | stays `attached` |
| `unknown-xid` | 409 | The issuer has no authority for the transcript XID. | stays `attached` |
| `busy` | 503 | The authority lock was not acquired within 2 seconds. | unchanged |
| `expired` | 409 | The issuer clock is past `exp`, or the ticket was not attached within 120 seconds. | `expired` |
| `key-not-authorized` | 409 | The key is not an operational entry with `auth` in its window, or the identity is conflicted. | stays `attached` |
| `bad-secret` | 401 | The app secret does not match. | unchanged |

`mismatch` counts submissions whose fixed fields differ, on that
ticket. The third such submission is still `error: "mismatch"` in the
body and the rows become `cancelled`. A later call then returns
`cancelled`.

A mint for a XID the issuer has never stored has the same status, the
same body shape, and the same timing class as a mint for a XID it
knows. The mint body does not say whether an authority row exists.

### 5.1 App calls

`POST /native-approval/tickets`

```
{ "xid": "<base58btc>", "mode": "local" }
```

`xid` is the 32-byte XID in base58btc, the text form in
[`encoding-conventions.md`](encoding-conventions.md). `mode` other
than `local` is `400` `{ "error": "mode" }` and stores nothing.

`201`:

```
{ "tkt": "<b64url>", "app_secret": "<b64url>", "attach_secret": "<b64url>", "exp": <uint> }
```

`exp` is the mint time plus 120 seconds, issuer clock.

`GET /native-approval/tickets/{tkt}`

`tkt` in the path is unpadded base64url. Requires the bearer secret.

Before attach:

```
{ "state": "minted" | "claimed", "exp": <uint> }
```

After attach, the issuer's fields, not yet including `xid`, `ast`, or
`key`:

```
{
  "state": "attached",
  "exp": <uint>,
  "iss": "<issuer>",
  "purpose": "first-party-session" | "oidc-authorization",
  "mode": "local",
  "req": "<b64url>",
  "srv": "<b64url>",
  "tkt": "<b64url>",
  "bind": "<b64url>",
  "iat": <uint>,
  "oidc": { ... }
}
```

`oidc` is present only for `oidc-authorization`. `nonce` and
`rp_state` are present only when the request has them. `rp_state` is
unpadded base64url of the 32-byte hash.

`state` `approved` or `used` means the app must not sign again.
`state` `cancelled` or `expired` uses those error codes instead of a
200 body.

`POST /native-approval/approve`

Bearer secret. Body:

```
{
  "tkt": "<b64url>",
  "transcript": "<b64url of the canonical transcript bytes>",
  "sig": { "alg": "ed25519" | "p256", "sig": "<b64url>" }
}
```

The key is inside the transcript. The signature is over
`ApprovalPayload`, not over the JSON body.

`200` `{ "state": "approved" }` after the issuer has committed the
approval. The issuer does not mint a session in this call.

`POST /native-approval/deny`

Bearer secret. `{ "tkt": "<b64url>" }`.

`200` `{ "state": "denied" }`. The ticket and any attached request
move to a terminal state: the request is `denied`, the ticket is
`cancelled`.

### 5.2 Browser calls

These carry the binding cookie. `claim` and `attach` also carry the
attach secret, once, in the body.

| Call | Body | Success |
|---|---|---|
| `POST /native-approval/requests` | `{ "purpose": "first-party-session" }` or the OIDC parameters the parked `/authorize` already validated: `client_id`, `redirect_uri`, `code_challenge`, `scope`, optional `nonce`, optional `state` | `200` `{ "req": "<b64url>" }` and sets the cookie |
| `POST /native-approval/claim` | `{ "tkt": "<b64url>", "attach_secret": "<b64url>" }` | `200` `{ "state": "claimed", "xid": "<base58btc>" }` |
| `POST /native-approval/attach` | `{ "tkt": "<b64url>", "req": "<b64url>" }` | `200` `{ "state": "attached" }` |
| `GET /native-approval/status?req=<b64url>` | cookie | `200` `{ "state": "<request state>" }` |
| `POST /native-approval/cancel` | `{ "req": "<b64url>" }` | `200` `{ "state": "cancelled" }` |
| `POST /native-approval/complete` | `{ "req": "<b64url>" }` | `200` only after the session or the code has been issued |

`/authorize` for a native approval parks the same request row as
`POST /native-approval/requests`. It does not invent a second
transcript shape.

A second claim of a ticket cancels the ticket and any request
attached to it. A second attach of a request cancels that request.
`complete` runs only from `approved`, only with the cookie whose
SHA-256 is `bind`, and at most once.

## 6. States

```
request:  created -> attached -> approved -> completed
          any non-terminal -> denied | cancelled | expired | failed
ticket:   minted -> claimed -> attached -> used
          any non-terminal -> cancelled | expired
```

No arrow goes backward. Each arrow is a conditional update on the
prior state.

Approve, in one transaction: the request and ticket are `attached`,
the clock is at or before `exp`, the transcript matches, `mode` is
`local`, `xid` is the ticket's XID, authority is known and not
conflicted, `ast` equals the accepted head, the key is an operational
entry with `auth` inside its window, and the signature verifies.
Then the row is `approved`.

Complete, in one transaction: the request is `approved`, the cookie
matches `bind`, the clock is in window, and the key is still
authorized under the head as it is now. A newer head is fine when the
key is still listed. Otherwise the request becomes `failed` with
`authority-changed`. `completed` means the request was consumed. It
does not mean a session or a code exists. If issuance does not finish,
the browser is told `start-again` and nothing is minted a second time.

The app abandons its tickets on restart. The app secret is not
stored. Those tickets expire.

## 7. Vectors

[`vectors/browser-approval-v1/browser-approval-v1.json`](vectors/browser-approval-v1/browser-approval-v1.json)
is generated from two BLAKE3 `derive_key` seeds, context `vector`:

- label `identikey-browser-approval-v1 ed25519`
- label `identikey-browser-approval-v1 p256`

The P-256 nonce comes from a counter of keyed BLAKE3 under the label
`identikey-browser-approval-v1 p256-nonce`, not from RFC 6979. The
file holds one first-party Ed25519 approval, one OIDC P-256 approval,
a `mode` of `remote` that must be rejected, a payload whose third
element is a map, and a Challenge signature that must not verify as
an approval.

## 8. Decisions made in this standard

The accepted design says the endpoint table is a shape, not final
names, and it does not pin several wire details the two
implementations have to share.

1. **Paths.** The four app calls are `POST /native-approval/tickets`,
   `GET /native-approval/tickets/{tkt}`, `POST /native-approval/approve`,
   and `POST /native-approval/deny`. The browser calls are
   `POST /native-approval/requests`, `POST /native-approval/claim`,
   `POST /native-approval/attach`, `GET /native-approval/status`,
   `POST /native-approval/cancel`, and `POST /native-approval/complete`.
2. **JSON bodies, unpadded base64url.** The transcript itself stays
   canonical dCBOR, carried as one base64url field on approve. HTTP
   bodies are JSON so the attach page and the app share one encoding.
3. **App secret in `Authorization: Bearer`.** Not a query parameter
   and not a cookie.
4. **XID text is base58btc** on mint and on the claim response. Inside
   the transcript the XID stays 32 raw bytes.
5. **Third mismatch cancels.** The design says "Three mismatches
   cancel" and also says a mismatched approval leaves both rows
   unchanged (BIND-1). Reading those together: mismatches 1 and 2
   return `mismatch` and change nothing; mismatch 3 returns
   `mismatch` and cancels the ticket and the attached request.
6. **`unknown-xid` leaves the request `attached`.** The design says an
   unknown XID is refused and does not say the row is cancelled.
   `stale-state` is explicit that the row stays `attached`. The same
   is used for `unknown-xid` and `key-not-authorized`.
7. **Authority lock wait is 2 seconds**, then `busy` and 503. The
   design requires a lock and a timeout the app can handle. It does
   not give the duration.
8. **An ML-DSA-87 operational key produces one ML-DSA-87 signature.**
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
    300 second bound as a fact about issuer-built transcripts.
