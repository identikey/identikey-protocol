# Native identity state chain, version 2

The verifier is `identikey_auth::native_state` in the `identikey-auth`
crate. Version 1 stays `identikey_auth::state`. A version 1 record is
not a version 2 record.

The rules are the accepted identikey-core contract
`add-native-identity-authority` at `c7ea352`, including the release
evidence named by `update-native-custody-release-policy`. This document
does not choose those rules again.

## Bytes

A record is canonical CBOR, at most 65,536 bytes. The digest is
SHA-256 of the unsigned record. A signature covers

```text
[ "identikey-state/v2", bstr(unsigned record) ]
```

except a version handoff, which covers
`identikey-state/v2/handoff` instead. A pre-rotation commitment is
SHA-256 of `[ "identikey-state/v2/next", keyset ]`, where `keyset` is
the control map without `next`.

The XID is SHA-256 of the seven bytes `d99c5682025820` followed by the
Ed25519 inception key. That is the `bc-components` 0.31.1 tagged form
`40022([2, bstr(32)])`.

## What the verifier enforces

- Genesis: the XID matches the Ed25519 control key, and every control
  key of the record signs it.
- A successor needs every control key of the parent and every control
  key the record brings in. Operational keys never authorize a record.
- A control key and an operational key are the same key when the raw
  key bytes match, whatever algorithm name the operational entry uses.
  That overlap is `role-overlap`. The parenthetical "same alg, same
  bytes" does not apply.
- ML-DSA-87, once present on a parent, is required on the successor.
- `control.next`, when present, is enforced. Dropping it, changing it,
  or rotating to other keys is `commitment-violated`. A version handoff
  is refused the same way while `next` is outstanding. The three
  release-policy fixtures (handoff under a genesis commitment, a
  committed rotation without the incoming signature, and a
  self-commitment that a successor may drop) are tests in
  `native_state`.
- Two valid records at one sequence are a conflict at any depth, in
  either order. The verifier keeps the chain and the rival bytes and
  reports no authority.
- An Ed25519 key, control or operational, must be a canonical point:
  the 255-bit y is below `2^255 - 19`, Dalek accepts the point, and
  the point is not small-order. `verify_strict` on the record does not
  replace that check for an operational key, which carries no
  possession signature. A P-256 operational key is a 33-byte
  compressed SEC1 point (`02` or `03` followed by X). The 65-byte
  uncompressed form is `malformed`. An ML-DSA-87 signature is checked
  with `fips204` 0.4. A signature is never accepted because a table
  contains the same bytes.
- A pin is immutable, and a pinned run admits the whole run or nothing.
- After classical signatures are treated as unsound, a record that only
  classical keys authorize is neither accepted nor kept as evidence,
  except inside a pinned run that is extending the chain.

## Document projection

`document_projection` is separate from record acceptance. The bytes are
current only when they hash to the head's `document` field, `bc-xid`
0.23 decodes them with `XIDVerifySignature::None`, and the document XID
equals the chain XID. A bad digest, a decode failure, or another XID
is not a current document. No document signature is authority.

`bc-xid`, `bc-envelope`, `bc-components`, and `dcbor` are
BSD-2-Clause-Patent, the same license family as this crate. Nothing
from the AGPL identikey-core tree is linked here.

## Vectors

`docs/standards/vectors/native-identity-v2/native-identity-v2.json`
holds the 52 scenarios and 42 records, with the large ML-DSA records
inlined. The Rust tests reproduce every step and final state.

## Limit of the post-quantum check

`fips204` verifies every ML-DSA-87 signature in those records. This
crate does not link liboqs. Agreement with liboqs is not shown. That
is the open half of interoperability check H1.
