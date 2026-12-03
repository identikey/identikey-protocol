# IdentiKey Group v1

**Status:** Draft spec. Amended 2026-11-28, after the reference
verifier was built and reviewed, and 2026-11-29, for key retirement
(§9.2) and the roles limit (§5.4). The test vectors of §17 follow the
amended text.
**Date:** 2026-11-27, amended 2026-11-28 and 2026-11-29
**Reference verifier:**
[`crates/identikey-group`](../../crates/identikey-group), which also
generates the vectors. Entries ride
[`identikey-log`](../../crates/identikey-log). The co-signature
construction in §4 is checked by `crates/identikey-log/tests/cosign.rs`.
**Does not specify:** shared keys, secret release, a group signing key,
a registry, or private logs.
**Core contract:** identikey-core amended its governance contract for
this standard on 2026-12-02 (§16). No core code relies on it yet.

A group is an XID whose controller is a policy instead of a person.
This document specifies that object: its identifier, its log, how an
entry is authorized and settled, how a reader knows the log is fresh,
and how the group delegates.

Product word is **guild**. This standard says **group** for the governed
actor. A **keyspace** is a shared-key lineage
([`identikey-keyspace-v1.md`](identikey-keyspace-v1.md)). A group is not
a keyspace. A group may later control one.

Statements here are requirements on a verifier unless they are marked
as notes or as advice to tooling. "Fails" and "is rejected" mean the
verifier rejects the evidence it was given.

---

## 1. The three acts

A group does three things. Each is an entry on its log.

1. Change itself: roster, roles, rules, witness.
2. Delegate: issue or revoke a scoped, expiring grant.
3. Release secrets. Not in v1.

A group does not sign day to day. A member, a router, or a service acts
with its own key and a grant. Only issuing the grant is a governed
action. v1 defines no group signing key, and a member's signature is
never the group's signature.

---

## 2. Conventions

- **Bytes.** XIDs, keys, digests, and signatures are raw bytes in every
  structure here. Text forms follow
  [`encoding-conventions.md`](encoding-conventions.md).
- **dCBOR.** Every map in this document is deterministic CBOR as in
  [`dcbor-determinism.md`](dcbor-determinism.md): shortest integer
  form, definite lengths, and map keys sorted by their encoded bytes.
  The order in which a map is written in this document is not its
  order on the wire.
- **Transcripts.** A signed transcript is a domain label in ASCII, one
  zero byte, then the fields concatenated with no padding and no
  separator. `u64` is an unsigned 64-bit big-endian integer.
- **Time.** Unix seconds, unsigned.
- **Hashes.** SHA-256, and unkeyed BLAKE3 with 32 bytes of output. Each
  use says which. These are hashes of public data, not key derivation
  ([`key-derivation.md`](key-derivation.md)).
- **Lengths.** An XID, a digest, and an entry hash are 32 bytes. A key
  in the default form is 32 bytes (§2.2). A signature is 64 bytes. A
  salt is 16 bytes. A nonce is 32 bytes.

### 2.1 Ed25519 profile

Every signature in this standard is Ed25519 and is checked the same
way. This is the profile `forgejo-ci-owner-v1` names, made exact.

- A key is valid when its 32 bytes are the canonical encoding of a
  curve point, as RFC 8032 section 5.1.3 decodes it: the `y` coordinate
  is below the field prime, and a zero `x` does not carry the sign bit.
- A key is weak when that point has small order.
- A weak or invalid key is rejected wherever it appears: on a roster,
  as a witness key, as an exit key.
- Verification is strict: the scalar `S` is canonical, `R` decodes,
  neither the key nor `R` has small order, and the equation is checked
  without cofactor multiplication by comparing the recomputed `R` with
  the given one as encoded bytes. This is `verify_strict` in
  `ed25519-dalek` 2.x.
- A verifier checks that a key is valid before it uses the key. Some
  libraries abort on a key that is not a point. Some accept a
  non-canonical encoding: `ed25519-dalek` 2.x decodes a `y` at or above
  the field prime. A verifier re-encodes the decoded point and requires
  the same 32 bytes.

No other signature algorithm is accepted in v1. An ML-DSA signature on
an entry fails.

### 2.2 Keys and defaults

Every key in this standard is a `Key`: a member's approval key, the
witness key, the exit key, and a key supplied in a bundle.

```
Key := bstr                          ; 32 bytes: an Ed25519 key
     / { "alg": tstr, "key": bstr }  ; a key of any other algorithm
```

- **Default form.** A bare 32-byte string is an Ed25519 key. Ed25519 is
  the default algorithm, and the default carries no tag. A group that
  uses only the default writes the same bytes it would if this type
  were a plain byte string.
- **Tagged form.** The map names another algorithm. `alg` is a tag from
  the registry in
  [`identikey-auth-challenge-v1.md`](identikey-auth-challenge-v1.md)
  §3.1, and `key` is the public key in the encoding §3.2 there gives
  for that tag. The map is closed.
- **One encoding per key.** An Ed25519 key is always bare. A map whose
  `alg` is `ed25519` fails. A bare string that is not 32 bytes fails.
- **Comparison.** Two keys are the same key when their dCBOR encodings
  are the same bytes. Keys sort by their dCBOR encoding. For two keys
  in the default form that is the order of their 32 bytes.

Which algorithms a group accepts is fixed by its mechanisms (§5.3).
`mech.auth` fixes it for member keys and entry signatures. `mech.settle`
fixes it for the witness key, the exit key, receipts, and heads.

`quorum-v1` and `witness-v1` accept the default form only. Under them a
key in the tagged form is an invalid key wherever it appears, whatever
its tag, and the entry that carries it is rejected like an entry with a
malformed key. A v1 verifier never has to recognize a tag.

Another algorithm arrives as a mechanism that accepts it. A group
adopts that mechanism with a `group.policy` entry, signed by keys its
current mechanism accepts. A verifier that lacks the mechanism finds
that entry unreadable and stops there once it is established (§15). It
does not go on to misread a key. A group may also be founded under such
a mechanism, and a verifier that lacks it rejects the group (§5.3).

A mechanism that accepts another algorithm states, for that algorithm:

- how a signature on an entry is encoded in the `'signed'` assertion
  (§4.3 gives the Ed25519 layout only), and how a receipt and a head
  are encoded. A receipt or a head carries no tag: its algorithm is the
  algorithm of the key that made it;
- a validity and strictness profile as exact as §2.1;
- its limits. Those in §5.4 are sized for Ed25519. An ML-DSA-65
  signature is 3,309 bytes;
- what `actor` carries. The log format fixes `actor` at 32 bytes
  (§4.1), so for a longer key it is an identifier of the proposer's
  key and not the key.

The defaults of this standard, in one place:

| Use | Default, and the only value v1 accepts | Written as | Fixed by |
|---|---|---|---|
| Member approval key | Ed25519 | bare 32 bytes | `mech.auth` |
| Signature on an entry | Ed25519, strict (§2.1) | Gordian signature, variant 2 (§4.3) | `mech.auth` |
| Witness key and exit key | Ed25519 | bare 32 bytes | `mech.settle` |
| Receipt and head | Ed25519, strict (§2.1) | 64 raw bytes | `mech.settle` |
| XID, state digest, grant digest | SHA-256 | 32 bytes | the `v1` in each domain label |
| Entry hash | BLAKE3 | 32 bytes | log format version 4 |
| What members sign | SHA-256, Gordian digest | 32 bytes | log format version 4 |

Note. `identikey-auth` writes every key as the map, Ed25519 included,
and fingerprints that map. This standard writes the default bare. The
two are different encodings of one registry, and a key is never copied
between them as bytes without re-encoding.

---

## 3. Identifier

```
xid = SHA-256( "identikey/group/xid/v1" 0x00 || founding_bytes )
```

`founding_bytes` is the entry bytes (§4.2) of the group's `group.found`
entry. The founding body carries a 16-byte random `salt`. It does not
carry the XID.

- A verifier configured with the XID alone authenticates the founding
  entry by recomputing the hash. Replay then gives the roster, the
  rules, and the witness. No trusted checkpoint is supplied from
  outside.
- Nobody holds an inception private key. There is no such key to
  destroy and none a founder can keep. A second founding entry is a
  different XID. The founding members' own keys, the founding witness
  key, and the founding exit key are ordinary keys of the log. What
  they can still do after the group replaces them is in §9.2.
- Roster, rule, key, and witness changes do not move the XID.
- The hash authenticates the founding entry. It does not show that a
  given log is current. Currentness rests on the witness and a fresh
  head (§10).

The founding entry's BLAKE3 entry hash is the log's internal id for
parent links. It is not a second public identifier.

---

## 4. Entry

An entry is an `identikey-log` operation, format version 4, with one or
more attached signatures.

| Kind | Role |
|---|---|
| `group.found` | Founding entry. Sequence 0. No parent. |
| `group.roster` | Add, change, or drop members, their keys, their roles. |
| `group.policy` | Replace the policy: rules, witness, exit key. |
| `group.delegate` | Record the digest of a grant. |
| `group.revoke` | Revoke a grant by digest. |

The log is a chain, not a DAG. Each entry after the founding one has
exactly one parent, the previous settled entry, and a sequence one
greater than its parent's. Two entries with one parent are a fork. They
are never merged.

### 4.1 Core map

The entry's content is one dCBOR map of exactly seven pairs. On the
wire the keys sort in this order.

| Key | Value |
|---|---|
| `hlc` | array of two unsigned integers. The log requires it. This standard does not read it. |
| `body` | byte string: the canonical dCBOR of the body map for the kind (§5) |
| `kind` | text: one of the five kinds |
| `type` | text: `ball.action` |
| `actor` | byte string, 32 bytes: the proposer's key |
| `parent-hashes` | array of 32-byte strings. Empty for `group.found`. Exactly one otherwise: the parent's entry hash. |
| `format-version` | unsigned integer `4` |

`ball.action` is the log format's frozen type string. It is part of the
hashed bytes.

The `body` of every entry is canonical dCBOR and nests at most 16 deep
(§5.4), whatever its kind. That includes an entry the verifier cannot
read (§15). Both are properties of the bytes, and checking them
interprets nothing.

A group entry has nothing else. The log format also defines optional
assertions (`deps`, `nacks`, `target-fp`, `timestamp`), salted
assertions, and elision, in which an assertion is replaced by its
digest. A group entry carries none of them. An entry with any
assertion on its content, or with an elided element anywhere, fails,
even though its signatures may still verify.

### 4.2 Three values from the content

They are different bytes. Confusing them is the likeliest
implementation error.

| Name | Definition | Used for |
|---|---|---|
| entry bytes | `D8 C8 D8 C9` followed by the core map | the XID, as `founding_bytes` |
| `entry_hash` | BLAKE3 of the entry bytes | parent links, receipts, heads |
| `sign_digest` | SHA-256 of SHA-256 of the core map | what members sign |

The entry bytes are the core map as a Gordian Envelope leaf: CBOR tag
200 (envelope) around tag 201 (leaf). `entry_hash` is the log's
`content_hash`.

`sign_digest` is the Gordian digest of the wrapped envelope. A leaf's
digest is SHA-256 of the CBOR it holds, without the envelope tags 200
and 201. Here that is the core map alone. A wrapper's digest is SHA-256
of the 32-byte digest it wraps.

### 4.3 Signed entry

A signed entry is the envelope that wraps the content and carries one
`'signed'` assertion per signature.

```
signed entry = D8 C8                      ; tag 200
               array of 1 + n items       ; n signatures
               entry bytes                ; the wrapped content
               assertion * n              ; ascending assertion digest

assertion    = A1 03                      ; map of one pair, key 3
               D8 C9                      ; tag 201 (leaf)
               D9 9C 54                   ; tag 40020 (signature)
               82 02                      ; array [2, ...], 2 = Ed25519
               58 40 <signature: 64 bytes>

assertion digest = SHA-256( SHA-256( D9 9C 40 03 )
                         || SHA-256( D9 9C 54 82 02 58 40 <signature> ) )
```

`3` is the Gordian known value `'signed'`. As a digest input it is
tagged 40000, which gives the four bytes `D9 9C 40 03`.

The array header is the dCBOR one for `1 + n` items: one byte `80 + (1
+ n)` up to 23 items, and `98` followed by the count above that.

- `n` is at least 1. The entry bytes with no assertion are not a signed
  entry, and an entry presented that way is rejected.
- Each signature is Ed25519 over the 32 bytes of `sign_digest`. It is
  not over `entry_hash`.
- Assertions are ordered by ascending assertion digest, compared as
  bytes. This is the **wire order** of the signatures. It is not the
  order in which the members signed.
- A signed entry is exactly these bytes. A verifier rejects any other
  encoding of the same entry: another order, a repeated assertion, an
  assertion with another predicate, an elided element, or CBOR that is
  not deterministic. An implementation that decodes with a Gordian
  Envelope library re-encodes what it decoded and requires the result
  to equal the bytes it was given.
- A signed entry is at most 65,536 bytes.

Signatures carry no key identifier. Transport supplies one key per
signature, in wire order (§13).

### 4.4 Checking the signatures

The **old keys** of an entry are the keys of the roster before the
entry, under any member. The **added keys** are the keys of the roster
after the entry that are not old keys. The **candidate keys** are both.
For the founding entry every key of its roster is an added key, and
there are no old keys.

A key is old or added, never both, and each signature is counted once.
An old key that the entry removes can still sign, because approvals are
judged against the state before the entry. Its signature is an
approval. It is not its member's consent to a role the entry gives that
member (§8.5).

For an entry presented with keys `K[0..n)` and signatures `S[0..n)` in
wire order:

- `S[i]` verifies under `K[i]` over `sign_digest`.
- Every `K[i]` is a candidate key.
- No key appears twice.
- `actor` is a key of a member in the state before the entry, or in the
  founding roster for the founding entry, and it is one of `K`.

If any of these fails, the entry as presented is rejected. A signature
by a key outside the candidate keys is not skipped. That verdict is
about the evidence. It says nothing about the group.

In an entry after the founding one, a signature by an old key is an
**approval**. It counts once per member, however many of that member's
keys sign, toward each rule whose role the member held in the state
before the entry. A signature by an added key is never an approval and
never counts toward a rule, whatever roles its member held. It shows
that the key works and that its holder consents (§8.5).

The founding entry has no old key. It is counted by its own rule
(§8.1), and these two rules do not apply to it.

Note. The `identikey-log` crate's generic `verify` checks every
signature against `actor`, so it rejects every co-signed group entry. A
group verifier does not call it. Ed25519 signing is deterministic, so
one key signing twice yields one assertion. A second, different
signature by one key is possible with randomized signing and is
rejected by the rule above.

---

## 5. Bodies and state

```
Member  := { "xid": bstr,          ; 32 bytes
             "keys": [+ Key],      ; the member's approval keys (§2.2)
             "roles": [+ tstr] }

Rule    := { "k": uint / "majority" / "all", "role": tstr }

Policy  := { "mech": { "auth": "quorum-v1",
                       "settle": "witness-v1",
                       "anchor": "none",
                       "release": "none" },
             "rules": { "roster": Rule, "policy": Rule,
                        ? "delegate": Rule, ? "revoke": Rule },
             "witness": { "key": Key },    ; §2.2
             ? "exit": Key,                ; §2.2
             "visibility": "public" }

State   := { "seq": uint, "roster": [Member], "policy": Policy,
             "grants": [bstr] }            ; standing grant digests,
                                           ; may be empty

FoundBody    := { "v": 1, "salt": bstr, "roster": [Member],
                  "policy": Policy, "state": bstr }
RosterBody   := { "group": bstr, "seq": uint, "exp": uint,
                  ? "set": [Member], ? "drop": [bstr], "state": bstr }
PolicyBody   := { "group": bstr, "seq": uint, "exp": uint,
                  "policy": Policy, ? "keep": [bstr], "state": bstr }
DelegateBody := { "group": bstr, "seq": uint, "exp": uint,
                  "grant": bstr, "state": bstr }
RevokeBody   := { "group": bstr, "seq": uint, "exp": uint,
                  "grant": bstr, "state": bstr }
```

`group` is the XID. `seq` is the prior `seq` plus one. `exp` is the
last moment the entry may be settled (§8.6). The founding entry has
none of the three.

### 5.1 State digest

```
state = SHA-256( dCBOR(State) )
```

`State` is the state after the entry is applied. A verifier whose
replay gives a different digest rejects the entry, even if its
signatures and its receipt are valid. Two implementations cannot drift
without noticing.

`State` does not contain the XID, so the founding entry can carry its
own state digest. A v1 verifier replays from the founding entry.
Starting from a later entry needs a trust anchor this standard does not
define.

### 5.2 Shape rules

For every body and for `State`:

- Every map is closed. An unknown key at any depth fails.
- Every array is sorted ascending and has no duplicate: `roster` and
  `set` by `xid`; `drop`, `grants`, and `keep` bytewise; `keys` by the
  dCBOR encoding of each key (§2.2), which for default keys is
  bytewise; `roles` bytewise as UTF-8. dCBOR does not sort arrays, so
  this standard does.
- The optional arrays are `set`, `drop`, and `keep`. One that would be
  empty is omitted, and a present empty one fails.
- `roster`, `keys`, and `roles` are required and never empty.
- `State.grants` is required and may be empty. It is `[]` at founding,
  after the last grant is revoked, and after a policy change that keeps
  none.
- `xid`, `group`, a grant digest, and `state` are 32 bytes. The
  founding `salt` is 16 bytes.
- A key is a `Key` (§2.2). Under `quorum-v1` and `witness-v1` it is in
  the default form: a 32-byte string.
- A role is 1 to 32 bytes from `a-z`, `0-9`, and `-`.
- Integers are unsigned and fit in 64 bits.

### 5.3 Mechanisms

A policy names four mechanism slots and a visibility. v1 accepts
exactly these values.

| Slot | v1 value | Meaning |
|---|---|---|
| `mech.auth` | `quorum-v1` | §8 |
| `mech.settle` | `witness-v1` | §9 |
| `mech.anchor` | `none` | reserved, §9.5 |
| `mech.release` | `none` | no secret release |
| `visibility` | `public` | the log is readable by anyone who has it |

The mechanisms also fix the key and signature algorithms (§2.2). Both
v1 mechanisms accept Ed25519 in the default form and nothing else.

No other value is applied. A founding entry that names one is
rejected with its group. A later entry that names one is unreadable,
and §15 says exactly how a verifier decides that. A `k` that is not a
number, `"majority"`, or `"all"` is an invalid entry, not an unreadable
one.

### 5.4 Limits

Fixed in v1.

- A roster holds at most 256 members. A member holds at most 8 keys
  and at most 64 roles. A group has no separate limit on its distinct
  roles: the roster limit and the entry size limit bound them.
- An entry after the founding one carries at most 64 signatures by old
  keys and adds at most 16 keys, each of which signs. That is 80
  signatures at most.
- The founding entry is exempt from the limit of 16. Its roster holds
  at most 64 keys, all of them sign, and it carries no other signature.
- No rule may need more than 48 members (§8.4).
- A state holds at most 1,024 standing grants.
- A body nests at most 16 deep. So do a grant body (§11) and a bundle
  (§13).
- A signed entry is at most 65,536 bytes.

Evidence over a limit is rejected, not truncated. A verifier given 65
signatures by old keys does not count the first 64. A roster of 256
members does not mean 256 signatures can be carried. A large group
governs through a smaller role.

The limits on signatures by old keys and on added keys are not applied
to an entry the verifier cannot read. The size limit and the nesting
limit are (§15).

**Standing grants.** The limit is on `State.grants`. A
`group.delegate` entry that would make the 1,025th standing grant is
rejected (§6). No other entry can pass the limit: `keep` names only
grants that already stand. A `group.policy` entry that keeps all 1,024
fits in one entry, since 1,024 digests encode to 34,816 bytes. A grant
whose own `exp` has passed still stands until it is revoked or voided,
because replay reads no clock and no grant body (§6), and it counts
toward the limit. A group at the limit revokes a grant, or voids
grants with a `group.policy` entry that keeps fewer, before it
delegates another.

**Nesting depth.** Depth is counted on the decoded CBOR item, starting
at the item itself.

- An item that is not an array, a map, or a tagged item has depth 0. A
  byte string has depth 0 whatever its bytes hold.
- An array or a map has depth 1 plus the greatest depth among its
  elements. The elements of a map are its keys and its values. An empty
  array or map has depth 1.
- A tagged item has depth 1 plus the depth of the item it tags.

The limit is on a body, meaning the item that the core map's `body`
byte string encodes, and on a presented grant body. Each is counted
from its own top. The signed entry around a body is not counted. A
bundle is held to the same depth, counted from the bundle map (§13). A
bundle whose `keys` hold `Key`s has depth 5 at most, and 4 when every
key is in the default form.

A `PolicyBody` has depth 4: the body map is 1, `policy` is 2, `rules`
is 3, and a `Rule` is 4. `mech` and `witness` reach 3. A `FoundBody`
and a `RosterBody` with a `set` also have depth 4: the body, `roster`
or `set`, a `Member`, and its `keys` or `roles`. A `DelegateBody` has
depth 1. `{"a": [[1]]}` has depth 3. An integer inside 16 arrays, one
within the next, has depth 16 and is within the limit. Inside 17 it has
depth 17 and is over it.

---

## 6. Replay

Replay is a function of the entries alone. It reads no clock and no
grant body. Two verifiers that replay one bundle a year apart compute
the same state digest at every sequence.

`State.grants` is the set of standing grants: digests issued and not
since revoked or voided. Whether a standing grant can be used now is a
separate question that needs its body and a clock (§11).

| Kind | Result |
|---|---|
| `group.found` | `seq` 0, the given roster and policy, no grants |
| `group.roster` | Members in `drop` are removed. Members in `set` replace a member with the same `xid` or are added. |
| `group.policy` | The policy is replaced. `grants` becomes `keep`, or empty when `keep` is absent. |
| `group.delegate` | `grant` is added to `grants`. |
| `group.revoke` | `grant` is removed from `grants`. |

Each of these fails:

- A `group.roster` entry with neither `set` nor `drop`.
- An `xid` in both `set` and `drop`.
- A `drop` that names no present member.
- A `set` member identical to the member already present, even when
  the same entry changes another member.
- A key that is under one member before the entry and under a
  different member after it. A key moves between members in two
  entries: it is removed in one and added in a later one.
- A `keep` digest that is not in the prior `grants`. A voided or
  revoked grant cannot be restored by `keep`.
- A `group.delegate` whose digest is already standing.
- A `group.delegate` when 1,024 grants already stand (§5.4).
- A `group.revoke` whose digest is not standing.
- An entry after the founding one whose result equals the prior state
  apart from `seq`. A `group.policy` entry with the same policy that
  keeps every standing grant is such a no-op. One with the same policy
  that keeps fewer grants changes the state and is valid: it voids the
  rest.

There are no tombstones. A digest that was revoked or voided may be
delegated again, under the `delegate` rule. That is a new issuance of
the same body, and the state alone is enough to continue replay.

The roster rules (§7) and the guards (§8) then apply to the result.

---

## 7. Roster

A principal is a member XID. Keys are how a principal approves. Several
keys on one member are several devices of one principal. Approvals are
counted per member XID, not per key.

- A key appears under at most one member.
- A member key is never the witness key or the exit key, and the exit
  key is never the witness key. An entry whose resulting state breaks
  either rule is rejected.
- The log asserts that a key speaks for an XID. It does not prove it.
  The quorum that admitted the member vouches for that link. A relying
  party that wants more resolves the member's own XID document. The log
  verifies without resolving any member's document, online or offline.

A member's key change is a `group.roster` entry. The group approves it,
and the role and key guard (§8.3) applies. A member cannot re-key its
own seat alone: a holder of a copied key could then sign a rival
rotation first.

Roles are labels with no built-in order. A member may hold several.

On the wire `xid` is 32 bytes. In v1 it is the member's XID. A later
profile can put a group-scoped identifier there for members who should
not be linkable across groups, without changing these bytes. That
belongs with private logs and is not in v1.

---

## 8. Authorization: quorum-v1

An entry is approved when approvals (§4.4) come from enough distinct
members who hold `role` in the state before the entry. With `n` such
members, enough is:

| `k` | Needed |
|---|---|
| a number | that number |
| `"majority"` | `floor(n/2) + 1` |
| `"all"` | `n` |

A number goes stale as the roster grows. A group declared as "everyone
agrees" and written as `k: 2` is 2-of-9 seven members later. The two
named forms are recomputed from the roster at every entry.

| Entry | Rule |
|---|---|
| `group.found` | its own `policy` rule, against its own roster |
| `group.roster` | `roster`, plus the role and key guard (§8.3) |
| `group.policy` | `policy` |
| `group.delegate` | `delegate` |
| `group.revoke` | `revoke` |

An absent `delegate` or `revoke` rule makes that action unavailable. A
`group.delegate` entry signed by every member still fails when the
policy has no `delegate` rule.

The proposer is a member and signs. Its signature counts like any
other.

No failure falls back to a single administrator.

### 8.1 Founding

The founding entry has no state before it, and every one of its keys
is an added key. It is counted by its own rule, and it is the only
entry that is.

- It is signed by every key in its roster (§8.5).
- A member of the founding roster counts once toward the entry's own
  `policy` rule when it holds that rule's role in the founding roster.
- Since every key has signed, the rule is met exactly when the lockout
  guard (§8.4) passes.

A founding entry with one owner, one key, and `policy: 1 of owner`,
signed by that key, is approved. One whose `policy` rule is
`2 of owner` with a single owner is rejected by the lockout guard. One
that lists three members and carries the signatures of two is rejected
for the missing signature. A founder cannot name a member who has not
agreed.

### 8.2 The policy rule is the root

Whoever can pass the `policy` rule controls the group. A `group.policy`
entry can rewrite every other rule, replace the witness and the exit
key, and void every grant. A high threshold on `delegate`, `revoke`, or
`roster` does not bind the members who can pass `policy`. With
`policy: 1 of admin` and `delegate: 2 of owner`, one admin can replace
the policy with `delegate: 1 of admin` and then delegate alone. That is
valid.

The root is changed only by the root. Changing the `policy` rule needs
the `policy` rule as it stood before the entry. So does any
`group.roster` entry that changes who holds its role or what keys they
have. Members who cannot pass the rule cannot change it or its holders.

An authorized change may hand power to members who could not pass the
rule before. Two owners under `policy: 2 of owner` can lower it to 1,
and then either governs alone. Three owners under `majority` can have
two of them drop the other signer and the third, and the one who
remains governs alone. Both are valid. The members who could pass the
rule chose it.

The other rules are protected against roster edits by §8.3 and are
subordinate to `policy`. A group that wants an action to be harder than
a policy change cannot have that in v1.

Advice to tooling: warn when another rule is stricter than `policy`.
The stricter rule gives less protection than it appears to.

### 8.3 Role and key guard

Roles have no order, so "you cannot grant a role above your own" is
restated without one.

A role `R` is **affected** by a `group.roster` entry when the set of
members holding `R` differs between the state before and the state
after, or when a member who holds `R` in both has a different set of
keys. Dropping a member affects every role that member held.

A `group.roster` entry must satisfy, in addition to the `roster` rule,
every rule that names an affected role. Each is judged against the
state and the policy before the entry.

Through a roster change, the power to pass a rule is gained only by
passing that rule. An admin under `roster: 1 of admin` cannot mint
owners when `policy` is `2 of owner`. The same admin cannot put its own
key on an owner's seat.

### 8.4 Lockout guard

An entry is rejected when, in the resulting state, for any rule:

- its role has no holder, or
- a numeric `k` is zero or greater than the number of distinct members
  holding the role, or
- the number of members the rule needs is greater than 48.

All three always apply, to every kind of entry, the founding entry
included.

The third keeps every rule within the signatures one entry can carry.
`"all"` therefore allows at most 48 holders, and `"majority"` at most
95. A roster entry that would add the 96th holder of a `"majority"`
role is rejected.

What the guard promises: each rule, taken alone, can be met by one
entry. It does not promise that several rules can be met together. A
roster entry that changes owners under `roster: 40 of admin` and
`policy: 40 of owner`, with no member in both roles, would need 80
approvals and cannot be carried. The `policy` rule alone can always be
met, so the group repairs such a combination with a `group.policy`
entry.

### 8.5 Acceptance

- Every added key signs its entry, whatever roles its member holds. In
  a founding entry that is every key.
- A member who gains a role in a `group.roster` entry signs that entry
  with at least one key it holds after the entry.

Nobody is on the roster without agreeing to it, and no key is on the
roster that has not signed. So no key ever counts toward a rule before
it has been shown to work, whichever entry later makes its role matter.

A member who gains a role may sign with an old key that it keeps or
with an added one. Signed with an old key that it keeps, that one
signature is the member's consent and also its approval for the roles
it already held. A sole admin under `roster: 1 of admin` who gives
itself a new role and signs with the key it already had, which the
entry leaves on its seat, has approved and consented.

A key that the same entry removes from the member is not that member's
consent. It is still an old key, and its signature still approves
(§4.4). Owner A holds keys K1 and K2. An entry removes K1 from A and
gives A the role `admin`. Signed for A by K1 alone, the entry has A's
approval as an owner and lacks A's consent, and it is rejected. Signed
for A by K2, or by both, it has A's approval and A's consent. A key
that is being removed may be one that was copied, and its holder does
not speak for what the member takes on.

A signature by an added key is consent and nothing more. With
`roster: 2 of owner`, an entry that adds a new owner and is signed by
one existing owner and the new member is not approved. An entry that
adds key X to owner A's seat, signed by owner B and by X, has one
approval, not two.

Adding a member needs the member present, with a key, at the time of
the entry. The flow is invite, accept, admit.

One exception, stated plainly: a `group.policy` entry can change what a
role is able to do, and it asks no fresh consent from the members who
hold that role. A member agrees to join a group whose root rule can do
that. A member who does not want a new power can ask to be dropped.

### 8.6 Expiry

An approval cannot be withdrawn. Without a limit, a proposal one owner
signed and abandoned could be completed months later by a second
signature, including one from a key stolen in the meantime.

Every entry after the founding one carries `exp`. A receipt whose time
is later than `exp` is not a settlement record (§9). An expired
proposal is dead. Its signers sign a new one if they still want it.
Silence and lapse never approve. An approval is a signature over one
entry's `sign_digest` and cannot be reused on another entry.

An entry settled in time stays effective. A verifier that replays the
log long after `exp` reaches the same result.

### 8.7 Lost keys

A member who loses a key is re-keyed by the other holders: a
`group.roster` entry under the `roster` rule and the role and key
guard, signed by the new key. The entry does not need the lost key, and
once it settles, the lost key approves nothing at any later sequence.

For later sequences that holds at once. For earlier ones it holds for
each verifier from the time that verifier verifies the re-keying entry.
The lost key is still a key of the roster in every state before the
re-keying, and it can still sign a second entry at one of those
sequences. To a verifier that has verified the re-keying, its approval
there is no longer live, it is no longer a proposer's key, it no longer
gives its member's consent, and it cannot be added again by an entry
beside the chain, and evidence that needs it for any of these is
retired (§9.2).
A verifier that has not verified the re-keying cannot know of it. To
that verifier the lost key, with the other keys of a quorum of its time
and the witness key or the exit key of that time, can still settle such
an entry. A key that was copied and not lost is in the same position.
So a group publishes a re-keying promptly.

When too few holders are left to meet a rule, that rule cannot be met
and nothing lowers it. The group keeps its last state. Live grants run
to their expiry, and a head can still be signed. A stranded `roster`,
`delegate`, or `revoke` rule can be replaced by a `group.policy` entry
while the `policy` rule can still be met. If the `policy` rule itself
is stranded, the group cannot recover, and its members found a new
group under a new XID. v1 has no recovery path that bypasses a rule,
because any such path is a second, weaker rule.

Advice to tooling: say when a rule has no slack, so that one lost
member strands it. That is always so for `"all"`, and for a role with
one holder. A sole owner should list two keys held in different places.

Advice to members: destroy a key once it has been rotated out, where
you still have it (§9.2).

---

## 9. Settlement: witness-v1

Approval is not settlement. An entry is effective only when it is
valid, approved, and settled. A witness records one successor per
predecessor.

```
receipt = Ed25519(
  "identikey/group/settle/v1" 0x00
  || xid || seq:u64 || entry_hash || time:u64 )
```

`time` is the witness's clock at settlement.

The **admissible key** for an entry is the witness key of the policy in
force before the entry. For the founding entry it is the witness the
entry names. Where §9.4 allows, the prior policy's exit key is also
admissible, with its own label. Admissibility goes by sequence and not
by date. For an entry of the chain a verifier follows, the key stays
admissible whatever the chain does later. For an entry beside that
chain, a key the chain has since replaced no longer counts (§9.2).

A **settlement record** for an entry is any receipt that verifies under
an admissible key over that entry's transcript, with `time` not later
than the entry's `exp`. The founding entry has no `exp`, and any time
settles it.

- Several receipts for one entry are one settlement record, whatever
  their times, and whichever admissible key signed them. A retry by the
  witness is harmless. A bundle carries one receipt per entry, and
  which one it carries does not change replay.
- Receipt times are never compared with each other, with a parent's
  receipt, with a head, or with the verifier's clock. A receipt dated
  after the verifier's clock settles its entry. The 60-second rule of
  §10 is for heads only. The time dates the entry for a reader. It is
  the witness's statement and is not part of the state digest.
- An approved entry with no settlement record is **pending**. State
  stays at the predecessor. A founding entry with no settlement record
  is pending with no state, because it has no predecessor. A receipt by
  another key, or one whose transcript names another group, is not a
  settlement record.
- A receipt on an entry that fails validation is not a settlement
  record. It is evidence of a faulty witness, and it does not block a
  valid entry at that sequence.
- Given two approved entries with one parent and one settlement record,
  the entry with the record is effective and the other is rejected, in
  either arrival order.
- Two settlement records for different entries at one sequence freeze
  a verifier at the predecessor when both count for it (§9.3). A record
  counts when it is not retired evidence and the bundle's chain reaches
  the verifier's stored record, its tip or the entry of its head (§9.2,
  §14.1). Between two records that count,
  the order in which a bundle lists them does not choose. Which records
  count can depend on which entry the verifier verified first (§9.2,
  §9.4).

An honest witness validates an entry before it signs, and signs at most
one entry per `(xid, seq)`. That holds for as long as it has the key:
while it is in office and after the group has replaced it.

### 9.1 What the witness is trusted for

`witness-v1` is one operator at a time. A v1 verifier trusts it for
three things: ordering, its clock, and currentness.

For a verifier, the trust in a witness key ends when that verifier has
verified the entry that replaces it. From then on a receipt by the
replaced key counts only on the entries of the verifier's own chain,
which that key settled while in office. Beside the chain it is retired
evidence, and a head by it authorizes nothing new: a bundle that ends
in the old prefix is refused for the tip, and with the whole log the
head is over an earlier entry (§9.2, §10).
A verifier that has not verified the replacement still trusts the old
key. That is every verifier on first contact, and every verifier that
is behind.

What a witness key cannot do by itself, whatever it signs: author an
entry, change the roster or the rules, issue or restore a grant, or
make an entry effective that lacks its approvals. The hosted witness
cannot take a group over. That is a statement about a witness key
alone. A witness key together with the keys of a quorum can do more.
Against a verifier that has not verified their replacement, that
includes a replaced witness key and the keys of a quorum whose members
have since been dropped or re-keyed (§9.2).

What a dishonest witness can do:

- **Refuse.** It settles nothing. The exit key answers this (§9.4).
- **Backdate.** A receipt's time is the witness's word. An approved
  entry that was never settled stays settleable by a dishonest witness
  after its `exp` has passed in the world. Expiry protects against an
  honest witness completing a stale proposal. It does not bind a
  dishonest one, and this standard does not detect the backdating.
- **Freeze.** If two approved entries exist at one sequence, it can
  settle both, or settle one while the exit key settles the other. It
  cannot invent the second entry. Keys that met the rule at that
  sequence must have signed it. A verifier that has verified the
  replacement of that witness, of enough of those keys, or of the key
  that proposed the entry, ignores the second entry (§9.2).
- **Hide.** It can sign a fresh head over an old entry and so conceal a
  later revocation from a verifier that has not seen the later entries.

### 9.2 Replaced keys

A receipt is checked under the witness key of the policy before its
entry (§9). A rule is checked against the roster before its entry
(§4.4, §8). Both go by sequence. Neither asks when a signature was
made, and a verifier could not tell if it asked. So a key the group has
replaced can still sign, at any later time, something that checks
against the sequences where it was good. That is true of a member key,
a witness key, and an exit key.

This section says what such a signature is worth. To a verifier that
has verified the key's replacement it is worth nothing, for as long as
the key stays replaced on that verifier's chain. A verifier that has
not verified the replacement cannot know of it, and is still exposed.

A verifier **has verified** an entry, here and wherever this standard
speaks of a replacement that a verifier has verified, when its stored
tip is at that entry or past it on the same chain. Checking a bundle
that is then rejected stores no tip and does not count. A tip that the
caller gave the verifier counts like one the verifier stored itself.

The rule below is stated on the chain of the bundle in hand, and the
stored tip is what holds a verifier to that chain. So a verifier with
no record is also protected in any one call whose chain runs past the
replacement: given the whole log, with an old key's rival beside it, it
ignores the rival. What it lacks is the tip. It can be given a chain
that ends before the replacement, and it cannot tell.

**The second check.** A rival (§13) is **below the end** of the chain
when its sequence is not past the chain's last settled entry. It has a
settled entry of the chain beside it. An unreadable entry of the chain
is never one of its settled entries, established or not: when the walk
stops at an unreadable entry, the last settled entry is the one before
it. Such a rival is checked like any
entry against the state at its parent, and then a second time against
the **end state**: the state at the chain's last settled entry. All
four of these hold, or the rival is **retired evidence**.

1. *The settling key is still in office.* The key that signed the
   rival's receipt is, in the end state, `policy.witness.key` for a
   receipt by the witness, and `policy.exit` for an exit receipt. Keys
   are compared by their encoded bytes (§2.2). An end state with no
   `exit` has no exit key in office. A key that was the witness and is
   now the exit key is not in office for a witness receipt, nor the
   other way round.
2. *The approvals are still held.* Every rule the rival had to meet is
   met again when only live approvals are counted. An approval that
   the first check counted toward a rule (§4.4) is **live** for that
   rule when, in the end state, its member is a member, holds the key
   that signed, and holds the rule's role. Keys are compared by their
   encoded bytes. A signature the first check did not count toward a
   rule is not counted toward it here. The
   rules are the ones the first check applied. For a readable entry
   they are the rule for its kind and each rule the role and key guard
   adds (§8.3). For an unreadable entry there is one, the `policy` rule
   (§15). Each rule's role, and the number of members it needs, are
   still taken from the state before the rival. A member counts once
   per rule, when at least one of its approvals is live. A rule that
   applied for more than one reason, as the rule for the kind and under
   the guard, is one rule and is met once. Two rules that name the same
   role are two rules.

3. *The other signatures the rival needed are still held.* Two kinds
   of signature are required apart from any rule.
   - The proposer's. The `actor` key (§4.4, and check 2 of §15 for an
     unreadable entry) is, in the end state, a key of the member that
     held it in the state before the rival. The proposer need hold no
     role, there or here.
   - A member's consent to a role it gains in a `group.roster` entry
     (§8.5). The consent is given again when only two kinds of
     signature are counted: one by an added key (§4.4) on that member's
     seat after the entry, and one by an old key that the entry leaves with the member and
     that the member still holds in the end state. The member need not
     still hold the role. There is one consent for each member that
     gains a role, and each is given again. An unreadable entry
     has no consent the verifier can read, and this point does not
     apply to it.

4. *Every key the rival adds that the chain has named is still held by
   the member the rival gives it to.* Every added
   key signs its entry (§8.5), so an added key's signature is one the
   rival needed. The chain **names** a key in a state when the key is a
   member's key, the witness key, or the exit key of that state. An
   added key of the rival that the chain names in any state, from the
   founding entry to the end state, is in the end state a key of the
   member the rival gives it to. That is asked whether or not the chain
   ever replaced the key: a key the chain names for one holder is not
   let through as another's. An added key that the chain names in
   no state is not tested: it is a stranger's key, and its signature
   uses nothing the group ever gave it. This part does not apply to an
   unreadable rival, in which the verifier cannot tell which keys are
   added and needs no signature from them (§15).

The four parts cover every signature the first check required: the
receipt, the approvals each rule needed, the proposer's, each consent,
and the signature of each added key. So the test is whether the rival
could stand on keys that the end state still gives to the same holders,
with strangers' keys let through. A signature the rival did not need,
by an old key that is no longer held, does not make it retired
evidence.

Of the chain's states after the rival's parent, parts 1 to 3 read the
end state alone. Part 4 also needs the set of keys the chain has named.
A verifier builds that set for each bundle as it walks the bundle's
chain. It is not part of the stored record. It is a set of keys and
nothing else: when a key was named, and for whom, is not kept.

Retired evidence is ignored, like a rival that fails any other check.
It is not a settlement record beside the chain's entry, and it does not
establish an unreadable entry. The bundle is not rejected for it, and
nothing is stored.

A rival whose parent is the chain's last settled entry is not below the
end. It gets no second check, because the end state is the state at its
parent. The entries of the chain get no second check either. A chain is
judged entry by entry, each against the state before it, and that is
replay (§6).

Apart from that set, the second check reads the end state and nothing
between. A witness key or an exit key that the group replaced and later
named again is in office in an end state that names it. A member who
was dropped and later admitted again with the same key and role has a
live approval.

**The tip comes first.** The second check is only as good as the chain
that gives the end state. A chain that ends before a key was replaced
shows that key still in office. So a bundle shows a finding only when
its chain has the verifier's stored tip among its settled entries
(§10, §14.1). A bundle whose chain stops short of the tip, or is
another chain, shows no conflict and no unsupported sequence, whatever
its rivals hold. It is then refused for the tip, with one exception: a
chain that ends at the entry before the tip, in a bundle that carries
the tip as a rival that extends the chain, is accepted with a head
that is not current (§13, §14.1). A verifier with no stored tip and no
stored head has nothing for a chain to reach, and every bundle may show
it a finding.

Together the two give this. Once a verifier has verified the entry that
replaces a key, nothing that key signs later makes a finding for the
verifier or moves it to another chain. That holds for a signature of
any kind on an entry beside the chain, below its end: a receipt, an
approval, a proposal, a consent, or the signature of an added key on an
entry that others approved. The key authorizes something new only if
the group gives it back: an entry at the end of the verifier's chain,
approved and settled by the keys in office there, that names it
again. The
key's signatures still count on the entries of the verifier's chain,
which it settled or approved while in office.

**An example.** Owners A, B, and C found a group with every rule
`2 of owner`, witness W, and exit key X. At sequence 1 a grant is
delegated. At 2 a policy entry replaces W with a new witness, keeps the
grant, and changes nothing else. At 3, D and E join as owners. At 4, A
and B are dropped. At 5 a second grant is delegated, and the new
witness signs a fresh head over 5.

Take a verifier that has verified the log to 5, so its stored tip is at
5.

- **W alone.** W can still sign a head over the state at 0 or 1, and a
  receipt, with any time, on any approved entry at 1 or 2 that was left
  unsettled. The head is never current for this verifier. With the
  whole log it is a head over an earlier entry and authorizes nothing
  (§10). With a bundle that ends at 0 or 1, the bundle lacks the tip
  and is refused. The receipt makes a rival at 1 or 2. W is not the
  witness in the end state, so the rival is retired evidence.
- **A's and B's old keys with W.** They can sign and settle a second
  entry at 1 or 2, of a kind v1 knows or of one it does not. As a rival
  beside the group's log it is retired evidence three times over: W is
  not in office at 5, A's and B's approvals are not live at 5, and
  whichever of them proposed it is not a member at 5. Their own chain from
  sequence 1 lacks the tip and is refused.
- **A's and B's old keys with X.** X is still the exit key at 5, so the
  first part of the second check holds for a witness-only replacement
  they settle with an exit receipt at any sequence from 1 to 4. The
  second part fails, and so does the third. `2 of owner` needs two live approvals, and neither
  A nor B is a member at 5. The rival is retired evidence. Had only A
  been dropped, B's approval would be live and one live approval would
  still not meet the rule. With X they need no witness, which is why
  the approvals are what a group retires when it cannot replace X in
  time.
- **Any of these in a shorter bundle.** A bundle that ends at 1, with
  the second entry as a rival, has an end state in which W, A, and B
  are all in office. Its chain lacks the tip, so it shows no finding,
  and it is refused for the tip.

Now take a verifier whose stored tip is at 1, or one with no record.
It has not verified the replacement of any of these keys, and to it
they are in office.

- *Freeze.* Given the log to 1 with the second entry as a rival beside
  the entry at 1, it stores a conflict. The end state is the state at
  1, where W, A, and B are in office, so the rival passes the second
  check. Had the group's entry at 1 itself replaced a key the rival
  needs, the rival would be retired evidence in that bundle, and the
  freeze would take the log to 0 with both entries as rivals (§14.1). A
  freeze is permanent for the verifier that stores it (§9.3).
- *Stop.* Given an established entry of a kind no v1 verifier
  implements, made the same way with W, it stores unsupported at that
  sequence and reports that for the group from then on (§15). X cannot
  do this: an exit receipt does not establish an unreadable entry.
- *Fork.* Given their own chain from sequence 1, under a witness of
  their choosing and with a fresh head by it, it accepts. It stores
  their head and their tip, and from then on it refuses the group's
  real log (§10). With X they need no witness for this: a witness-only
  replacement settled by an exit receipt names the witness of their
  choosing (§9.4).
- *Hide.* Given the log to 1 with a fresh head by W, it accepts, and
  sees none of what came after.

None of these needs a current member or the current witness. The `exp`
of such an entry and the time on its receipt are whatever the signers
write, so expiry (§8.6) limits none of it.

**What the rule costs.**

- *A real equivocation can go unseen.* A witness that settles two
  entries at one sequence does it with a key that is in office. A
  verifier shown both before that witness is replaced stores the
  conflict. A verifier that first verifies a chain on which the witness
  has been replaced, and is shown the other entry afterwards, ignores
  it. So does one on whose chain the approving members were since
  dropped or re-keyed, or the proposer was, or a key the other entry
  adds was named and then replaced. Two verifiers can then stand differently, one
  frozen and one following a chain, and v1 has no way to tell them.
- *The rule serves whichever chain a verifier is on.* A verifier that
  was led onto another chain while it was behind reads the end state
  from that chain. When that chain drops the group's real members or
  replaces its witness, the group's real entry at the sequence where
  the two part is retired evidence to that verifier, and showing it
  does not freeze the verifier. The group's real log is refused by it
  for the tip. That refusal is what a caller sees.
- *A stored finding stays.* The rule works forward for each verifier. A
  conflict or an unsupported sequence that a verifier stored before it
  verified a replacement is not lifted by the replacement (§9.3, §15).
- *A finding depends on how it is shown.* A verifier with a stored tip
  takes a finding only from a bundle built on the chain of that tip. Two
  settled entries at one sequence that reach it in any other bundle show
  it nothing, though no key has been replaced (§14.1). And whoever has a
  chain of settled entries that runs past the replacement of a key can
  show that chain to a verifier on first contact, and the rival that
  depends on the key is ignored.

**What limits the rest in v1.**

- An honest witness never signs a second receipt at a sequence, in
  office or after it is replaced (§9). The freeze, the stop, and the
  fork by way of W need W's key in dishonest hands: a dishonest
  operator, or a thief. By way of X they need X in the same hands as
  the members' old keys.
- A past quorum's keys alone settle nothing.
- A verifier keeps the highest head it has accepted and the tip of the
  longest chain it has verified, and never goes back (§10). A verifier
  that stays in step with a group is behind for a short time only.
- A verifier need not start from nothing. A caller that has learned a
  sequence and an entry hash of the group from a source it trusts, for
  example when a relying party was bound to the group, may start the
  verifier with a record that holds that tip and nothing else. The
  verifier then refuses every chain that lacks that entry and takes
  findings only from chains that have it. How the caller learns the tip
  is outside this standard.
- A verifier meeting a group for the first time should fetch from more
  than one place.

These reduce the exposure of a verifier that is behind or on first
contact. They do not remove it. Removing it needs a place every
verifier can check (§9.5).

Advice to owners, on a key that is lost, copied, or no longer trusted:
replace it, and get the entry that replaces it to the group's relying
parties. A member key is replaced by re-keying the seat (§8.7). A
witness key is replaced by a `group.policy` entry, through the exit
path when the witness will not settle its own replacement (§9.4). An
exit key is replaced by a `group.policy` entry that names another. The
replacement protects a verifier from the moment that verifier verifies
it, and not before.

Advice to witness operators, to members, and to the holders of an exit
key: a witness that has been replaced destroys its key, a member whose
key has been rotated out destroys the old key, and the holders of an
exit key that has been replaced destroy it. A destroyed key cannot be
used against a verifier that is behind. The advice helps where every
copy of the old key is in fact destroyed, and nobody can verify that.
No statement in this standard rests on it.

Advice to owners: a witness that is replaced through the exit path
(§9.4) takes no part in its own replacement and may not know of it. It
may go on signing heads over the old prefix in good faith. Tell it,
where you can.

### 9.3 Freeze

Two settlement records for different entries at one sequence freeze the
group at the predecessor, whichever admissible keys signed the
receipts. A second record that is retired evidence to a verifier is not
one for that verifier (§9.2). In v1 a freeze is permanent for a
verifier that has stored it. No later entry, receipt, or witness
replacement clears it. That includes a replacement that would have
retired one of the two records, had the verifier verified it first.

A freeze is a fact about a verifier. Each verifier that has verified
both records in one bundle is frozen. One that has not carries on, and
one to which the second record is retired evidence carries on.

- A verifier that has verified both records stores the conflict (the
  XID, the sequence, both entry hashes) as durably as its highest head.
  Both records are entries of one bundle, verified in one call (§14.1).
  It reports conflict for that group from then on, across restarts, and
  whatever it is given later.
- A verifier stores one conflict. A conflict verified later at a lower
  sequence replaces it. One at the same sequence or a higher one does
  not. A conflict and an unsupported finding (§15) are stored side by
  side, and §14.1 says which of them is the verdict.
- Under a known conflict no grant is live and nothing new is
  authorized. What was done before stays done.
- A verifier that has seen only one of the two records carries on along
  that one. v1 has no way to tell it. The anchor is that way.
- A verifier that was shown the two records in two separate bundles has
  not verified them together and stores no conflict. What it kept from
  the first bundle is a tip, which is a hash and not an entry. It keeps
  to the chain of its tip and refuses the other (§14.1).
- The members found a new group under a new XID, and relying parties
  bind to the new one.

A hosted witness acting alone can therefore end a group in one case:
the owners have left an approved entry unsettled at a sequence and then
approve a different one there. The witness of that sequence can settle
the first one at any later time. Once the group has replaced that
witness, the late receipt is retired evidence to every verifier that
has verified the replacement, and it freezes only a verifier that has
not (§9.2). A witness still cannot capture the group alone. A witness
key together with the keys of a quorum of an earlier sequence can do
more to a verifier that is behind or on first contact, and can show it
another chain (§9.2).

### 9.4 Exit witness

`policy.exit` is a second key, held by the group's owners, distinct
from the witness key and from every member key.

```
exit_receipt = Ed25519(
  "identikey/group/exit/v1" 0x00
  || xid || seq:u64 || entry_hash || time:u64 )
```

An exit receipt is admissible on one kind of entry only: a
`group.policy` entry whose resulting state differs from the prior state
in `seq` and in `policy.witness`, and in nothing else. So it keeps
every standing grant. The signing key is the prior policy's `exit`,
which the entry leaves unchanged. The `policy` rule still has to be
met. On any other entry an exit receipt is not a settlement record, and
the entry is pending.

A hosted witness that refuses service cannot hold the group. The exit
key cannot order roster, rule, or grant entries. After a witness
replacement settles, heads for that entry and for later ones are signed
by the new witness.

The guarantee is conditional. The exit works for every verifier when
the witness refuses and no other approved entry is outstanding at that
sequence. If the owners approved an ordinary entry there earlier and it
was never settled, a dishonest witness can settle that entry while the
exit key settles the replacement. Which of the two a verifier follows
depends on which it verifies first.

- A verifier that verifies the exit entry first follows it. The chain
  it follows has replaced the witness, so the witness's receipt on the
  other entry is retired evidence and is ignored (§9.2).
- A verifier that is given the witness's entry first follows that one,
  and refuses the group's log for the tip. Shown the exit entry as a
  rival on its own chain, it freezes when the exit entry passes the
  second check there: at the end of that chain the exit key is still in
  office, enough approvals by holders of the `policy` rule's role are
  still live, and the proposer still holds its key. That is so when the witness's entry and
  the entries after it on that chain change none of these. When that
  chain has named another exit key, or has dropped or re-keyed enough of
  those members or the proposer, the exit entry is retired evidence. The verifier ignores
  it and carries on along the witness's entry (§9.2).

Waiting for the earlier entry to expire does not help, because the
witness can backdate. So owners get an exit entry to the group's
relying parties quickly.

After the exit has settled, the replaced witness can still sign
receipts at that sequence and at every earlier one where it was the
witness. They are retired evidence to a verifier that has verified the
exit entry, and they count for a verifier that has not (§9.2).

Two different witness replacements at one sequence, each with an exit
receipt, are also two settlement records, and a verifier given both in
one bundle freezes. An exit leaves the exit key and the roster as they
were, so neither retires the other. Entries that follow one of them on
a chain can still retire the other, as for any rival (§9.2). When the
exit key and the approving keys are held by the owners of the day, that
is the owners' own fault. When they are an exit key and member keys
that have left the owners' hands, it is the case of §9.2, and the
group's answer is to name another exit key and re-key those members.

Note. The exit key is one key in v1, and this standard does not say
how the owners hold or share it. Replacing it is an ordinary
`group.policy` entry, settled by the witness in office. The exit path
cannot replace it. A replaced exit key settles nothing that counts for
a verifier that has verified its replacement (§9.2). A person who has
left the group and still holds the exit key in office can settle only a
witness replacement that the `policy` rule approved. The rule is the
one in force before that entry, at whichever sequence the entry is
made, and keys that met it then can sign at any later time. Once enough
of their members have been dropped or re-keyed, such an entry is
retired evidence to a verifier that has verified those changes. To a
verifier that has not, the holder of the exit key and those keys can
freeze the group or start another chain under a witness of their
choosing (§9.2). A group that cannot account for every copy of its exit
key names another.

Advice to tooling: say at founding that a group without `exit` depends
on its witness to leave its witness. Show an owner any approved,
unsettled entry at the current sequence before the owner approves an
exit, and say that exiting then is a risk to the group.

### 9.5 Anchor

`mech.anchor` is `"none"` in v1. The slot is reserved for an optional,
stronger level: one canonical store that every verifier can check for
the truth about a group.

Nothing in this section is a guarantee of v1. A reserved slot protects
nobody. These are the requirements a later anchor profile has to meet:

- **Currentness.** A verifier of an anchored group can learn the
  current head from the anchor, including on first contact, without
  trusting a witness the group has retired. That needs a way to find
  and trust the store that does not depend on the bundle the verifier
  was handed.
- **One answer.** The anchor says which entry is authoritative at a
  sequence. That is canonical selection. It is not the same as
  publishing every conflict: a second settled sibling can be withheld
  from any store. A profile that also wants conflicts published says
  how. With one answer per sequence, an entry made later at an old
  sequence with replaced keys (§9.2) is not the authoritative one, for
  a verifier on first contact as for any other.
- **Its own assumptions.** Which store, who runs it, how its answers
  are verified, and what happens when it is unavailable are all
  unspecified here. An anchor moves trust. It does not remove it.

What v1 does so that the later change is an upgrade and not a break:

- The mechanism slot exists, and a verifier fails closed on a value it
  does not know (§15).
- A group adopts an anchor with a `group.policy` entry that changes
  `mech.anchor`. To a v1 verifier that is an unreadable entry. Once it
  is established (§15), the verifier stops there, authorizes nothing
  further, and stores that fact for the group. A verifier that has
  stored it does not later check that group at the weaker level.
- That protection reaches only verifiers that have seen the adoption
  entry. A v1 verifier on first contact, shown only the prefix before
  adoption with a fresh head from the witness named there, accepts it.
- What an anchor would record is already the head's subject: the XID,
  the sequence, and the entry hash.
- The XID does not change when a group adopts an anchor.

---

## 10. Head and freshness

```
head = Ed25519(
  "identikey/group/head/v1" 0x00
  || xid || seq:u64 || entry_hash || time:u64 || nonce )
```

`nonce` is 32 bytes. All zero means the head answers no challenge.

- A head is signed by the witness named in the state at the head's
  sequence. After a settled witness replacement at sequence 7, a head
  over sequence 7 by the outgoing witness is refused.
- A verifier rejects a head whose time is more than 60 seconds ahead of
  its own clock.
- A head's **age** is the verifier's clock minus the head's time, and
  zero when the head's time is ahead.
- A head names an entry of the chain the verifier holds: its sequence
  is not past the last settled entry, and its entry hash is the entry
  at that sequence. A head that names anything else is rejected. A head
  over a pending entry is past the chain.
- A head that verifies is accepted, whatever its age. Age matters only
  to the freshness rule of an action.
- A verifier keeps the highest head it has accepted per XID. Heads are
  ordered by sequence, then by time. A head that verifies is stored
  when the verdict is accept or pending and it is higher than the
  stored head. A head that verifies and is lower than the stored one is
  accepted for this call and is not stored. Under any other verdict the
  stored head is left as it was.
- A verifier refuses a log that does not extend the stored head.
  The tip, below, is checked first. A record the verifier made itself
  has its tip at or past its head on the same chain, so a log that does
  not extend the stored head also lacks the stored tip and is refused
  for the tip. The head rule decides only for a record that holds a
  head and no tip.
- A verifier also keeps the **tip** per XID: the sequence and entry
  hash of the last settled entry of the longest chain it has verified
  for the group. When the verdict is accept, the tip is the last entry
  of the chain, or the settled rival that extends the chain when the
  bundle carries one (§13). When the verdict is pending, it is the last
  entry before the pending one, if there is one. The verifier stores it
  when it is higher than the stored tip, with or without a head. Under
  any other verdict the stored tip is left as it was.
- A verifier refuses a bundle that does not have the stored tip entry
  at the tip's sequence, either among the settled entries of its chain
  or as a rival that extends the chain. A verifier that has accepted
  a log ending in a revocation at sequence 2 has stored the tip at 2.
  It refuses the log that ends at 1, with no head or with a head over 1
  that the witness signed before the revocation settled.
- A bundle shows a finding only when its chain has the stored tip among
  its settled entries (§9.2, §14.1). A bundle whose chain does not
  shows none, whatever its rivals hold. §14.1 then takes it in order,
  and an earlier step may decide first: its bytes, a rejected entry of
  its chain, a finding the record already holds, or a settled rival
  beside a pending entry. Otherwise it is refused for the tip, unless
  it carries the tip as a rival that extends its chain. When the record
  holds a head and no tip, the same goes for the entry of the stored
  head.
- The tip is an entry hash. It is compared with the hashes of a
  bundle's entries and is never itself one of the two records of a
  conflict (§14.1).
- A new action needs a current head. A head is **current** when the
  verdict is accept (§14), the head is over the last entry of the
  chain, and no settled rival extends the chain (§13). Because of the
  tip, that chain is the longest valid chain the verifier has verified
  for the group: a shorter one is refused. A head over an earlier entry
  of the chain authorizes nothing, even when the same witness is still
  in office. "The state at the head" is therefore the state at the end
  of the chain.
- A verifier that sent a nonce requires it back, uses the answer once,
  and forgets the nonce after the answer or after 300 seconds. A
  verifier that sent none does not interpret the nonce.
- A bundle whose head fails a check above is rejected: the head's
  signature, its time, the entry it names, or the nonce. The verifier
  does not set the head aside and accept the log without it.
- Under a conflict or an unsupported finding, stored or merged from the
  bundle, the bundle is not refused for the tip and its head is not
  checked. The finding governs the verdict (§9.3, §15, §14.1), and the
  stored tip and head are left as they were.
- A log that verifies without a head that meets the caller's freshness
  rule authorizes no new action.
- A relying party that checks a grant in use requires a head no older
  than the grant's `head_age` (§11).

### 10.1 What a head does not give

A head says what the witness saw at a time. It does not order a relying
party's action against a later revocation. A party can read a fresh
head, a revocation can settle a moment later, and the party can still
act inside `head_age`. A nonce does not close that gap.

So v1 grants are delegation under bounded staleness, and nothing more.

- The holder of a grant acts in its own name, with its own key. A
  relying party that honors the grant accepts that a recent revocation
  or policy change may not be visible to it. The group chose `head_age`
  when it issued the grant.
- A bundle that predates a revocation or a policy change still
  verifies. A verifier refuses it when it has accepted a later head or
  has stored a later tip, or when the head's age is greater than
  `head_age`. Otherwise the verifier cannot know, and that is the
  staleness the grant declares.
- This standard gives no authority for an action whose effect outlasts
  the check: installing a durable binding, releasing a secret, or
  anything else that must be consumed once and ordered against a
  handoff. Such an action needs an ordered consume record. v1 defines
  none. A profile that wants one defines it, and it is a prerequisite
  of that integration.

### 10.2 The clock assumption

The test a verifier applies is on computed age: the head's age, by the
verifier's own clock, is not greater than `head_age`. That test does
not by itself bound real time.

The bound in real time is `head_age` plus 60 seconds: a revocation or
policy change that settled longer ago than that is visible to the
relying party. It holds only when all three of these hold at the moment
of the check:

- the witness is honest about what is current,
- the witness's clock is right, and
- the verifier's clock is within 60 seconds of real time.

The 60 seconds is an allowance for clock error in the real-time bound.
It is not added to the computed-age test. A head with a computed age of
60 seconds passes a `head_age` of 60. One with a computed age of 61
seconds fails it.

Checking a head's time does not establish the third condition. The
check against a future time only shows that one signed time is not more
than 60 seconds ahead of the verifier. A verifier whose clock runs an
hour slow reads an hour-old head as fresh. A stale signed head cannot
tell a verifier that its own clock is wrong. Without a synchronized
verifier clock, v1 gives no finite bound in real time. A relying party
keeps its clock synchronized by its own means. This standard defines no
protocol for it.

---

## 11. Grants

```
Grant := { "v": 1, "group": bstr, "holder": { * tstr => any },
           "scope": { "kind": tstr, * tstr => any },
           "nbf": uint, "exp": uint, "head_age": uint, "salt": bstr }

grant_digest = SHA-256( "identikey/group/grant/v1" 0x00 || dCBOR(Grant) )
```

The log carries the digest. The holder carries the body and presents
it. A public log then shows that a grant exists and not who holds it or
what it covers. A `group.delegate` entry never carries the body.

`group` is the XID. `v` is 1. The `salt` is 16 bytes. `head_age` is in
seconds and is at least 1. `nbf` and `exp` are Unix seconds. The map is
closed at its top level. `holder` and `scope` are open inside. The
presented body is canonical dCBOR: a relying party re-encodes what it
decoded and requires the same bytes, and the digest is over those
bytes. The body nests at most 16 deep, counted as §5.4 says, and a
profile that types `holder` or `scope` keeps the whole body within
that. A body that breaks these shapes is never live.

A grant is **standing** when its digest is in `State.grants`. A grant
is **live** for a relying party when all hold:

- the verdict on the log is accept (§14),
- its digest is standing in the state at the head,
- the presented body hashes to that digest, and its `group` is the XID,
- `nbf <= exp`, and `nbf <= now <= exp`,
- the head is current (§10), and its age is not greater than
  `head_age`, and
- the verifier has stored no conflict (§9.3) and no unsupported finding
  (§15) for the group.

A grant is checked only when the verdict is accept. Under pending,
conflict, or reject no grant is live, whatever its body says. Under
pending that includes a grant that stands in the state at the
predecessor, presented with a fresh head over the predecessor. A
bundle that ends at the predecessor does not carry the pending entry,
and the grant is checked under that bundle's verdict.

A policy change voids earlier grants unless it restates them in `keep`.
A revoked grant is refused once the relying party has stored a tip at
the revocation or past it (§10). From then on it refuses a log that
ends before the revocation, with or without a head.

`holder` and `scope` are typed by profiles. This standard does not
interpret them. A grant is not a Biscuit: there is no group key to root
one. Capability semantics at the relying service stay with
[`identikey-capability-v1.md`](identikey-capability-v1.md) or with the
scope's profile.

A grant is not a wrap. A keyspace replica asked for a wrapped key on
the strength of a grant refuses.

---

## 12. Unsettled proposals

A proposal that is not yet settled does not travel in a bundle. It is
the signed entry and its keys, checked against the state at the head.
It is approved or not, and it is pending until a settlement record
exists.

---

## 13. Transport

```
Settled      := { "op": bstr,             ; signed entry, §4.3
                  "keys": [+ Key],        ; one per signature, wire order
                  "by": "witness" / "exit",
                  "time": uint,
                  "receipt": bstr }       ; 64 bytes

LogBundle    := { "v": 1,
                  "entries": [+ Settled],
                  ? "rival": [+ Settled],
                  ? "head": { "seq": uint, "entry": bstr, "time": uint,
                              "nonce": bstr, "sig": bstr } }
```

The sorting rule of §5.2 covers bodies and `State`. It does not cover
a bundle: `keys` is in wire order, and `entries` is in sequence order.

A bundle is one canonical dCBOR item that nests at most 16 deep,
counted as §5.4 says. One that is not is rejected (`bundle-encoding`).
Its shape is then exactly the one above. A bundle that breaks any of
the following is rejected (`bundle-shape`):

- `LogBundle`, each `Settled`, and `head` are closed maps. Every key is
  text, and every key written above without `?` is present.
- `v` is the unsigned integer 1.
- `entries` is an array and is not empty. `rival`, when present, is an
  array and is not empty.
- In a `Settled`, `op` is a byte string, `keys` is an array and is not
  empty, `by` is the text `witness` or the text `exit`, `time` is an
  unsigned integer, and `receipt` is a byte string of 64 bytes.
- In `head`, `seq` and `time` are unsigned integers, `entry` and
  `nonce` are byte strings of 32 bytes, and `sig` is a byte string of
  64 bytes.

Both are rejections of the evidence. They name no sequence, and the
stored record stands unchanged.

What `keys` holds is checked with its entry and not with the bundle.
`keys` has one key per signature of `op`, in wire order. A `keys` of
another length, or an element that is not a `Key` (§2.2), rejects that
entry as presented, at its sequence (§4.4). In `rival` it makes the
rival one that fails a check, and the rival is ignored.

`entries` is the whole chain in order, from sequence 0, with no gap. A
bundle that starts later or skips a sequence is rejected.

`rival` carries settled entries that are not in the chain. A rival
either competes with an entry of the chain at the same sequence or
follows the last entry of the chain. Its sequence is its parent's plus
one. A rival with no parent, or whose parent is not a settled entry of
the chain, is ignored. Otherwise a verifier checks a rival exactly as
it checks a chain entry, against the state at its parent. A rival below
the end of the chain is then checked a second time, against the state
at the chain's last settled entry, and one that is retired evidence
fails (§9.2). That holds in every bundle. A rival that fails any check, or that is the chain's own
entry at that sequence, is ignored. It does not reject the bundle.

A rival that passes every check, its settlement record and the second
check included, is a **settled rival**. What it shows depends on what the chain has at its
sequence.

- **A settled entry.** The rival is a second settlement record there.
  Conflict, stored (§9.3, §14.1).
- **A pending entry.** The rival is the effective entry at that
  sequence and the chain's entry is rejected (§9). So the bundle is
  rejected. The verifier does not switch to the rival's branch. A
  caller that wants the effective state fetches the bundle whose chain
  has that entry.
- **No entry**, because the rival's parent is the last entry of the
  chain and every entry of the chain is settled. The rival is not a
  competitor. It is evidence of a longer chain. The verifier stores it
  as the tip (§10), and the bundle's own chain is not current: its head
  is not a current head, it authorizes nothing new, and no grant is
  live (§10, §11). The verdict is accept, with the state at the last
  entry of the chain. The verifier does not apply the rival.

Two settled rivals for different entries at one sequence are two
settlement records there, whatever the chain has at that sequence.
Conflict, stored.

Where the chain's entry at a rival's sequence is an established
unreadable entry, the verifier reports unsupported there (§15), and a
settled rival beside it does not make a conflict with it.

An unreadable rival is not checked this way. It gets the four checks of
§15, and below the end of the chain the second check of §9.2 as well.
Its parent is any settled entry of the chain, the last one included.
When it is established the verifier reports unsupported and stores it.
When any of the four checks fails, or it is retired evidence, the rival
is ignored, like any other rival that fails a check. It does not reject
the bundle, and nothing is stored.

A conflict and an unsupported sequence are **findings**. A bundle shows
a finding only when its chain has the verifier's stored tip among its
settled entries, or the entry of the stored head when the record holds
a head and no tip (§9.2, §14.1). In a bundle whose chain does not, a
settled rival beside a settled entry, two settled rivals at one
sequence, and an established unreadable entry, in the chain or as a
rival, show nothing and store nothing.

A bundle may show several of these at once, and the stored record may
already hold a finding. §14.1 gives the order: a bundle whose chain
lacks the stored tip shows no finding, every finding of any other
bundle is merged into the record, a stored or merged finding is the
verdict, and only a bundle and a record with no finding reach the
rejection for a settled rival beside a pending entry, the tip, and the
head.

A bundle has no size limit in this standard. A log only grows, and a v1
verifier replays from the founding entry (§5.1), so a long log is a
large bundle. A verifier may be given a cap on the bytes of a bundle. A
bundle over the cap is rejected (`bundle-too-large`). That is a
rejection of the evidence, like the rejection of a bundle that is not
canonical dCBOR, and it says nothing about the group. The stored record
stands unchanged. A stored conflict or unsupported finding still
governs the verdict, as it does whatever the verifier is given (§9.3,
§15, §14.1). Reading a long log from a starting point other than the founding
entry needs the trust anchor that §5.1 says v1 does not define.

`by` says which label and which key the receipt uses. `head.entry` is
the entry hash at `head.seq`.

A bundle is self-verifying. Any copy is as good as another: the OP, a
mesh hub, a git repository, a file. Where a bundle is served is a
deployment matter and is not authority.

---

## 14. Verifier

Input: the group XID, a bundle, the verifier's stored record for that
XID if any, the current time, and optionally a nonce, a grant body,
and a cap on the size of the bundle (§13).

Output, one of four:

| Verdict | Meaning |
|---|---|
| accept | the log verifies: every entry of the chain is valid, approved, and settled; with the state at the last entry, and the head when the bundle carries one |
| pending | an approved entry has no settlement record; state at the predecessor, and no state when the founding entry is the one pending |
| conflict | two settlement records at one sequence; state at the predecessor |
| reject | with the failing evidence |

Accept means the log verifies. It authorizes a new action only with a
current head (§10) that meets the action's freshness rule. An accepted
log with no head, with a head over an earlier entry, or with a settled
rival past its last entry (§13) authorizes nothing new. No other
verdict authorizes a new action.

Unsupported (§15) is a reject whose reason is the sequence the verifier
could not read. It is the one rejection that is about the group and
that the verifier stores.

Collection, discovery, and storage of bundles sit outside the verifier.

What a verifier stores per XID, all of it with the same durability:

- the highest head it has accepted,
- the tip: the sequence and entry hash of the last settled entry of the
  longest chain it has verified (§10),
- a conflict it has verified: the sequence and both entry hashes,
- a sequence it could not read (§15).

The record holds these four things. Its byte encoding is described in
§17, and the vector files there fix it. The bytes do not carry the XID.
The caller keeps one record per XID and gives the verifier the record
for the XID it names. Where §9.3 and §15 say the XID is stored, that is
how.

For each entry, against the state at its predecessor:

1. The signed entry is the exact bytes of §4.3 and within the size
   limit. Its body is canonical dCBOR and nests at most 16 deep (§4.1,
   §5.4).
2. For the founding entry, the entry bytes hash to the XID and there is
   no parent. For any other entry, `group` is the XID, `seq` is the
   prior `seq` plus one, and the one parent hash is the predecessor's
   entry hash.
3. The body meets the shape rules (§5.2).
4. The signatures check (§4.4) and the limits hold (§5.4).
5. The transition succeeds (§6) and the roster rules hold (§7).
6. The rule for the kind is met, with the role and key guard (§8.3),
   the lockout guard (§8.4), and acceptance (§8.5).
7. The verifier's own state digest equals the body's `state`.
8. The receipt is a settlement record (§9).

An entry that fails any of 1 to 7 is rejected, and a receipt on it
counts for nothing. An entry that passes them and has no settlement
record is pending.

A verifier takes the steps in order and reports the first that fails.
An oversized entry with a malformed body is reported as oversized,
because size is step 1 and the body's shape is step 3. Inside one step
the order is not fixed: for an entry that breaks two rules of the same
step, this standard does not say which is reported. The names are in
§17.1, and a vector names a reason only for a case whose first failing
step breaks one rule.

Three points fix which step a fault belongs to.

- Step 1 is everything about the signed entry as bytes: its envelope,
  its core map (`entry-core`), the number of parents its kind allows
  (`entry-parents`), and the encoding of its body.
- Step 2 is position and identity: a kind in the wrong position
  (`kind-position`), a first entry of a kind the verifier does not
  implement (`founding-unreadable`), a founding policy that names a
  mechanism or a visibility it does not know (`mechanism-unknown`), the
  XID, `group`, `seq`, and the parent hash.
- Step 2 reads `group` and `seq` this way, and no other:
  - Only an entry after the founding one is compared. A founding body
    does not carry `group` or `seq`. One that carries either has an
    unknown key, which step 3 reports (`shape-unknown-key`).
  - The two fields are compared each on its own. Step 2 compares
    `group` with the XID when the body is a map and the value under
    the text key `group` is a byte string of 32 bytes. It compares
    `seq` with the prior `seq` plus one when the value under the text
    key `seq` is an unsigned integer that fits in 64 bits. No other key
    of the map stops either comparison, a key that is not text
    included.
  - A field that is absent, or is not that shape, is not a fault of
    step 2. Step 3 reports it. A `group` of 31 bytes is never
    `group-mismatch`, and a `seq` that is not an unsigned integer is
    never `seq-mismatch`.
  - So a `group` of 31 bytes beside a wrong `seq` is `seq-mismatch`. A
    wrong `group` beside a `seq` that is text is `group-mismatch`. A
    wrong `group` in a map that also has a key that is not text is
    `group-mismatch`, because step 2 comes before the closed-map rule
    of step 3.
  - When both comparisons fail, either name may be reported. That is
    the rule above for two faults in one step.
- Step 4 needs the keys the entry adds before step 5 has applied the
  entry. They are the keys of the members in the founding `roster` or
  in `set` that are not old keys.

An unreadable entry does not go through steps 2 to 8. After step 1 it
gets the four checks of §15 and no others.

The walk stops at the first pending entry, and the entries after it are
not read.

Then, for the bundle, the verifier follows the order of §14.1: the
rivals, which evidence counts, the stored record, the tip, and the
head. A grant body, when
given, is checked only when the verdict is accept, against the state at
the head (§11). Under any other verdict no grant is live.

### 14.1 Order for a bundle

A bundle can show more than one thing, and so can a bundle and the
stored record together: a conflict, an unreadable entry, a chain that
lacks the tip, a head that fails. A verifier takes the steps below in
this order. The order is part of this standard. It decides the verdict
and what is stored, so two verifiers given the same input and the same
record give the same verdict and store the same record.

1. **The bytes.** A bundle that is over the cap, is not canonical
   dCBOR, or is not the shape of §13 shows nothing. The verifier goes
   to step 5 with the record as it was. If step 5 gives no verdict, the
   bundle is rejected for what was wrong with its bytes
   (`bundle-too-large`, `bundle-encoding`, `bundle-shape`).
2. **The chain and the rivals.** The verifier walks `entries` from
   sequence 0 and takes each entry through the eight steps above, or
   through the four checks of §15. The walk stops at the first entry
   that is rejected, that is pending, or that is unreadable and passes
   the four checks, and no entry after that one is read. Every rival is
   checked against the settled entries the walk reached (§13). The
   stored record is not consulted in this step. If the walk stopped at
   a rejected entry, the bundle shows nothing, whatever its rivals
   hold: the verifier goes to step 5 with the record as it was, and if
   step 5 gives no verdict, the bundle is rejected for that entry's
   reason, at its sequence.
3. **Which evidence counts.** Two tests decide what the bundle may
   show (§9.2).
   - *The chain reaches the record.* When the record holds a tip, the
     tip entry is one of the chain's settled entries, at the tip's
     sequence. When the record holds a head and no tip, the entry of
     the stored head is. A record that holds neither is reached by
     every chain. A tip that the bundle carries only as a rival is not
     reached. A bundle whose chain does not reach the record shows no
     finding: step 4 takes no conflict and no unsupported sequence from
     it, from its rivals or from an unreadable entry of its chain. Its
     rivals still count for steps 6 and 7: a settled rival beside a
     pending entry, or two of them, rejects the bundle at step 6, and a
     rival that extends the chain can be the tip at step 7.
   - *The second check.* Each rival below the end of the chain is
     checked against the end state, and one that is retired evidence is
     ignored (§9.2). In a bundle whose chain does not reach the record
     the check changes nothing, because a rival below the end counts
     only toward a finding.
4. **Merge the findings.** A bundle can show two kinds of finding. Both
   are merged into the record before any later step can refuse the
   bundle.
   - A **conflict**: two settled entries with one parent, both carried
     in this bundle and both verified in this call. They are the
     chain's settled entry and a settled rival, or two settled rivals
     (§13). When the bundle shows conflicts at several sequences, its
     finding is the one at the lowest. When it shows more than two
     settled entries at that sequence, the pair is the two with the
     lowest entry hashes, compared as bytes, so the order of `rival`
     does not choose. The finding is stored when the record holds no
     conflict. It replaces the stored conflict only when its sequence
     is lower. Otherwise the stored pair is kept.
   - An **unsupported sequence**: the sequence of an established
     unreadable entry, in the chain or as a rival (§15). When the
     bundle shows several, its finding is the lowest. It is stored when
     the record holds none. It replaces the stored sequence only when
     it is lower.
   - The record keeps both kinds. Storing one never removes the other,
     at whatever sequences they are.
   - At one sequence, an established unreadable entry and a settled
     entry beside it are not a conflict with each other, whichever of
     them is in the chain. Two settled entries at that sequence are
     still a conflict with each other, and it is merged like any
     other.
5. **A finding governs.** If the record now holds a conflict or an
   unsupported sequence, that finding is the verdict: conflict (§9.3),
   or reject with `unsupported` (§15). If it holds both, the one at the
   lower sequence is the verdict, and at one sequence unsupported is.
   No later step runs. The bundle is not refused for the tip, its head
   is not checked, and the stored tip and head are left as they were.
   This holds for every input, bytes that are over the cap or are not a
   bundle included.
6. **A settled rival beside a pending entry.** The bundle is rejected
   (`sibling-settled`, §13).
7. **The stored tip.** When the record holds a tip, the bundle has the
   tip entry at the tip's sequence, among the settled entries of its
   chain or as a rival that extends the chain (§10). A bundle that
   does not is rejected (`tip-rollback`). Several rivals may extend the
   chain, and the tip need be only one of them. A rival extends the chain
   only when the chain has no entry at the rival's sequence (§13). So a
   bundle whose walk stopped at an unreadable entry, and whose chain
   did not reach the tip at step 3, is rejected here. When the record
   holds no tip and holds a head, the log extends that head, and a log
   that does not is rejected (`head-rollback`).
8. **The bundle's head.** It is checked as §10 says. A head that fails
   rejects the bundle.
9. **The verdict.** Accept when the walk ended with every entry
   settled. Pending when it stopped at a pending entry. The head and
   the tip are stored when they are higher (§10). A grant body is
   checked only under accept (§11).

A rejection at step 1, 2, 6, 7, or 8 leaves the record as it was.

A bundle that reaches step 9 has a walk that ended with every entry
settled or stopped at a pending entry. A walk that stopped at an
unreadable entry either made a finding at step 4, which step 5 reports,
or belongs to a bundle that step 7 rejects.

**What a conflict is made from.** Both records of a conflict are
entries in the bundle in hand. The verifier checks the bytes, the
signatures, the parent, and the receipt of each in this call. The
stored tip is not such a record. It is an entry hash. A hash cannot be
checked for a parent or a receipt, and it does not say what entry came
before its own. So a verifier never makes a conflict out of the stored
tip and one entry of a bundle.

Take a verifier that accepted entries 0 to 1 with a settled rival R at
sequence 2, and so stored the tip at 2 (§13). A second settled entry E
exists at sequence 2.

- It is given entries 0 to 2 with E at 2. The chain does not reach the
  record: the entry at the tip's sequence is E and the tip is R. The
  bundle shows no finding, with R as a rival or without it, and at step
  7 it is rejected (`tip-rollback`). Nothing is stored.
- It is given entries 0 to 2 with R at 2, and E as a rival. The chain
  reaches the record. E is below the end and gets the second check
  against the state after R. When E passes, R and E are two settled
  entries whose parent is the entry at 1. That is a conflict at step 4.
  It is stored, and it is the verdict at step 5. When R replaced a key
  that E needs, E is retired evidence, and the verdict is accept.
- It is given entries 0 to 1 with R and E both as rivals. The chain
  does not reach the record, because the tip is carried only as a
  rival. The bundle shows no finding. At step 7 it has the tip as the
  rival that extends the chain, and the verdict is accept, with a head
  that is not current. A verifier with no record, given the same
  bundle, stores a conflict at 2.

From a hash the verifier cannot tell at which sequence two chains part,
or name the other entry there, and a conflict records both. So the same
holds wherever the second entry sits and however far back the two
chains part. The bundle that stores a conflict is built on the chain of
the verifier's tip and carries, as a rival, the other chain's entry at
the sequence where the two part. A verifier that is shown the two
records only in separate bundles does not freeze. It keeps to the chain
of its tip and refuses the other (§9.3).

Advice to callers: keep the bundle a tip came from. A caller that
wants to show a verifier a second record, or an unreadable entry
beside its chain, builds the bundle on that chain and adds the other
entry as a rival.

---

## 15. Unreadable entries

An entry is **unreadable** to a verifier when its kind is one the
verifier does not implement, or when it is a `group.policy` entry whose
`mech` or `visibility` is not the v1 value, decided as follows.

A verifier reads `kind` first. For a `group.policy` entry it then
decides whether the entry is unreadable, malformed, or readable, before
it applies any other shape rule, so that a later version's policy is
unreadable and not malformed. It looks up three things, in this order,
each by its text key, and looks at nothing else:

1. `policy`, in the body map.
2. `mech`, in the `policy` map.
3. `visibility`, in the `policy` map.

The v1 `mech` map is

```
{ "auth": "quorum-v1", "settle": "witness-v1",
  "anchor": "none", "release": "none" }
```

and "the bytes of the v1 map" are its dCBOR encoding, 59 bytes, with
the keys in the order `auth`, `anchor`, `settle`, `release`:

```
A4 64 61757468     69 71756F72756D2D7631
   66 616E63686F72 64 6E6F6E65
   66 736574746C65 6A 7769746E6573732D7631
   67 72656C65617365 64 6E6F6E65
```

The v1 `visibility` is the text `"public"`, which encodes as
`66 7075626C6963`. The body is canonical dCBOR (§4.1), so comparing a
value's bytes with these is the same as comparing the decoded value.

The verifier applies these tests in order and takes the first that
fits.

1. The body is not a map, or has no `policy`, or its `policy` is not a
   map. The entry is **malformed**.
2. `mech` is present and the encoding of its value is not those 59
   bytes, or `visibility` is present and its value is not the text
   `"public"`. The entry is **unreadable**. One of the two is enough,
   whatever the other is, and when the other is absent.
3. `mech` is absent or `visibility` is absent. The entry is
   **malformed**.
4. Both are present with the v1 values. The entry is **readable**, and
   it goes through §14 like any other.

So a `mech` with a fifth slot, with a slot left out, with another value
in a slot, with a key that is not text, or that is not a map at all is
unreadable. An unknown `visibility` in a policy with no `mech` is
unreadable. A policy with no `mech` whose `visibility` is `"public"` is
malformed. No other key of the body or of `policy` changes the
decision, whatever its type, and the closed-map rule is not applied
before it. A malformed entry is rejected as evidence, and nothing is
stored. It is reported by the shape rule it breaks: `shape-type` when
the body or `policy` is not a map, and `shape-missing-key` when
`policy`, `mech`, or `visibility` is absent.

A later version keeps both `mech` and `visibility` present in the
entry that adopts it. An adoption entry that leaves out both, or leaves
out one and gives the other its v1 value, is malformed to a v1
verifier, which does not then stop.

A founding entry that is unreadable is a group the verifier rejects.

The body of an unreadable entry is still canonical dCBOR and still
nests at most 16 deep (§4.1, §5.4). Both are checked in step 1 of §14,
and an entry that fails either is rejected as evidence. A later version
keeps within the nesting limit every entry it wants a v1 verifier to
stop at, its adoption entry included. The limits of §5.4 on signatures
by old keys and on added keys are not applied to an unreadable entry. A
later version may carry more of them, and a v1 verifier that rejected
such an entry would not stop where it should. The 65,536-byte limit is
applied, and it holds an entry to fewer than 874 signatures.

A verifier does not interpret the rest of the body of an unreadable
entry. It does not read `exp`. It checks what it can:

1. The bytes are a well-formed signed entry (§4.3), and its one parent
   is an entry the verifier has accepted for this group. Its sequence
   is that parent's plus one. It may arrive in `entries` or in `rival`.
2. Every signature verifies under the key supplied for it, no key
   appears twice, and the proposer's key is an old key and signed. A
   supplied key that is not an old key is not counted and is not a
   reason to reject, because the verifier cannot know which keys the
   entry adds.
3. The signatures by old keys meet the `policy` rule of the state
   before the entry.
4. A receipt verifies under the witness key of the policy before the
   entry, over that sequence and this entry's hash. The sequence in the
   receipt's transcript (§9) is the one from check 1, the parent's plus
   one. The verifier does not take it from the body.

The four checks are taken in order, and the first that fails is the one
reported.

Two more conditions come from §9.2. An unreadable rival below the end
of the chain gets the second check, on the receipt's key, on the
approvals that met the `policy` rule, and on the proposer's key, and
one that is retired evidence is ignored. And an unreadable entry, in the chain or as a rival, makes no
finding in a bundle whose chain lacks the verifier's stored tip, or the
entry of the stored head when the record holds a head and no tip
(§14.1).

When all four checks hold and neither condition rules the entry out, it
is **established**. Keys that met the `policy` rule at that sequence,
and the witness key of that sequence, have signed an entry this
verifier cannot read, and on the chain the verifier has verified those
keys are still in office. The group has moved past what this verifier
can read. For a verifier on first contact, or one that is behind, they
may instead be replaced keys whose replacement the verifier has not
verified (§9.2). It cannot tell the two apart, and it stops in both
cases.

- The verifier stops at the predecessor. It may report the earlier
  state as history. It does not skip ahead.
- It reports the group as unsupported from that sequence and authorizes
  no new action on the earlier state, which is no longer known to be
  current. No grant of the group is live.
- It stores the XID and the sequence, and keeps reporting this for the
  group whatever it is given later, with whatever head. It stores one
  sequence. A lower one established later replaces it, and a higher one
  does not. A conflict (§9.3) is stored beside it, and §14.1 says which
  of the two is the verdict.

When any of the four fails, the entry is rejected as evidence, like any
other invalid entry. For an entry in the chain that means the entry is
rejected at its sequence, and the bundle with it. For a rival it means
the rival is ignored, and the bundle is judged without it (§13).
Nothing is stored, and the verdict says nothing about the group. Without this, anyone who could hand a verifier a
bundle could stop that verifier for the group with a made-up entry.
With it, stopping a verifier takes keys that meet the `policy` rule at
some sequence of the log and the witness key of that sequence. Against
a verifier that has verified the log past the replacement of those
keys, they must be keys still in office at the end of its chain. Against
a verifier that is behind or on first contact, they need not be keys
the group still uses (§9.2).

Note. A later version that adds a kind approved under a lesser rule
than `policy` does not stop a v1 verifier for good. That verifier
rejects the evidence and falls back on head freshness, like any
verifier that has not seen a later entry. A group that wants v1
verifiers to stop for good adopts the new mechanism with a
`group.policy` entry, which the `policy` rule approves.

---

## 16. Relation to other standards

**Keyspace v1.** Unchanged. A keyspace v1 log written before this
standard replays to the same result. Group membership is not keyspace
membership. Group v1 does not wrap, release, or rotate a secret.

**Capability v1.** Unchanged. A grant is not a capability token.

**Group service v1.** [`identikey-group-service-v1.md`](identikey-group-service-v1.md)
says how a client talks to a registrar and a witness. It changes no
rule of this standard. The client in this workspace is
`crates/identikey-group-client` and `ikey group`. identikey-core hosts
the registrar and the witness.

**Forgejo CI owner proof v1.** That profile signs its own transcript
and takes a trusted prior checkpoint as input. Under this standard the
same decision is a grant with `scope.kind` `forgejo-ci-owner`, the
instance hostname, and the numeric organization id, and its trusted
inputs come from replay. The profile is to be reissued as a grant
scope. Installing an owner binding is a durable action, so a live grant
and a fresh head are not enough for it (§10.1). The reissue defines the
ordered consume record for that install.

**The identikey-core governance contract** (ADR-013 and
`identikey-core/openspec/specs/keyspace-governance/spec.md`). The
contract says approval, settlement, and freshness are separate facts,
unknown mechanisms fail closed, and there is no fallback to a single
admin. This standard keeps all three. "Amended in core" below marks a
requirement whose core text was changed to match this standard, in the
core change `align-governance-with-group-v1`, folded on 2026-12-02 with
an amendment to ADR-013. That change amended five requirements and
added one, "The governed actor may be a group", which says how each
core requirement reads when the governed actor is a group.

| Core requirement | Here |
|---|---|
| Explicit selectable governance | Implemented. The policy names four mechanism slots, unknown values fail closed, and the founding entry is the signed bootstrap. |
| Exact transition authorization | Implemented. A signature covers the kind, the group XID, the sequence, the parent, the action, and the resulting state digest. Distinct principals are counted under the prior policy. |
| Full governance handoff | Amended in core. Implemented for roster and policy, for the entries after the handoff. No group key exists, so no key has to be destroyed. The outgoing member keys are retired for each verifier when it verifies the handoff: an entry beside the chain, below its end, that needs a signature of theirs made afterwards is ignored, unless the chain has since given the key back to the same member, with the role where the signature is an approval (§9.2). A roster handoff does not replace the exit key. A handoff that is to end the outgoing holders' exit path names another exit key in a `group.policy` entry. A verifier on first contact, or one that has not verified the handoff, is still exposed to them. Alone they settle nothing. With the witness key or the exit key of that time they can freeze that verifier or show it another chain, and with the witness key they can stop it. |
| Optional predeclared recovery | Restricted. The only predeclared path is the exit key, and it replaces the witness and nothing else. Lost authority leaves governance unavailable, as the requirement allows. |
| Conflict and settlement semantics | Implemented by `witness-v1`. |
| Stable collective XID | Amended in core. The XID comes from the founding entry, and v1 binds no keyspace. |
| Governed collective action and identity control | Restricted to delegation. No group signing or authentication. Disclosure the requirement asks for: no party holds a whole secret, and ordering relies on one operator at a time. A replaced operator's key is still trusted by a verifier that has not verified its replacement, and by no other (§9.2). |
| Registry authority is independent of discovery | No Registry. The statement it requires: the ordering authority of `witness-v1` at a sequence is a single operator, the witness named before that sequence. A verifier that has verified the replacement of that key no longer takes its word beside the chain (§9.2). |
| Version cut rejects legacy administering | Deferred. No keyspace v1 log is migrated here. |
| Collective control evidence | Amended in core. There is no identity document, binding proof, or keyspace checkpoint. The evidence is the XID, the log, and a head. |
| Handoff phases are independently abortable | Restricted. v1 has no secret and no control key to put into effect, so the four phases are: prepare is the unsigned entry, authorize is its signatures, effect is empty, and activate is settlement. An entry is abandoned before activation by letting it expire. Amended in core to admit this restricted profile. |
| Finality gates secret release | Settlement half implemented. Release is `none`. |
| Adapter evidence is one transition | Implemented. Four verdicts, stated maxima, and every receipt and head commits to one entry hash. |
| Freshness witness for new authority | Restricted. v1 offers no group signing, authentication, identity control, or secret release. A grant's holder acts in its own name under the staleness bound the grant declares. A durable installation needs an action-bound, ordered consume, which this standard does not define. Amended in core to say that delegated use under a declared bound is outside "new authority". |
| Pre-activation effects are not current | Nothing is staged in v1. A pending entry has no effect on the state. A verdict of pending makes no grant live (§11). |
| Migration finality is the outgoing descriptor | A witness replacement is settled by the outgoing witness. The exit path is the exceptional recovery the predecessor policy already authorized. No incoming-readiness evidence is asked of the new witness, which is a restriction: a group can name a witness that never answers. It then leaves by the exit key, if one is configured and usable and no competing entry is outstanding. The outgoing witness key is retired for a verifier once it has verified the replacement (§9.2). |

The core amendments this table once waited on have landed. Group v1
still gives no collective control of an identity document: it has no
identity document, no binding proof, and no group signing key, and the
core contract now says so.

### 16.1 Why the XID is not a key

The core design gives a guild a dedicated inception key, an XID that is
the hash of that key, and a binding proof signed by it. A private key
cannot be shown to have been destroyed. A founder who keeps the
inception key can, after a full handoff, sign a second founding with a
different roster and a witness the founder controls. A verifier that
holds only the XID sees two founding entries that both verify, and can
tell them apart only with a checkpoint or a registry it already trusts.
Deriving the XID from the founding entry removes the rival founding.
The core decision that a guild XID is a stable identity distinct from a
keyspace lineage is kept.

It does not remove every rival chain. The keys that met the `policy`
rule in the founding roster, with the founding witness key or the
founding exit key, can at any later time settle a second entry at
sequence 1 and build another chain from it. A verifier that has
verified the group's log past the replacement of those keys ignores the
entry and refuses the chain. A verifier on first contact does not
(§9.2). That takes two kinds of key where the inception key was one. A founder who also holds the
founding witness key or the founding exit key has both.

---

## 17. Test-vector hooks

The vectors are in [`vectors/group-v1/`](vectors/group-v1/), one file
per slot named `<slot>.json`, written from fixed seeds by the generator
in [`crates/identikey-group`](../../crates/identikey-group)
(`cargo run -p identikey-group --features scenarios --example
group-vectors`). Each slot is one or more cases. A verifier that claims
conformance gives the expected result for every case.

A file is a JSON object with `format` (`identikey-group-v1-vectors/1`),
`slot`, `covers` (the row below), `seeds`, and `cases`. Byte strings are
lowercase hex. A key with seed `n` is the Ed25519 key whose RFC 8032 seed
is 32 bytes each equal to `n`, and `seeds` names those the cases use. A
case has a `name`, an optional `note`, `steps`, and for a byte-level slot
`intermediate`: named values (core map, entry bytes, `entry_hash`, XID,
`sign_digest`, signatures, assertion digests, signed entry bytes, state
bytes and digest, receipt and head transcripts, grant preimage and digest)
for finding where an implementation diverges. A name with no number
is a value of the last entry of the step's bundle. A number counts from
0: the signatures of that entry in wire order (`key_0`, `signature_0`,
`assertion_digest_0`), or the entries by sequence (`entry_hash_1`,
`receipt_1`, `state_digest_1`). A step is one call of the verifier of
§14:

- `input`: `xid`; `bundle`, a `LogBundle` (§13); `stored`, the stored
  record or null; `now`; `nonce`, or null when none was sent; `grant`, a
  grant body or null; `cap`, the size limit the verifier was given for
  the bundle, in bytes, or null when none (§13).
- `expect`: `verdict` is `accept`, `pending`, `conflict`, or `reject`.
  Accept has `seq` and `entry_hash` of the last entry, `state_digest`, and
  `head`. Pending has the `seq` of the entry without a settlement record,
  its `cause`, the predecessor's `state_digest` (null when the founding
  entry is pending), and `head`. Conflict has `seq`, the two `entries`
  ascending, and the predecessor's `state_digest` (null when the bundle's
  chain does not reach it). Reject has `seq`, `reason`, and
  `state_digest`. `seq` is null for a rejection of the bundle, of its
  head, or for the stored tip or head (`tip-rollback`,
  `head-rollback`). For `sibling-settled` it is the sequence of the
  pending entry. `state_digest` is the predecessor's state for
  `unsupported`, null when the bundle's chain does not reach that
  predecessor, and null for every other rejection. `head` is null or `{seq,
  entry_hash, time, age, current}`, `current` as §10 defines it. Then
  `grant`: null when no body was given, else `{live: true, digest}` or
  `{live: false, reason}`. Then `stored`, the record after the call.

The stored record is the dCBOR map `{"v": 1, ? "head": {"seq": uint,
"entry": bstr, "time": uint}, ? "tip": {"seq": uint, "entry": bstr},
? "conflict": {"seq": uint, "entries": [bstr, bstr]}, ? "unsupported":
uint}`, with `entries` ascending. `tip.entry` is the entry hash of the tip
(§10), 32 bytes. `conflict` and `unsupported` may both be present. §14.1
says which of them is the verdict, when a new finding replaces a stored
one, and that a bundle shows a finding only when its chain has the
stored tip. In a case of several steps, the record one step stores is
the next step's `stored`. Reasons, causes, and grant refusals are named by
the strings of §17.1. A verifier reports the first step that fails, and
this standard does not fix which rule is reported when one step breaks
several (§14), so in each case the first failing step breaks one rule.
A slot about replay alone, such as `replay-no-clock`, is
published as `verify` calls over one bundle, with the state digest at each
sequence in `intermediate`.

| Slot | Covers |
|---|---|
| `found-xid` | Founding entry bytes, `entry_hash`, and the XID. A rival founding entry is a different XID. |
| `sign-digest` | Core map, `sign_digest`, and a signature over it. A signature over `entry_hash` is rejected. |
| `signed-entry-bytes` | Signed entry with three signers. Assertion digests and wire order. Two signing orders give the same bytes. |
| `co-signers` | Proposer plus two other owners, each verified under its own key. Proposer absent is rejected. |
| `signature-unattributable` | One extra signature by a key outside the candidate keys. Rejected as presented. |
| `signature-same-key-twice` | Two signatures by one key. Rejected. |
| `key-weak` | An added key that is a small-order point, and one that is not a point. Rejected. |
| `key-non-canonical` | A witness key whose `y` is encoded as the field prime plus three. Rejected. |
| `signature-ml-dsa` | An ML-DSA signature. Rejected. |
| `key-tagged-form` | A member key, a witness key, an exit key, and a bundle key in the tagged form with `alg` `p256`. Each rejected under the v1 mechanisms. An Ed25519 key written as a map. Rejected. A bare key of 33 bytes. Rejected. |
| `key-default-bytes` | A roster of default keys. Its bytes and its state digest are those of the same roster with each key read as a plain 32-byte string. |
| `algorithm-adoption` | An established policy entry at sequence 5 that names another `auth` value and a tagged witness key. Unreadable, not malformed. Stops at 4, stored, nothing authorized. The same entry without the outgoing witness's receipt, and with a signature in a later layout attached. Neither is established, and nothing is stored. |
| `entry-elided` | A signature assertion elided, and a content assertion elided. Rejected though signatures verify. |
| `entry-shape` | A timestamp assertion, a second parent, a missing body, a non-canonical encoding, an entry with no signature. Each rejected. |
| `kind-found` | A founding entry, accepted, with `State.grants` empty. |
| `kind-roster` | Add, change, and drop. |
| `kind-policy` | Rules, witness, and exit key replaced. |
| `kind-delegate` | A digest becomes standing. |
| `kind-revoke` | A digest stops standing. The last one leaves `[]`. |
| `quorum-number` | 2 of 3 accepted. One owner plus a non-owner not approved. Two keys of one member count once. |
| `quorum-majority` | 2 of 5 not approved, 3 of 5 approved. |
| `quorum-all` | 3 of 4 not approved. |
| `quorum-rule-absent` | `group.delegate` with no `delegate` rule. Rejected. |
| `found-quorum` | One owner, one key, `1 of owner`. Accepted. Three owners, `2 of owner`, all signed. Accepted. A listed member unsigned. Rejected. `2 of owner` with one owner. Rejected. |
| `policy-root` | An admin under `policy: 1 of admin` rewrites a stricter `delegate` rule, then delegates alone. Accepted. Owners lower their own threshold. Accepted. |
| `role-key-guard` | Admin mints an owner, drops an owner, re-keys an owner. Each rejected. Owners re-key an owner who lost a key. Accepted. |
| `lockout-guard` | A role left with no holder, `k` of zero, `k` above the holders, a removal that strands a rule. Each rejected. |
| `rule-limit-48` | `all` of 49 rejected. The 96th holder of a `majority` role rejected. |
| `acceptance-present` | A new member and a second key, each signing its entry. Accepted. |
| `acceptance-missing` | A new member unsigned, an added key unsigned, a promotion unsigned. Each rejected. A promotion signed for the member only by a key the same entry removes from it. Rejected, though that signature approves. |
| `added-key-never-approves` | A new owner's signature does not count toward `roster`. Key X added to owner A's seat does not count as A. A promotion signed with an old key that the member keeps is consent and approval. |
| `policy-makes-role-governing` | A policy change names a role in a rule with no signatures from its holders. Accepted. |
| `expiry` | A receipt dated after `exp` is not a settlement record. One dated before stays effective on late replay. |
| `receipt` | Transcript bytes and a valid receipt. Wrong key and wrong XID are pending. An entry that would be rejected, placed after a pending entry, is not read: pending. |
| `receipt-invalid-entry` | A receipt on an entry without its quorum. Rejected, and it does not block a valid sibling. |
| `receipt-times-not-compared` | A child receipt dated before its parent's. Accepted. A receipt dated after the verifier's clock. Accepted. |
| `receipt-two-for-one-entry` | Two receipts for one entry at different times. Same chain and state from either. |
| `receipt-one-chooses` | Two approved siblings, one receipt, both arrival orders. The settled one is effective. With the unsettled one in `entries` and the settled one in `rival`, the bundle is rejected and the verifier does not switch to the rival. |
| `equivocation` | Two settled siblings. Conflict, state at the predecessor. |
| `freeze-stored` | After a recorded conflict, a bundle with one sibling still reports conflict. A grant standing at the predecessor is refused. A later replacement does not clear it. |
| `exit-receipt` | A witness-only replacement settled by the exit key. Accepted, and later heads are by the new witness. |
| `exit-not-admissible` | An exit receipt on a roster entry, on a replacement that also changes a rule, on a replacement that drops a standing grant, and on the founding entry. Pending, and the founding entry is pending with no state. An exit receipt on a witness-only replacement whose prior policy has no `exit` key. Pending. |
| `exit-is-witness` | A policy whose exit key is its witness key. Rejected. |
| `exit-conflict` | The chain's entry at a sequence is an ordinary entry settled by the witness, which leaves the exit key and the roster as they were, and a witness-only replacement with an exit receipt is a rival there. Conflict. The same where a later entry of that chain names another exit key. The exit entry is retired evidence: accept, and no finding is stored. The same two entries the other way: the exit entry in the chain, and the ordinary entry, settled by the witness the exit replaced, as a rival. Retired evidence: accept, and no finding is stored. Two exits at one sequence. Conflict. |
| `witness-is-member-key` | A policy whose witness key is a member key. Rejected. |
| `head` | Transcript bytes and a valid head. |
| `head-rollback` | A stored head at 9 and a stored tip at 9, a log ending at 7. Refused for the tip. A stored record with a head at 9 and no tip, a log ending at 7. Refused for the head. |
| `head-future` | A head one hour ahead. Rejected. One 60 seconds ahead has age zero. |
| `head-nonce` | A different nonce. Refused. A non-zero nonce to a verifier that sent none is not interpreted. |
| `head-behind-chain` | Entries 0 to 9, a revocation at 8, the same witness, a fresh head over 7. Nothing authorized. |
| `head-past-chain` | Entries 0 to 7 and a head over 9. Rejected. Entries 0 to 7 settled, a pending entry at 8, and a head over 8. Rejected. |
| `head-old-still-stored` | A verified head at 9 that is too old to authorize, then a log ending at 7. Refused. |
| `head-retired-witness` | A bundle that ends in the old prefix, with a head by a replaced witness, against a stored later head. Refused. A head by the outgoing witness over the replacement entry. Refused. |
| `chain-longer-wins` | Two valid chains, one extending the other. The longer is used. After the longer has been verified, the shorter is refused, with a head and with none. |
| `tip-stored` | A revocation at 2 verified with a head over 1, so the stored head is at 1 and the stored tip at 2. Then the log ending at 1 with the same head. Refused, and the grant is not live. A longer log verified with no head, then the shorter. Refused. A pending entry at 3 stores the tip at 2. A rejected bundle leaves the tip as it was. A record given by the caller that holds a tip and nothing else: the log that has that entry is accepted, and a valid chain that lacks it is refused. |
| `grant-live` | Body, digest, window, and head age all good. |
| `grant-refused` | Altered body, another group's XID, outside the window, head too old, shape broken, an extra top-level key, a non-canonical body. |
| `grant-head-age-limit` | Computed age 60 passes `head_age` 60. Age 61 fails. |
| `grant-revoked` | Refused against a head that includes the revocation. |
| `grant-voided` | A policy change without `keep`. Refused. |
| `grant-kept` | A policy change with `keep`. Still live. |
| `grant-reissued` | Delegated, revoked, delegated again. Standing. |
| `state-digest-mismatch` | A wrong `state` with valid signatures and receipt. Rejected. |
| `reducer-rejections` | One case per rejection in §6, and one per shape rule in §5.2. Step 2 before step 3 for `group` and `seq` (§14): a `group` of 31 bytes beside a wrong `seq`, a wrong `group` beside a `seq` that is text, and a wrong `group` beside a key that is not text each report the step 2 name. The right `group` and `seq` beside a key that is not text is `shape-unknown-key`. |
| `mechanism-unknown` | A founding policy with another `settle` value. Rejected. |
| `threshold-form-unknown` | A `k` that is not a number, `majority`, or `all`. Rejected. |
| `unreadable-established` | An unknown kind at sequence 3, approved under `policy` and settled. State at 2, nothing authorized, and still nothing when later given the shorter log with a fresh head. A grant standing at 2 is refused. |
| `unreadable-not-established` | The same entry with no witness receipt, and with approvals below the `policy` rule. Rejected as evidence, nothing stored, and a later valid entry at that sequence is accepted. |
| `unreadable-rival` | An established unreadable entry as a rival beside a readable settled entry at the same sequence. Unsupported, stored, in both delivery orders. It is not ignored as a failed rival and is not a conflict. An unreadable rival that is not established, for want of a witness receipt and for want of approvals. Ignored: accept, and nothing is stored. |
| `unreadable-policy` | A policy entry with an unknown `settle` value and an undefined key. Unreadable, not malformed. An unknown `visibility` likewise. A `mech` with a fifth slot, with a slot left out, with a key that is not text, and one that is not a map. Each unreadable. An unknown `visibility` with `mech` absent. Unreadable. A key that is not text in the body beside an unknown `settle` value. Unreadable. `mech` absent with `visibility` `public`, `visibility` absent with the v1 `mech`, and `policy` absent. Each malformed: rejected, nothing stored. |
| `anchor-adoption` | An established policy entry at sequence 5 with another `anchor` value. Stops at 4, stored, nothing authorized. |
| `limits` | 65 signatures by old keys, 17 added keys, a founding roster of 17 keys, of 64, of 65, an entry over 65,536 bytes. A removed key still approves. A member with 64 roles, accepted, and with 65, rejected. A delegate that makes the 1,024th standing grant, accepted, and the 1,025th, rejected. An entry of unknown kind whose body nests 16 deep is established, and one whose body nests 17 deep is rejected with nothing stored. A grant body that nests 16 deep is live, and one that nests 17 deep is not. An unreadable entry with 65 signatures by old keys is not rejected for that. |
| `bundle-gap` | Entries 0, 1, 3. Rejected. |
| `rival-ignored` | A rival whose receipt is by another key. The chain is reported as without it. A rival whose parent is not an entry of the chain, and a rival with no parent. Ignored. |
| `rival-extends` | Entries 0 to 1 with a fresh head over 1, and as a rival the settled revocation at 2. Accept at 1, the head is not current, the grant is not live, and the tip is stored at 2. The same bundle again gives the same result. The bundle without the rival is then refused. An established unreadable entry at 2 as the rival. Unsupported, stored. |
| `rival-two-settled` | The chain's entry at 1 pending, and two different settled rivals at 1. Conflict, stored. Two different settled rivals at the sequence after the last entry. Conflict, stored, state at the last entry. |
| `grant-pending` | An entry pending at 3, a grant standing at 2, a fresh head over 2. Pending, the head is not current, and the grant is not live. The bundle that ends at 2 with the same head. Accept, and the grant is live. |
| `replaced-keys` | The example of §9.2. Against a stored head and tip at 5, with the log to 5: a second entry at sequence 1 signed by the dropped owners' keys with a receipt by the replaced witness, as a rival. Retired evidence: accept at 5, and the record is unchanged. An unknown-kind entry made the same way. The same. A witness-only replacement at 1 signed by the dropped owners' keys with a receipt by the exit key, which is still in office. Retired evidence, for the approvals. The second entry beside the log ending at 1, against the same record. Refused for the tip, and nothing is stored. Their own chain from sequence 1 against the same record. Refused. On first contact: the log ending at 1 with the second entry as a rival. Conflict at 1, stored, and the log to 5 given afterwards is still conflict. The unknown-kind entry the same way. Unsupported at 1, stored. Their own chain with a fresh head. Accept, and the real log is then refused. The whole log to 5 with the second entry as a rival, on first contact. Retired evidence: accept at 5, and no finding is stored. The second entry with no receipt. Ignored. |
| `tip-then-conflict` | Entries 0 to 1 with a head over 1 and a settled rival R at 2. Accept, the head is not current, and the tip is stored at 2. Then entries 0 to 2 with a different settled entry E at 2, and R as a rival. Refused for the tip, and nothing is stored. The same without R. Refused for the tip. Entries 0 to 2 with R at 2, and E as a rival. Conflict at 2, stored. Entries 0 to 1 with R and E both as rivals, against the stored tip at R. Accept at 1, the head is not current, and nothing is stored. The same bundle with no record. Conflict at 2, stored. |
| `record-both-findings` | A stored record with a conflict at 3 and an unsupported sequence of 5. Conflict at 3. With a conflict at 5 and an unsupported sequence of 3. Unsupported at 3. With both at 4. Unsupported at 4. Each the same for a valid bundle, for bytes that are not a bundle, and for a bundle over the cap, and the record is stored unchanged. One bundle that shows a conflict at 2 and an established unreadable rival at 4. Both stored, and conflict at 2 is the verdict. |
| `finding-replaces-lower` | A stored conflict at 4. A bundle that shows a conflict at 2. The stored pair is replaced, and conflict at 2 is the verdict. A bundle that shows a conflict at 6, and one that shows another pair at 4. The stored pair is kept. A stored unsupported sequence of 4 and an established unreadable rival at 2. Replaced by 2. One at 6. Kept at 4. Three settled entries at one sequence in one bundle. The pair stored is the two lowest entry hashes, in either order of `rival`. |
| `finding-needs-tip` | A stored tip at 5. A log ending at 3 with a settled rival at 2 beside the chain's entry, signed by keys in office at 3. No finding: refused for the tip, and nothing is stored. The same log with an established unreadable rival at 2. Refused for the tip. A log whose entries 0 to 3 are settled and whose entry at 4 is unreadable and passes the four checks. Refused for the tip. The log to 5 with the settled rival at 2. Conflict at 2, stored. That bundle with a head whose signature is bad. Still conflict at 2, and the head is not checked. A record with a head at 5 and no tip, and the log ending at 3 with the settled rival at 2. Refused for the head, and nothing is stored. A chain with a rejected entry at 3 and a settled rival at 2. Rejected for the entry, and nothing is stored. |
| `retired-witness` | A rival beside a settled entry of the chain, with a receipt by a witness the chain replaces later. Retired evidence: accept, and no finding is stored. The same where the chain later names that witness again. Conflict. A rival with an exit receipt where the chain later names another exit key, and where a later policy has no exit key. Retired evidence. An established unreadable rival with a receipt by a replaced witness. Retired evidence. A rival whose parent is the last entry of the chain gets no second check. |
| `retired-approvals` | Witness unchanged, rule `2 of owner`. A rival signed by two owners, one of whom the chain re-keys later. Retired evidence: accept. Signed by three, one re-keyed later. Conflict. Signed by two, one of whom later loses the role and keeps the key. Retired evidence. A signer with two keys who signed with the one the chain later removes. Retired evidence. Who signed with both. Conflict. A signer who is dropped and later admitted again with the same key and role. Conflict. An unreadable rival whose `policy` approvals are no longer live. Retired evidence. A roster rival that had to meet a second rule under the role and key guard, where only that rule's approvals are no longer live. Retired evidence. |
| `retired-proposer` | Witness unchanged, rule `2 of owner`, and a member who holds no role that a rule names. An unknown-kind rival proposed by that member and signed by two owners, where the chain later re-keys the proposer and leaves the owners as they were. Retired evidence: accept, and no finding is stored. The same where the chain leaves the proposer's key in place. Unsupported. A readable rival proposed by an owner the chain later re-keys, with two other owners' approvals live. Retired evidence. A roster rival that gives a member a role, where the member consents with an old key that the chain later removes from it. Retired evidence. The same where the member consents with a key the rival adds. Conflict. A rival that carries a signature it did not need, by an old key the chain later removes. Conflict. |
| `retired-added-key` | Witness unchanged, rule `2 of owner`. The chain admits a member with key K at sequence 1 and re-keys that member at 2. A roster rival at 1, signed by two owners who keep their keys, that admits the same member with K under another role. Retired evidence: accept, and no finding is stored. The same where the chain leaves K with the member. Conflict. A roster rival that adds a key the chain names in no state. Conflict. A key that the chain removed from a member before the rival's parent, added back to that member by a rival, where the end state does not give it to the member. Retired evidence. A witness key the chain has replaced, added as a member's key by a rival. Retired evidence. An unknown-kind rival that carries a signature by a key the chain has replaced and that is not an old key at its parent. Not needed and not tested: unsupported. |
| `replay-no-clock` | One bundle replayed at two times. Same state digests. |

### 17.1 Names

A vector names a rejection, a pending cause, and a grant refusal by one
of the strings below. The names are part of conformance: a verifier
that claims conformance gives the named result for each case. How an
implementation spells its own error type is its own business. A name is
not changed once a vector uses it.

A verifier reports one failing rule: the first step of §14 that fails.
For evidence that breaks more than one rule of the same step this
standard does not fix which name is reported, and a vector names one
only for a case whose first failing step breaks one rule (§14).

**Rejections.** The `reason` of a reject verdict.

| Name | Reports | Section |
|---|---|---|
| `entry-too-large` | The signed entry is longer than 65,536 bytes. | §4.3, §5.4 |
| `entry-encoding` | The signed entry is not one canonical dCBOR item, or does not re-encode to the bytes given. | §4.3 |
| `entry-envelope` | Canonical dCBOR that is not the signed-entry layout. | §4.3 |
| `entry-unsigned` | An entry with no signature. | §4.3 |
| `entry-elided` | An elided element anywhere in the entry. | §4.1 |
| `entry-assertion` | An assertion on the content, or an outer assertion whose predicate is not `'signed'`. | §4.1, §4.3 |
| `signature-algorithm` | A signature that is not Ed25519 in the layout given, such as ML-DSA. | §2.1, §4.3 |
| `signature-order` | Signature assertions not in ascending order of assertion digest. | §4.3 |
| `signature-repeated` | The same signature assertion twice. | §4.3 |
| `entry-core` | The core map is not the seven pairs with the types given. | §4.1 |
| `entry-parents` | A parent count other than zero for `group.found` and one for any other kind. | §4.1 |
| `body-encoding` | The body is not canonical dCBOR, or nests more than 16 deep. | §4.1, §5.4 |
| `kind-position` | `group.found` after the first entry, or another v1 kind as the first entry. A bundle that starts after the founding entry is reported this way. | §4, §13 |
| `founding-unreadable` | The first entry has a kind the verifier does not implement. | §15 |
| `mechanism-unknown` | A founding policy with a `mech` or `visibility` value v1 does not accept. | §5.3 |
| `xid-mismatch` | The founding entry bytes do not hash to the XID. | §3 |
| `group-mismatch` | `group` is not the XID. | §14 step 2 |
| `seq-mismatch` | `seq` is not the prior `seq` plus one. | §14 step 2 |
| `parent-mismatch` | The parent hash is not the predecessor's entry hash, for a readable entry or an unreadable one. A bundle that skips a sequence is reported this way. | §13, §14 step 2, §15 |
| `shape-type` | A value of the wrong CBOR type. | §5.2 |
| `shape-missing-key` | A required key is absent. | §5 |
| `shape-unknown-key` | A map key the shape does not name, a key that is not text included. | §5.2 |
| `shape-unsorted` | An array not in ascending order. | §5.2 |
| `shape-duplicate` | An array with a repeated element. | §5.2 |
| `shape-empty-optional` | `set`, `drop`, or `keep` present and empty. | §5.2 |
| `shape-empty-required` | `roster`, `keys`, or `roles` empty. | §5.2 |
| `shape-length` | An `xid`, `group`, grant digest, or `state` that is not 32 bytes, or a `salt` that is not 16. | §5.2 |
| `shape-role` | A role that is not 1 to 32 bytes from `a-z`, `0-9`, and `-`. | §5.2 |
| `shape-version` | A founding body whose `v` is not 1. | §5 |
| `threshold-form` | A `k` that is not an unsigned number, `"majority"`, or `"all"`. | §5.3 |
| `key-length` | A bare key that is not 32 bytes. | §2.2 |
| `key-shape` | A key that is neither a byte string nor the closed map of the tagged form. | §2.2 |
| `key-ed25519-map` | An Ed25519 key written as a map. | §2.2 |
| `key-tagged-form` | A key in the tagged form, under the v1 mechanisms. | §2.2 |
| `key-not-a-point` | 32 bytes that do not decode to a curve point. | §2.1 |
| `key-non-canonical` | 32 bytes that decode to a point and are not its canonical encoding. | §2.1 |
| `key-weak` | A point of small order. | §2.1 |
| `limit-member-keys` | A member with more than 8 keys. | §5.4 |
| `limit-member-roles` | A member with more than 64 roles. | §5.4 |
| `limit-members` | A roster of more than 256 members. | §5.4 |
| `limit-founding-keys` | A founding roster of more than 64 keys. | §5.4 |
| `limit-old-signatures` | More than 64 signatures by old keys. | §5.4 |
| `limit-added-keys` | More than 16 added keys. | §5.4 |
| `signature-key-count` | The number of keys supplied is not the number of signatures. | §13 |
| `signature-invalid` | A signature does not verify under the key supplied for it. | §4.4, §15 |
| `signature-unattributable` | A supplied key is not a candidate key. | §4.4 |
| `key-repeated` | One key supplied for two signatures. | §4.4, §15 |
| `actor-not-member` | `actor` is not a key of a member in the state before the entry, or of the founding roster. | §4.4, §15 |
| `actor-not-signer` | `actor` is not one of the keys that signed. | §4.4, §15 |
| `roster-no-change` | A `group.roster` entry with neither `set` nor `drop`. | §6 |
| `roster-set-and-drop` | An `xid` in both `set` and `drop`. | §6 |
| `roster-drop-absent` | A `drop` that names no present member. | §6 |
| `roster-set-unchanged` | A `set` member identical to the member already present. | §6 |
| `roster-key-moved` | A key under one member before the entry and under another after it. | §6 |
| `keep-not-standing` | A `keep` digest that is not in the prior `grants`. | §6 |
| `delegate-standing` | A `group.delegate` whose digest is already standing. | §6 |
| `limit-grants` | A `group.delegate` when 1,024 grants already stand. | §5.4, §6 |
| `revoke-not-standing` | A `group.revoke` whose digest is not standing. | §6 |
| `no-op` | A result equal to the prior state apart from `seq`. | §6 |
| `key-shared` | A key under two members in the resulting state. | §7 |
| `witness-is-member-key` | The witness key is a member key. | §7 |
| `exit-is-member-key` | The exit key is a member key. | §7 |
| `exit-is-witness` | The exit key is the witness key. | §7 |
| `rule-absent` | The policy has no rule for the kind. | §8 |
| `rule-not-met` | The rule for the kind is not met. | §8, §8.1 |
| `guard-not-met` | A rule that names a role the roster entry affects is not met. | §8.3 |
| `lockout-no-holder` | In the resulting state a rule's role has no holder. | §8.4 |
| `lockout-k-zero` | In the resulting state a numeric `k` is zero. | §8.4 |
| `lockout-k-above-holders` | In the resulting state a numeric `k` is greater than the number of holders. | §8.4 |
| `lockout-over-48` | In the resulting state a rule needs more than 48 members. | §8.4 |
| `acceptance-member-unsigned` | A member who gains a role did not sign with a key it holds after the entry. | §8.5 |
| `acceptance-key-unsigned` | An added key did not sign. | §8.5 |
| `state-digest-mismatch` | The verifier's state digest is not the body's `state`. | §5.1 |
| `unreadable-not-approved` | An unreadable entry whose signatures by old keys do not meet the prior `policy` rule. | §15 check 3 |
| `unreadable-unsettled` | An unreadable entry that passes checks 1 to 3 and has no receipt by the witness of the policy before it. | §15 check 4 |
| `unsupported` | An established unreadable entry, found in this bundle or stored. The group is unsupported from its sequence. | §14, §15 |
| `bundle-too-large` | The bundle is over the cap the verifier was given. | §13 |
| `bundle-encoding` | The bundle is not one canonical dCBOR item, or nests more than 16 deep. | §2, §13 |
| `bundle-shape` | The bundle, a `Settled`, or the head is not the shape given: a closed map with its required keys, types, and lengths, `v` 1, `by` `witness` or `exit`, no empty array. | §13 |
| `sibling-settled` | The chain's entry at a sequence is pending and a settled rival is there. | §9, §13 |
| `head-rollback` | The log does not extend the stored head, and the stored record holds no tip. | §10, §14.1 |
| `tip-rollback` | The bundle does not have the stored tip entry at the tip's sequence. | §10, §14.1 |
| `head-past-chain` | The head's sequence is past the last settled entry of the chain. | §10 |
| `head-entry-mismatch` | The head's entry hash is not the entry at its sequence. | §10 |
| `head-signature` | The head does not verify under the witness named in the state at its sequence. | §10 |
| `head-future` | The head's time is more than 60 seconds ahead of the verifier's clock. | §10 |
| `head-nonce` | The verifier sent a nonce and the head does not carry it. | §10 |

**Pending causes.** The `cause` of a pending verdict: why the receipt on
an approved entry is not a settlement record.

| Name | Reports | Section |
|---|---|---|
| `receipt-invalid` | The receipt does not verify under the admissible key over this entry's transcript: another key, group, sequence, entry, or time. | §9 |
| `receipt-expired` | The receipt's time is later than the entry's `exp`. | §8.6, §9 |
| `exit-absent` | An exit receipt on a witness-only replacement whose prior policy has no `exit` key. | §9.4 |
| `exit-not-admissible` | An exit receipt on an entry where it is not admissible: any entry other than a witness-only replacement, the founding entry included. | §9.4 |

**Grant refusals.** The `reason` of a grant that is not live.

| Name | Reports | Section |
|---|---|---|
| `log-rejected` | The verdict is reject, for a reason other than `unsupported`. | §11, §14 |
| `log-pending` | The verdict is pending. | §11, §14 |
| `group-conflict` | The verdict is conflict. | §9.3, §11 |
| `group-unsupported` | The verdict is reject with the reason `unsupported`. | §11, §15 |
| `grant-encoding` | The body is not canonical dCBOR, or nests more than 16 deep. | §5.4, §11 |
| `grant-shape` | A value of the wrong type, a required key absent, `holder` or `scope` not a map with text keys, or `scope.kind` absent or not text. | §11 |
| `grant-unknown-key` | A top-level key the `Grant` map does not name. | §11 |
| `grant-version` | `v` is not 1. | §11 |
| `grant-length` | `group` is not 32 bytes, or `salt` is not 16. | §11 |
| `grant-head-age-zero` | `head_age` is zero. | §11 |
| `grant-group` | `group` is not the XID. | §11 |
| `grant-no-head` | The bundle carries no head. | §10, §11 |
| `grant-head-behind` | The head is not current: it is over an earlier entry, or a settled rival extends the chain. | §10, §11, §13 |
| `grant-not-standing` | The digest of the presented body is not standing in the state at the head. | §11 |
| `grant-window` | `nbf` is after `exp`, or the verifier's clock is outside `nbf` to `exp`. | §11 |
| `grant-head-too-old` | The head's age is greater than `head_age`. | §11 |

---

## 18. Out of scope

- Shared keys, key epochs, and secret release on the group log
- A group signing key, FROST, and any threshold signature as evidence
- Migration of a keyspace v1 log
- The anchor: which canonical store, its trust rules, and its bytes
- Registry settlement, and a contract as a settlement mechanism
- Private logs and group-scoped member identifiers
- Groups as members of groups
- An ordered consume record, and with it the Forgejo reissue
- A registrar, HTTP routes, a CLI, and an approval ceremony. The
  registrar and witness profile is
  [`identikey-group-service-v1.md`](identikey-group-service-v1.md).
- A group XID document. Whether an XID document can be projected for an
  XID with no inception key is not yet verified.
- Any key or signature algorithm other than Ed25519, including P-256
  for hardware-bound keys and ML-DSA. The `Key` form and the way a
  group adopts another algorithm are defined (§2.2). No mechanism that
  accepts one is.

---

## 19. Prior art

The reasoning is recorded with the change that introduced this
standard (`openspec/changes/add-governed-groups/design.md`, later under
`openspec/changes/archive/`). In brief:

- **FOKS.** Taken: member keys recorded in the group's own chain, the
  lockout guard, and invite, accept, admit. FOKS stops at one
  authoritative admin, private team chains, and no witness. Those three
  are this standard's subject.
- **Eudaemon.** Taken: a full state commitment in every entry, and
  detached bodies with only a digest on the chain. Not taken: an
  identifier that is a key fingerprint, and any step that reassembles a
  key.
- **NAOMS hives.** Taken: decisions counted over distinct persons under
  a closed rule set, thresholds recomputed from the roster, nothing
  keyed on who created the group, invite and accept, lost-key recovery
  attested by the other holders, and proposals that lapse. Its recorded
  costs of signing with a threshold key are the reason delegation comes
  first here.
