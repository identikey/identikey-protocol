# Protocol-tier specifications

These specify the formats and protocols this workspace implements. They live
here, rather than in a consumer's repo, for the reason the whole tier exists:
a spec that can only be read inside an AGPL product repo is not a spec anyone
can safely reimplement.

| Spec | Specifies | Implemented by |
|---|---|---|
| [`identikey-auth-challenge-v1.md`](identikey-auth-challenge-v1.md) | Audience-bound nonce challenge/response, cipher-agile, CBOR wire form. Same bytes for wallet signer and managed-custody operator. Possession proof, not a grant. | [`identikey-auth`](../../crates/identikey-auth) |
| [`identikey-browser-approval-v1.md`](identikey-browser-approval-v1.md) | Same-computer browser approval. A dedicated `browser-approval` payload, the transcript, the ticket, and the `/native-approval` calls. Not a Challenge and not a grant. | [`identikey-auth`](../../crates/identikey-auth) payload, signatures, and [`vectors/browser-approval-v1/`](vectors/browser-approval-v1/). The HTTP routes are identikey-core. |
| [`identikey-native-history-service-v1.md`](identikey-native-history-service-v1.md) | Hosts for the public signed history of a native identity: the bundle, declared hosts, the read, publish, seed and issuer-sync calls, and the reader and evidence rules. Adds no signature domain. | [`vectors/native-history-service-v1/`](vectors/native-history-service-v1/), generated from the identikey-core host. The reader and publisher are not yet implemented. |
| [`identikey-capability-v1.md`](identikey-capability-v1.md) | Agency capability tokens: Biscuit, Ed25519 authority, monotonic attenuation. Identity is how you mint; Recrypt PRE is data access. Foreign-secret **redeem** is a holder-bound online-verifier profile (token carries a holder check, not a `holder` fact; secret bytes stay out of the token). | [`identikey-capability`](../../crates/identikey-capability). First product profile: Mjolnir (`rbac-design.md`, tokenator). |
| [`identikey-keyspace-v1.md`](identikey-keyspace-v1.md) | Shared keyspace: distributed object of keys, FOKS methods, identikey-log `keyspace.*` ops, self-describing CBOR wraps. A shared-key lineage, not a governed identity. Lightning Mesh screens label a keyspace a guild; the governed group in the next row is a different object. | Ops ride [`identikey-log`](../../crates/identikey-log). The wrap primitive is [`identikey-share`](../../crates/identikey-share). |
| [`identikey-group-v1.md`](identikey-group-v1.md) | Governed group: an XID whose controller is a policy. Founding-entry XID, a hash-chained `group.*` log on identikey-log, `quorum(k, role)` authorization with co-signed entries, witness settlement and heads, detached grants as bounded-staleness delegation. No group key and no shared secret. Product word is guild. | [`identikey-group`](../../crates/identikey-group), the reference verifier. Vectors for every §17 slot in [`vectors/group-v1/`](vectors/group-v1/). Entries ride [`identikey-log`](../../crates/identikey-log); the co-signature construction is checked by its `tests/cosign.rs`. |
| [`identikey-group-service-v1.md`](identikey-group-service-v1.md) | How a client talks to a governed group's registrar and witness over HTTP. A profile of the group standard that changes none of its rules: routes, dCBOR bodies, errors, what a registrar checks before it stores, the witness's register, gate order and recovery, what a client does, and the custody statement with the independence test. Named conformance cases; no vector files in this version. | [`identikey-group-client`](../../crates/identikey-group-client) and `ikey group` are the client. identikey-core hosts the registrar and the witness in `crates/identikey-groups` when `IDENTIKEY_GROUP_REGISTRAR` and `IDENTIKEY_GROUP_WITNESS` are exactly `1`. Those flags are not set on the production guest, and no production witness key exists. The check is that of [`identikey-group`](../../crates/identikey-group). |
| [Forgejo CI owner proof v1](forgejo-ci-owner-v1.md) | Experimental guild approval and witness consumption of a Forgejo organization binding. | Shared conformance vectors for Core. |
| [`identikey-share-v1.md`](identikey-share-v1.md) | Multi-recipient ciphertext: one DEK, a keyspace v1 KEK wrap per encapsulation key, optional ML-DSA grant, opaque Recrypt capsule of the same DEK. Not a holder class. | [`identikey-share`](../../crates/identikey-share) |
| [`identikey-secret-v1.md`](identikey-secret-v1.md) | Opaque secret records kept with an identikey. Salted Blake3 commitment. First store is the IKEYW wallet file. | [`identikey-secret`](../../crates/identikey-secret), [`identikey-wallet`](../../crates/identikey-wallet) |
| [`identikey-oidc-urn-grant-v1.md`](identikey-oidc-urn-grant-v1.md) | How that `Response` is carried on OAuth `POST /token` (`urn:identikey:params:oauth:grant-type:challenge-response`) | `identikey-oidc` in identikey-core (product) |
| [`identikey-party-v1.md`](identikey-party-v1.md) | Party = hostname = WebAuthn rp.id; operator registry; sign-in is `credentials.get` for a stored passkey before any new one; local group G with the only path leaf → G; enrollment pinned to K1; dual holder certificate (dCBOR `PartyCert` + X.509) bound C0 → X → C; reserved boundary OID. Not the URN grant, not a keyspace, not a capability. | No crate in this workspace yet. |
| [`identikey-auth-platform-backends.md`](identikey-auth-platform-backends.md) | Engineering notes for `Signer` backends against hardware key stores (Secure Enclave, TPM 2.0) | [`identikey-auth`](../../crates/identikey-auth) |
| [`wallet-envelope-format.md`](wallet-envelope-format.md) | The `IKEYW` wallet container: Gordian Envelope layout, encryption shell, unknown-assertion preservation | [`identikey-wallet`](../../crates/identikey-wallet) |
| [`dcbor-determinism.md`](dcbor-determinism.md) | The byte-identical serialization contract every envelope above depends on | all of the above |
| [`key-derivation.md`](key-derivation.md) | Convention for new work: derive keys with BLAKE3 `derive_key` and a hardcoded context string. Lists the existing derivations that stay as they are. | new constructions in every crate |
| [`encoding-conventions.md`](encoding-conventions.md) | Where bytes cross text boundaries: raw-in-CBOR, `ur:` for whole envelopes, base58/base64 by size for single values | all consumers, incl. Recrypt and Dreamball |

Moved here from the recrypt repo on 2026-08-07, where they had been left
behind by the code extraction of 2026-08-01 (recrypt D-4).

## Known gap: these are not yet independently implementable

Auth-challenge, wallet-envelope, and capability now carry committed fixtures
under each crate's `tests/fixtures/` (`ikp-6yz.2`, `ikp-6yz.4`). Remaining
gap is other docs in this folder (OIDC grant, keyspace, platform backends)
and spec license (OWFa vs CC-BY, still a human decision).

Two of them also still lean on documents that stayed in recrypt, which is a
real dependency and not just a broken link:

- ~~`wallet-envelope-format.md` references recrypt's `encoding-conventions.md`~~
  — resolved 2026-08-07: that document moved here and was rescoped to bind
  every consumer of these envelope formats. It also gained §7, making `ur:` the
  canonical text form for a whole envelope and demoting the hand-rolled armor
  block to legacy-read.
- `wallet-envelope-format.md` still references recrypt's
  `identity-self-signature.md`, and that one is correctly recrypt's:
  app-specific key material (`pre-public`, `pre-backend`) riding on a generic
  container is exactly the boundary D-4 drew.
- `dcbor-determinism.md` restates the envelope tags and dCBOR rules this
  tier needs. Recrypt's `wire-protocol.md` remains the PRE/wire document
  and is not required to implement identity-tier formats.

Those links are absolute URLs into the recrypt repo, so they resolve. But an
implementer who cannot read an AGPL repo — the exact person this tier is for —
still needs the normative content restated here. Tracked in `ikp-6yz.2`.

## What deliberately stayed in recrypt

Not everything under `docs/standards/` there was protocol-tier, and the ones
that stayed are not oversights. (`encoding-conventions.md` was on this list
until 2026-08-07, kept back because its scope line said "anywhere in recrypt"
and six recrypt source files cite it. Dreamball adopting the same envelope
format the same day settled it: the scope line described the document's
history, not its role.)

- `recrypt-key-material-v1.md`, `xchacha20-bao-aead.md` — proxy recryption and
  bulk-data encryption. Nothing to do with identity.
- `identity-self-signature.md` — the *recrypt* identity envelope, carrying PRE
  key material.
- `hashing-standard.md` — a recrypt decision (Blake3 everywhere).
