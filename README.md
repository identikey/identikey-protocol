# IdentiKey Protocol

Reference implementations of the IdentiKey identity protocols — the
*protocol tier* of the IdentiKey stack. Everything here is permissively
licensed (**Apache-2.0 OR BSD-2-Clause-Patent**, both with mandatory patent
grants) and designed to be embedded anywhere: these formats and protocols
are meant to outlive any single steward.

## Crates

| Crate | What it is |
|---|---|
| [`identikey-admit`](crates/identikey-admit) | Portable VM-thaw admission protocol: envelope format, attestation shape (`vm_id` + non-negative integer `epoch`), verdict vocabulary (`deny` / `drop` / `reply-here` / `deliver`), pure validators. No lifecycle, no `identikey-core`. |
| [`identikey-auth`](crates/identikey-auth) | Hardware-enclave-backed challenge/response authentication: audience-bound nonce challenges signed by Secure Enclave (macOS), TPM 2.0 (Linux/Windows), or software keys; cipher-agile (Ed25519/P-256 + optional ML-DSA), no relying-party server required. |
| [`identikey-capability`](crates/identikey-capability) | Agency capability tokens: Biscuit mint/verify, Ed25519 authority, holder checks (never `holder` facts). Wire + validators, no lifecycle. Spec [`identikey-capability-v1.md`](docs/standards/identikey-capability-v1.md). |
| [`identikey-wallet`](crates/identikey-wallet) | Password-encrypted identity wallet: `IKEYW` v2 file format (Argon2id + XChaCha20-Poly1305), OS keychain key caching (macOS Keychain / Secret Service / Windows Credential Manager), Gordian Envelope container with forward-compatible unknown-assertion preservation. Generic over the identity type via the `WalletIdentity` trait. |
| [`identikey-group`](crates/identikey-group) | Reference verifier for governed groups ([`identikey-group-v1.md`](docs/standards/identikey-group-v1.md)): one pure `verify` from a group XID, a log bundle, the stored record, and the time to accept, pending, conflict, or reject, with the record to store. Builders for entries, receipts, heads, grants, and bundles. Vectors for every slot in [`docs/standards/vectors/group-v1/`](docs/standards/vectors/group-v1/). Builds for `wasm32-unknown-unknown`. |
| [`identikey-group-client`](crates/identikey-group-client) | Client of [`identikey-group-service-v1.md`](docs/standards/identikey-group-service-v1.md): wire shapes, the section 8 flows, the stored record, and the independence test. `ikey group` is the command-line caller. |
| [`identikey-log`](crates/identikey-log) | Signed, actor-attributed, content-addressed, causally-ordered append-only op log, as a *profile* of Gordian Envelope. Signatures cover a digest tree, so a partially redacted op still verifies. Builds for `wasm32-unknown-unknown`. |
| [`ikey`](ikey) | CLI for managing identity wallets: `ikey identity new/list/show/use/delete`, `ikey wallet lock/unlock/status/path`, `ikey secret add/list/show/remove`. Identities are Ed25519 + optional ML-DSA-87 (post-quantum). `ikey group` talks to a registrar and a witness: `found`, `show`, `verify`, `propose`, `approve`, `submit`, `settle`, `add-key`, `exit`, `deliver`, `independence`, `keys`. |

## Building for the browser

`identikey-log` targets `wasm32-unknown-unknown` as a first-class platform —
World-Tree is local-first multiplayer in the browser, and a peer that cannot
verify an op it received is not a peer.

```bash
rustup target add wasm32-unknown-unknown
./scripts/check-wasm-imports.sh          # builds, then asserts ONE host import
```

The invariant that matters is not that it compiles but that the module
declares **exactly one import, `env.getRandomBytes`**. A dependency that
reintroduces `wasm-bindgen` compiles perfectly well and silently adds seven
more; only the import section catches it. That check is a CI job.

Two things make this work and both are load-bearing:

- `vendor/bc-shamir` and `vendor/dcbor` — one-line forks of upstream
  Blockchain Commons crates, wired in via `[patch.crates-io]`. See
  `vendor/DUPLICATION.md` for why they are duplicated in two repositories and
  what deletes them.
- `identikey-log`'s `pqcrypto` feature is **off by default and native-only**.
  It pulls a PQClean C dependency that cannot target the browser. ML-DSA-87
  *verification* is unaffected — it runs on pure-Rust `fips204` in every
  configuration. Read [`docs/pq-and-wasm.md`](docs/pq-and-wasm.md) before
  changing any of this; it documents a real interop split.

## ikey quick start

```bash
cargo install --path ikey

ikey identity new --name alice     # Ed25519 + ML-DSA-87
ikey identity list
ikey identity use alice
ikey wallet status
printf '%s' 'ghp_example' | ikey secret add --label github
ikey secret list
```

The wallet is a single password-encrypted file (`ikey wallet path` shows
where). Non-interactive use: set `IDENTIKEY_WALLET_PASSWORD`, or
`IDENTIKEY_WALLET_KEY` (base64 32-byte key) in CI;
`IDENTIKEY_NO_KEYCHAIN=1` disables OS keychain caching.

## Embedding the wallet

Applications define their own identity type (extra key material, their own
envelope predicates) by implementing `WalletIdentity`, which also names the
app's `WalletParams` — wallet envelope type string, keychain service, env
vars, and default path. [Recrypt](https://github.com/identikey/recrypt)
does exactly this: its identities carry proxy-recryption key material as
additional assertions on the same wallet format.

Unknown assertions — wallet-level and identity-level — are preserved
verbatim across load/save, so an older client (or a generic tool like
`ikey`) never destroys another application's extensions.

## Contributing

Contributions are licensed inbound under **Apache-2.0 OR BSD-2-Clause-Patent**.
See [CONTRIBUTING.md](CONTRIBUTING.md) for the required `Signed-off-by` process
and [DCO.md](DCO.md) for the Developer Certificate of Origin; this repository
does not require a CLA.

## License

Apache-2.0 OR BSD-2-Clause-Patent — your choice; see [LICENSE](LICENSE)
for why this pair. © 2026 Identikey Inc.
