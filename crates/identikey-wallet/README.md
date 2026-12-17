# identikey-wallet

Password-encrypted identity wallet (`IKEYW` v2): Argon2id +
XChaCha20-Poly1305 around a Gordian Envelope. Unknown assertions
round-trip. Generic over [`WalletIdentity`].

Spec: [wallet-envelope-format.md](../../docs/standards/wallet-envelope-format.md).
Fixtures: `tests/fixtures/`.

## Using it from an application (no terminal)

`Wallet::load` and `Wallet::save` prompt on a terminal and cache the key in
the OS keychain; they are for the `ikey` CLI. An application that collects
the password itself depends on the crate with `default-features = false`
(which drops the `prompt` feature and `dialoguer`) and uses:

- `Wallet::create(path, data, password)`: writes a new file, never replaces one
- `Wallet::open(path, password)` and `Wallet::persist()`
- `format::seal_with_password` / `format::open_with_password` for bytes only

None of these prompt, read an environment variable, or touch the keychain.
