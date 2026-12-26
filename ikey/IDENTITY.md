# Identities and signing keys

`ikey id` is short for `ikey identity`. An identity is a named entry in the
encrypted wallet. A key file holds one Ed25519 key and no name.

## Signer references

| Reference | Source |
|---|---|
| `NAME` or `wallet:NAME` | That identity in the wallet |
| `file:PATH` | A protected key file. No wallet is opened |

A bare word is always a wallet name, never a path. If the named source is
missing, the command fails. It does not try the active identity or another
source. The shell does not expand `~` after `file:`.

The wallet is `--wallet PATH`, else `IDENTIKEY_WALLET`, else the platform
default.

Rust programs use the same rules through
`identikey_wallet::signing::resolve(reference, wallet_path, non_interactive)`,
which returns an `identikey_auth::SoftwareSigner`.

## Commands

```bash
ikey id new alice                       # wallet identity; --name alice also works
ikey id new --file keys/ci.key          # new key file; the wallet is not used
ikey id import ci --file keys/ci.key    # copy a key file into the wallet
ikey id public alice                    # public JSON on stdout
ikey id public file:keys/ci.key --role ci -o ci.pub
ikey id export alice --secret                    # secret ur:envelope on stdout
ikey id export alice --secret --file alice.key   # secret key file
```

`public` writes the format of `mjolnir-blob-authority public`: `format`,
`role`, `public_key` and, for the default role `owner`, `namespace`. With
`--role ci` the file is valid for `--ci-public`. It has no `namespace`, because
a CI key does not own one.

The `namespace` is not the `Fingerprint` that `id show` and `id list` print.
Both come from the public key, but the namespace hashes the algorithm with it.
Pin the namespace.

`export` requires `--secret`. Earlier versions printed secret keys without it.
A key file holds only the Ed25519 key, not the ML-DSA key.

## Key files

The format and checks are those of `mjolnir-blob-publish`:

- 32 raw bytes, or `ed25519-seed:` and 64 lowercase hex digits, with an
  optional final newline.
- A regular file with one link, owned by you, mode 0600 or stricter. Symlinks
  are refused.
- A new key file needs a directory of yours with mode 0700. No key file or
  public file is ever replaced.

Key files need Unix. On other systems, use a wallet identity.

## Without prompts

`--non-interactive` on an `ikey id` command fails instead of prompting. The
wallet opens with a cached key, with `IDENTIKEY_WALLET_KEY`, or with
`IDENTIKEY_WALLET_PASSWORD`. A password used this way is not cached.

For tests, use a disposable wallet that touches no keychain:

```bash
dir=$(mktemp -d)
export IDENTIKEY_WALLET="$dir/wallet.ikeyw"
export IDENTIKEY_WALLET_PASSWORD=disposable
export IDENTIKEY_NO_KEYCHAIN=1
ikey id --non-interactive new ci --no-pq
ikey id --non-interactive public ci --role ci -o "$dir/ci.pub"
```

## Publication authority

`ikey authority ARGS...`, or `ikey auth`, runs `mjolnir-blob-authority` with the
same arguments and returns its exit status. The tool must be in the directory of
the real `ikey` executable. `PATH` is not searched, and a symlink to `ikey` does
not change the directory. The tool must be a regular file with the owner of
`ikey` or root, and without group or world write.

Put `--wallet` before the first argument. The tool receives it as
`IDENTIKEY_WALLET`. Anything after the first argument goes to the tool.
