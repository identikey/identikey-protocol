# `ikey cap`

Offline work with [IdentiKey capability tokens v1](../docs/standards/identikey-capability-v1.md).
No command opens a network connection.

| Command | What it does |
|---|---|
| `show` | Check the signature chain and print the grant |
| `verify` | Check that a token permits one operation on one resource, for one local holder |
| `issue` | Mint a holder-bound root token with an issuer service key |
| `attenuate` | Append a holder check for the same holder |
| `delegate`, `revoke` | Always fail, and say why |

## Example

```sh
ikey identity new --file ./issuer.key      # prints the issuer public key; needs a 0700 directory

ikey cap issue --issuer-key-file ./issuer.key \
  --resource vm-1 --operation read \
  --holder alice --out ./root.cap

ikey cap show --token ./root.cap --issuer-public-key "$ISSUER"
ikey cap verify --token ./root.cap --issuer-public-key "$ISSUER" \
  --resource vm-1 --operation read --holder alice
ikey cap attenuate --token ./root.cap --issuer-public-key "$ISSUER" \
  --holder alice --out ./hop.cap
```

`--holder` takes a signer reference: `NAME`, `wallet:NAME` or `file:PATH`. A
missing identity is an error. The active identity is never used instead.

To issue to someone else's key, use `--holder-public-key` with the
`public_key` value that `ikey identity public` prints, or the key in hex. Do
not use `namespace`, or the fingerprint from `ikey identity show`. Neither is
a public key.

The issuer key is a service key, not a person's identity (standard §3.2), so it
is a file and never a wallet name. Both the bare hex file that Mjolnir uses as
its authority and an `ikey` key file work.

## Files

- Tokens and keys are read from files, never from arguments. Output shows the
  path and the grant, never the token.
- Input files must be regular files with one link and no access for other
  users. Symlinks are refused. Windows has no such permission check.
- Output is a new file, mode 0600, holding `biscuit:<base64>`. An existing file
  is never replaced. Input may also be raw Biscuit bytes.

## What is supported

One closed profile, which is what `identikey-capability` mints and authorizes:

- one authority fact, `right(resource, operation)`
- any number of canonical checks, `check if holder($fp), $fp == "<64 hex>"`

A token with any other fact, rule, check, context or third-party block is
refused, even when its signature is valid. That includes:

- **`mjolnir/blob-use/v1`**, which is not adopted.
- **Mjolnir login tokens.** Mjolnir issues and checks these itself.
- **Expiry checks.** `authorize` supplies no time, so its callers would deny
  such a token every time. `ikey` cannot add an expiry until a profile defines
  one.

## What attenuation does

A supported token carries one right, so there is no smaller right to choose.
`attenuate` does one of two things:

- On a bound token, it records a hop that repeats the same holder check. A
  different holder is refused.
- On an unbound token, it binds the copy to your identity. The original still
  works for anyone who has it, so delete it if you no longer need it.

A hop does not prove who appended it (standard §7.3).

Passing a token to another key is not attenuation. The issuer must issue a new
token for that holder.

## What an offline check does not prove

`show` and `verify` say nothing about revocation, epochs or service policy. The
service that accepts the token decides those, and it still needs its own
holder proof. `verify --holder` shows only that this machine can open the
holder's key.
