# Design: add-wallet-hardware-wrap

The decisions are in `proposal.md` and `steer.md`. This file says how
the bytes and the two crates are shaped. The platform key agreement is
**not yet proven** (see "Unverified hypotheses"); everything below that
does not touch a platform API is independent of that spike.

## What exists today

- `identikey-wallet`: `format.rs` writes `IKEYW` v2
  (`magic(5) | 2 | salt(32) | nonce(24) | ciphertext`), key =
  `Argon2id(password, salt)`, m=64 MiB, t=3, p=4. `storage.rs` has the
  prompt-free `Wallet::create / open / persist` and the prompting
  `load / save` with an OS-keychain cache of the Argon2 output. Errors
  are `anyhow`. The crate does not depend on `identikey-auth`.
- `identikey-auth`: `Signer` trait in `signer.rs`, `SoftwareSigner`,
  and three hardware signers in `enclave/`: `SecureEnclaveSigner`
  (macOS, P-256 ECDSA, `BiometryCurrentSet`, file keychain, needs the
  `keychain-access-groups` entitlement to persist), `TpmSigner`
  (Windows, `MS_PLATFORM_CRYPTO_PROVIDER`, `BCRYPT_ECDSA_P256_ALGORITHM`,
  optional `NCRYPT_UI_POLICY`), `TpmSigner` (Linux, tss-esapi, owner
  hierarchy primary at a persistent handle, `/dev/tpmrm0`). All three
  are signing keys. None can do key agreement as created.

## File layout, v3

All integers are big-endian. `H` is the offset just past the last slot.

```
Offset  Size  Field
0       5     magic "IKEYW"
5       1     version = 3
6       1     slot_count n, 1..=8
7       var   n slots, back to back
H       24    body nonce
H+24    var   XChaCha20-Poly1305(wallet_key, body nonce, envelope, aad = bytes[0..H))
```

`wallet_key` is 32 random bytes, generated when the file is first
written and never derived from anything. The plaintext is the same
Gordian Envelope as v2; `envelope.rs` does not change.

The body's associated data is the whole header, magic through the last
slot. A slot cannot be added, removed, reordered or edited without the
wallet key, so nobody can strip a file down to a weaker slot or flip a
flag that the UI reads.

### Slot framing

```
+0  1   slot_type   0x01 password, 0x02 device
+1  2   body_len    bytes that follow this field
+3  var body
```

A reader that does not know a `slot_type` skips `body_len` bytes and
carries the slot verbatim on rewrite. A known `slot_type` with an
unknown `hw_kind` (including the reserved `0x02`) is skipped the same
way: it is not a device slot this reader can open, and it is not a
reason to invent an RSA-OAEP layout. `body_len` that runs past the end
of the file, `slot_count` of 0 or above 8, or a known type with the
wrong `body_len` for a kind this reader implements is a malformed file.

### Password slot (type 0x01, body_len 104, slot 107 bytes)

```
+3   32  salt
+35  24  wrap_nonce
+59  48  wrapped = XChaCha20-Poly1305(slot_key, wrap_nonce, wallet_key, aad = slot[0..35))
```

`slot_key = Argon2id(password, salt)`, the v2 derivation and
parameters, used directly.

### Device slot (type 0x02)

```
+3   1   hw_kind    0x01 P-256 ECDH. 0x02 reserved (RSA-OAEP fallback, below)
+4   1   flags      bit0 user presence enforced by the key
                    bit1 key is hardware-held and non-exportable
                    bits 2..7 zero; a set bit is a malformed file
+5   32  salt
--- hw_kind 0x01 (body_len 172, slot 175 bytes) ---
+37  33  hw_key     the hardware key's public point, SEC1 compressed
+70  33  peer       the per-slot public point E, SEC1 compressed
+103 24  wrap_nonce
+127 48  wrapped = XChaCha20-Poly1305(slot_key, wrap_nonce, wallet_key, aad = slot[0..103))
```

The **slot header** is every byte of the slot before `wrap_nonce`:
`slot[0..103)` for a device slot of kind 0x01, `slot[0..35)` for a
password slot.

```
pw_key          = Argon2id(password, salt)                       32 bytes
Z               = x-coordinate of ECDH(hardware key, peer)       32 bytes
hardware_secret = SHA-256(Z)                                     32 bytes
slot_key        = HKDF-SHA256(salt = "IKEYW-v3-slot" (13 ASCII bytes),
                              ikm  = pw_key || hardware_secret,  64 bytes
                              info = slot header,
                              L    = 32)
```

`info` is the slot header exactly, as decided. The fixed HKDF salt is
only a domain label. `hw_key` and `peer` are parsed as compressed
points and rejected if uncompressed, off-curve or the identity, with
the same check that landed in 1da223a.

`hardware_secret` is the hash of `Z` rather than `Z` itself. Windows
CNG hands out an agreed secret through a KDF, and whether the TPM
provider will release the raw value is one of the things the spike has
to find out. Every backend can produce `SHA-256(Z)`; HKDF does not care
which it is fed. This narrows the hypothesis at no cost. If advise
prefers raw `Z`, only this line and the vectors change.

### Sizes

| File | Header | Ciphertext starts |
|------|--------|-------------------|
| one device slot | 7 + 175 = 182 | 206 |
| one password slot | 7 + 107 = 114 | 138 |

## How a slot is made

Device slot, given a password and a `HardwareSecret`:

1. Generate `salt`, `wrap_nonce`, and an ephemeral P-256 pair `(e, E)`.
2. `Z_sw = x(e · hw_key)` in software, from the hardware key's public
   point. Drop `e`. Hash once: `secret_sw = SHA-256(Z_sw)`.
3. `secret_hw = hardware.agree(E)`. `agree` already returns
   `SHA-256(Z)`. This is the real operation and shows the Touch ID or
   Hello prompt once. Do not hash the return again.
4. Compare `secret_sw` and `secret_hw` in constant time. If they
   differ, or step 3 fails, write nothing and return the hardware
   error.
5. Derive `slot_key` from `secret_hw` (the same once-hashed 32 bytes),
   wrap `wallet_key`, emit the slot.

Step 3 is not needed to compute the secret. It is there so that a
wallet is never committed to hardware that has not just proven it can
reopen it. Without it, a backend that can export a public key but
cannot agree (the failure the spike is looking for) would produce a
file nobody can open.

## Several slots, one wallet key

Each slot wraps the same 32-byte `wallet_key` under its own `slot_key`
with its own salt. Slots do not reference each other. A reader that
opens one slot has the wallet key and cannot check the others; it
copies them unchanged.

The writers in this change emit exactly one slot per file:
`create_bound` one device slot, `export_backup` one password slot. The
format allows up to eight so a second device or a recovery slot can be
added later without a version bump.

A file is as strong as its weakest slot. A device slot next to a
password slot is a password-only file, and `slots()` has to make that
visible (below). `create_bound` never writes a password slot beside the
device slot.

`export_backup` generates a **new** `wallet_key` for the backup file.
If the backup shared the live file's key, someone who cracked the
backup passphrase could decrypt every later version of the device-bound
file without the device.

## Opening

`open_bound(path, password, hardware)` and `open(path, password)` share
one routine; `open` passes no hardware.

1. Read magic and version. 1: the existing v1 rejection string. 2: the
   existing v2 path, unchanged. 3: continue. Anything else:
   `Unsupported wallet version: N`.
2. Parse every slot before any key derivation. A malformed header is
   reported before 64 MiB of Argon2 is spent.
3. Try password slots in file order. No hardware, no prompt.
4. Try device slots in file order, only those whose `hw_key` equals
   `hardware.public_key()`. For each: `agree(peer)`, then Argon2id,
   then HKDF, then unwrap. Agreement goes first so a cancelled Touch ID
   costs no Argon2.
5. The first slot that unwraps gives `wallet_key`. Decrypt the body
   with the header as associated data. A body that fails after a slot
   opened is a corrupt file, not a wrong password.

Each attempted slot costs one Argon2id run because each has its own
salt. That is why `slot_count` is capped and why step 4 filters on
`hw_key` first.

### Errors

The new functions return a typed `WalletError` so an app can branch.
`open` keeps its `anyhow::Result` and carries the same value as its
source.

| Error | When |
|-------|------|
| `HardwareRequired` | The file has device slots, no password slot opened, and no hardware was passed. |
| `WrongDevice` | Hardware was passed, no password slot unwrapped, and no device slot names its key. Returned without running Argon2 or prompting on the device slots. A password slot is still tried first, so a mixed file that opens by password does not return this error. The single-slot files this change writes have no password slot, so the no-Argon2 promise holds for them. Also what a cleared TPM or a deleted keychain key looks like. |
| `Hardware(AuthError)` | `agree` failed: cancelled prompt, TPM lockout, backend fault. |
| `WrongPassword` | A slot was tried and did not unwrap. For a device slot this means the right device and the wrong passphrase, since the key already matched. |
| `Corrupt(&'static str)` | Malformed header, or the body failed under a wallet key that a slot produced. |
| `UnsupportedVersion(u8)`, `V1` | As today. |
| `Io` | Read or write failed, including "a wallet already exists". |

`AuthError` gains `NoHardware` and `Cancelled` beside `Backend(String)`
so the app can tell "this machine cannot" from "the user said no".

## `HardwareSecret`

In `identikey-auth`, new file `secret.rs`, exported beside `Signer`:

```rust
pub struct P256Point([u8; 33]);          // validated compressed SEC1

pub trait HardwareSecret: Send + Sync {
    fn public_key(&self) -> P256Point;
    /// x-coordinate of ECDH(self, peer), hashed with SHA-256.
    fn agree(&self, peer: &P256Point) -> Result<Zeroizing<[u8; 32]>>;
    fn is_hardware(&self) -> bool;        // flags bit1
    fn user_presence(&self) -> bool;      // flags bit0
}
```

`agree` returns `Result`; the proposal's sketch omitted it, and the
operation can be cancelled.

The agreement key is a **separate key** from the device signing key on
every platform. A TPM key is either a signing key or a decryption key,
CNG fixes the algorithm at creation, and on macOS one key for both jobs
would let a login signature and a wallet unlock share an oracle. It is
one key per device and app label, not one per wallet file; the per-slot
`peer` makes each file's secret different.

Each backend offers `load(label) -> Result<Option<Self>>` and
`create(label)`. Opening a wallet only ever calls `load`. A missing key
on open must surface as `WrongDevice`, never as a freshly made key.

| Platform | Type | Key | Agreement | Presence |
|----------|------|-----|-----------|----------|
| macOS | `SecureEnclaveSecret` | SEP P-256, persistent, file keychain, same entitlement as the signer. No ephemeral constructor: a session-only key is a dead wallet. | `SecKeyCopyKeyExchangeResult`, ECDH standard, then SHA-256 | `kSecAccessControlUserPresence` |
| Windows | `TpmSecret` | `MS_PLATFORM_CRYPTO_PROVIDER`, `BCRYPT_ECDH_P256_ALGORITHM`, persistent, named | `NCryptSecretAgreement` + `NCryptDeriveKey` | `NCRYPT_UI_POLICY`, as `set_ui_policy` does now |
| Linux | `TpmSecret` | Owner-hierarchy primary, `decrypt` and not `sign`, unrestricted, at a persistent handle distinct from the signer's | `Context::ecdh_z_gen`, x left-padded to 32, then SHA-256 | none; `user_presence()` is false |
| any | `SoftwareSecret` | A P-256 scalar in memory. `is_hardware()` false. | `p256` arithmetic | none |

macOS uses `UserPresence`, not the signer's `BiometryCurrentSet`.
`BiometryCurrentSet` invalidates the key when a fingerprint is added or
removed, which for this key means a dead wallet, and it fails outright
on a Mac with no Touch ID. `UserPresence` is Touch ID with the login
password as fallback. The wallet passphrase is still required either
way. This is a choice inside "Touch ID plus passphrase" and advise
should look at it.

Linux without access to `/dev/tpmrm0` (no `tss` group) is hardware
absent: `load` and `create` return `NoHardware`. No privilege
escalation, no setup helper in this change.

`identikey-auth` needs the `ecdh` feature of `p256`. Backends stay
behind the existing `enclave` feature; `SoftwareSecret`, `P256Point`
and the trait compile everywhere.

### If Windows cannot agree

The named fallback is `hw_kind = 0x02`: the slot stores an RSA-OAEP
(SHA-256) ciphertext of 32 random bytes made with the public half of a
TPM RSA-2048 key, in place of `hw_key` and `peer`. `hardware_secret` is
those 32 bytes, recovered with `NCryptDecrypt`. `pw_key`, HKDF, the
wrap and everything outside the slot are identical, and `body_len`
already lets an older reader skip the slot. It needs a second trait
method or a sibling trait, since it is an unwrap and not an agreement.
The byte layout of kind 0x02 is not specified here and is written only
if the spike fails for Windows.

## Wallet API

`identikey-wallet` takes `identikey-auth` with `default-features =
false`, plus `hkdf`, `sha2` and `p256`. It never names a platform
backend: the app builds one and passes `&dyn HardwareSecret`. New code
goes in `slots.rs` (header and slot codec, slot derivation) with
`format.rs` and the v2 functions untouched.

```rust
Wallet::create_bound(path, data, password, hardware: &dyn HardwareSecret) -> Result<Self, WalletError>
Wallet::open_bound(path, password, hardware: Option<&dyn HardwareSecret>) -> Result<Self, WalletError>
Wallet::open(path, password) -> anyhow::Result<Self>     // v2, or v3 by password slot
Wallet::export_backup(&self, dest, backup_password) -> Result<(), WalletError>
Wallet::slots(&self) -> &[SlotInfo]
```

`SlotInfo { kind: Password | Device | Unknown(u8), hardware: bool,
user_presence: bool, on_this_device: Option<bool> }`. A v2 file reports
one `Password` slot. `on_this_device` is filled only when hardware was
passed to `open_bound`. An app shows "protected by this device" only
when every slot is `Device` with `hardware: true`; a `SoftwareSecret`
slot reports `hardware: false`, so a test stand-in cannot be displayed
as device protection by accident.

**`create_bound` with missing hardware writes nothing and returns the
error.** It does not fall back. The app catches `NoHardware`, tells the
user the wallet will be weaker, and calls `Wallet::create`, which
writes a v2 password file as it does today. Making the fallback a
second call the app has to write is what keeps the switch from being
silent. The same applies when the creation-time `agree` check fails.

`export_backup` needs an unlocked wallet and nothing else: no hardware
call, no unlock passphrase. It writes a v3 file with one password slot
under `backup_password` to `dest` with `write_new_secret_file` (mode
0600, refuses to overwrite). It rejects an empty password and applies
no other policy. The file opens with `Wallet::open` on any machine.

`Wallet` stops holding a bare `key` and `salt`. It holds either the v2
pair or, for v3, the `wallet_key` and the header bytes as read.
`persist` on a v3 wallet encrypts the body under `wallet_key` with a
fresh nonce and writes the stored header back unchanged. It needs no
password and causes no hardware prompt. `from_parts` stays v2.

Two flows need no new API:

- Restore on a new machine: `open(backup, backup_password)`, then
  `create_bound(path, wallet.data, unlock_password, hardware)`.
- Bind an existing v2 wallet: `open`, then `create_bound` at a
  temporary path, then rename over the old file.

### Not changed here

- `load` / `save` and the `CredentialProvider` keychain cache stay v2
  only. Given a v3 file they fail with a message naming `open_bound`.
  A cached wallet key in the login keychain would undo the binding, so
  v3 does not use the cache at all.
- No passphrase change, no add-slot or remove-slot call. A new
  passphrase is `create_bound` again.
- A v2 file is never upgraded on `persist`.

## Vectors

`SoftwareSecret::from_scalar([u8; 32])` is the stand-in. A
deterministic sealing function takes every random input explicitly, as
`encrypt_wallet_with_key_nonce` does for v2.

Fixtures in `crates/identikey-wallet/tests/fixtures/`, using the
existing `vector_wallet()` and `vector-password`:

- `ikeyw-v3-device.bin`: hardware scalar `0x33…`, ephemeral scalar
  `0x44…`, wallet key `0x55…`, salt `0x11…`, wrap nonce `0x66…`, body
  nonce `0x22…`, flags `0x00`.
- `ikeyw-v3-password.bin`: same wallet key, salt and nonces.

Tests check the encoder against the committed bytes and the decoder
against the fixture, as `vectors.rs` does for v2. The standard prints
the intermediates for the device vector: `pw_key`, `Z`,
`hardware_secret`, the 103-byte slot header, `slot_key`.

Negative cases: wrong hardware scalar gives `WrongDevice`; right
scalar and wrong password gives `WrongPassword`; device file opened
with no hardware gives `HardwareRequired`; one flipped bit in `flags`,
`hw_key` or `slot_count` fails; reserved flag bit set, `slot_count` 0
and 9, and a truncated slot are `Corrupt`; an unknown `slot_type`
before a valid slot is skipped and survives a rewrite; the v2 fixture
still opens.

## What a device slot is worth

- The file alone gives no offline guess. Checking a password needs
  `hardware_secret`, which needs the device.
- `hw_key` and `peer` are in the file in the clear. An attacker who can
  break P-256 recovers `Z` from them and is back to guessing the
  password against Argon2id. So the binding is classical, and under a
  P-256 break a device slot is as strong as a v2 file, not weaker.
- `flags` is what the backend said about itself at creation. The file
  authenticates the claim; it cannot prove it.
- Malware running as the user, with the wallet unlocked, reads the
  control key from memory. Unchanged, as the proposal says.

## Unverified hypotheses

- **hardware-secret-agree.** Claim: P-256 secret agreement works for a
  non-exportable key on the targeted Windows TPM via NCrypt
  `MS_PLATFORM_CRYPTO_PROVIDER`, on Linux via tss-esapi
  `TPM2_ECDH_ZGen` without assuming `tss` group membership, and on a
  Developer ID macOS build (Team ID 3GZ9RHNYZM). Unsigned macOS dev
  builds take the password slot.
  - confidence: low
  - verification: not empirically-tested
  - synthesis path: none yet
  - Nothing in this design has been run against a Secure Enclave or a
    TPM. The API names in the backend table are what the design expects
    to call, not what has been shown to work.
  - What the spike has to record, per platform: that a key created for
    agreement persists and reloads; that `agree` against a fixed peer
    equals the software result for the same public key; the prompt
    behaviour with presence required.
  - Windows specifically: whether the platform provider creates an
    ECDH P-256 key at all, which KDF `NCryptDeriveKey` accepts for it,
    and the byte order of what comes back. If it cannot agree, the
    fallback is `hw_kind = 0x02`, TPM RSA-OAEP unwrap of a random
    secret, described above and not yet laid out in bytes.
  - Linux specifically: that an unrestricted decrypt key can be a
    persistent owner-hierarchy primary, and what a user outside `tss`
    sees. The design already treats no access as no hardware.
  - If the claim fails on one platform, that platform ships the
    password path, labelled weaker, and the other two keep the device
    slot. The file format does not change.

## For advise

- `hardware_secret = SHA-256(Z)` rather than raw `Z`.
- macOS `UserPresence` instead of `BiometryCurrentSet`.
- `create_bound` errors and the app calls `Wallet::create` (v2) for the
  weaker path, so the v3 password slot is written only by
  `export_backup`. The alternative is a v3 password-slot writer for
  primary wallets too.
- `open_bound` as a new function beside `open`, rather than changing
  `open`'s signature.
