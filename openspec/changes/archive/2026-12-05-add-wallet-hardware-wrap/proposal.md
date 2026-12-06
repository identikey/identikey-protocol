# add-wallet-hardware-wrap

> **ACTIVE BUILD**

Campaign authority: "activate all and run" on ikp-wrq (2026-12-05).
Preparation: design.md drafted by Fable 5.2 (medium) from the existing
v2 shell in `crates/identikey-wallet/src/format.rs` and the enclave
signers in `identikey-auth`. Outcome: revised. The byte layout, the
hashed ECDH secret, `open_bound`, and the no-silent-fallback
`create_bound` are in `design.md`. Authority bounds are the steer
decisions and the proposal non-goals. Spike `hardware-secret-agree`
is still unverified.

**Rigor:** architecture (wallet file format, key custody, three platforms)

## Why

An IKEYW v2 wallet is protected by its password alone. The file key is
`Argon2id(password, salt)`, so anyone who copies `wallet.ikeyw` can guess
passwords offline, at their own pace, on their own hardware. The desktop
app accepts a 9-character passphrase. Argon2id (64 MiB, t=3) slows a
guess; it does not stop a weak passphrase from falling.

The device key already uses hardware on all three platforms
(`identikey-auth`: Secure Enclave, Windows TPM via NCrypt, Linux TPM via
tss-esapi). The wallet's control key does not. This change binds the
wallet file to the device's hardware as well as the password, so a
copied file is useless away from the machine.

## What

- ADD file version `IKEYW` v3. The envelope is encrypted under a random
  32-byte wallet key. The header carries one or more **key slots**, each
  wrapping that wallet key. v2 files stay readable.
- ADD a **device slot**: the slot key is derived from both the password
  and a secret only this device's hardware can produce.
  `slot_key = HKDF-SHA256(Argon2id(password, salt) || hardware_secret, info = slot header)`.
  `hardware_secret` is a P-256 ECDH between a non-exportable hardware key
  and a public point stored in the slot. Both factors are needed; neither
  alone opens the file.
- ADD a **password slot**: the v2 construction, password only. Used for
  an explicit backup export and for machines with no usable hardware.
- ADD to `identikey-auth` a small `HardwareSecret` trait beside `Signer`
  (`fn agree(&self, peer: &P256Point) -> Zeroizing<[u8; 32]>`), with
  backends for macOS (Secure Enclave key exchange), Windows (NCrypt
  platform provider secret agreement), Linux (TPM2 ECDH ZGen).
- ADD to `identikey-wallet`: `Wallet::create_bound`, `Wallet::open` that
  reads either version, `Wallet::export_backup(password)` writing a
  password-slot file, and `Wallet::slots()` so an app can show the user
  honestly which protection the file has.
- MODIFY `docs/standards/wallet-envelope-format.md` §5 (encryption
  shell) and add vectors for a v3 file with a software stand-in for the
  hardware secret.

Capability: `wallet-envelope` (MODIFIED).

## What this does and does not buy

- A stolen file, or a stolen backup of the machine's disk, cannot be
  attacked offline. The attacker needs the device too.
- It does **not** keep the control key out of process memory. Ed25519
  and ML-DSA keys cannot live in the Secure Enclave or a TPM, so the seed
  is decrypted into memory for each control signature, as today. Malware
  running as the user while the wallet is unlocked can still take it.
  Ordinary login does not use the control key (it uses the device key,
  which never leaves hardware), so this exposure is limited to identity
  changes.
- Hardware binding is not rate limiting on macOS: the Secure Enclave
  will run the key agreement as often as asked. Attempts are limited only
  by needing the device (and Touch ID, if required).

## Exit test

The control key must be able to leave. `export_backup` writes an
ordinary password-only file that any IKEYW reader opens with no hardware
and no server. A user who exports can walk away with the key. A design
where the wallet key can never leave the enclave fails the test and is
rejected.

## Open decisions (the user's)

1. **Default.** Recommended: device slot whenever hardware is usable;
   password slot otherwise, shown plainly in the UI as weaker. Never a
   silent switch between them, the same rule as device-key enrollment.
2. **User presence.** Recommended: require Touch ID / Windows Hello to
   release the hardware secret, in addition to the passphrase. Linux TPM
   has no biometric; there it is passphrase plus device.
3. **Lost device.** With a device slot, a dead machine means a dead
   wallet unless a backup was exported. Recommended: signup does not
   finish until the user has exported a backup or explicitly declined,
   until assisted recovery exists.
4. **Backup strength.** A backup file is password-only by nature.
   Recommended: a separate, longer backup passphrase (or a generated
   one) rather than reusing the 9-character unlock passphrase.

## Unverified, to settle in a spike before the design is written

- Windows: that `MS_PLATFORM_CRYPTO_PROVIDER` performs P-256 secret
  agreement with a TPM-held key on the TPM versions we target. If not,
  fall back to TPM RSA-OAEP unwrap of a random secret.
- Linux: `TPM2_ECDH_ZGen` availability through tss-esapi with an
  owner-hierarchy persistent key, and behaviour without `tss` group
  access.
- macOS: needs a Developer ID signed build with the keychain access
  group entitlement (Team ID 3GZ9RHNYZM). Unsigned dev builds cannot
  persist a Secure Enclave key and will take the password slot.

## User journey & surfaces

A person creating a wallet on a machine with hardware gets a device
slot. Touch ID or Windows Hello runs once at creation, then again on
each unlock, in addition to the passphrase. Linux asks only for the
passphrase, and the device must be this one. If hardware cannot
produce a secret, the app shows that the file will be password-only
and writes today's v2 file. Signup on the desktop does not finish
until they export a backup or decline. The backup asks for its own
longer passphrase and opens on any machine with that passphrase alone.
Opening the device-bound file on another machine fails without the
hardware key and does not spend Argon2.

The crate does not draw that UI. `slots()` and the typed errors are
what the desktop brief (ikp-wrq.3) reads.

## Out of scope

- Assisted recovery, social recovery, and multi-device sync.
- Mobile (iOS Secure Enclave and Android StrongBox fit the same trait;
  a later change).
- Changing the envelope contents or the Argon2id parameters.

## Already landed as groundwork (2026-12-05)

`identikey-wallet` has a prompt-free API (`Wallet::create`, `open`,
`persist`, `format::seal_with_password`, `open_with_password`), the
terminal prompts are behind the default `prompt` feature, and a wallet
with no key can no longer be written under the all-zero placeholder.
