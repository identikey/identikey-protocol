# add-hardware-secret-backends

> **PARKED** — revive when a Windows or Linux TPM is available. macOS signed persist, reload, ECDH, and UserPresence passed 2026-12-18 (`docs/spikes/hardware-secret-agree/finding.md`). Do not build the Windows or Linux backend before that.

## Why

IKEYW v3 can wrap a wallet key with `HardwareSecret`, and the only
implementation linked today is `SoftwareSecret`. A copied `wallet.ikeyw`
is still attackable offline until a platform backend exists. The
2026-12-05 spike did not pass for a shippable backend.

## What

- Keep the v3 slot shell and `SoftwareSecret` as they landed in
  `add-wallet-hardware-wrap`.
- Add `SecureEnclaveSecret`, `TpmSecret` (Windows NCrypt), and
  `TpmSecret` (Linux `TPM2_ECDH_ZGen`) only after that platform's
  spike verdict is `go`.
- Desktop keeps the password-only signup path until a backend is linked.

## Impact

- Capabilities: ADDED (platform `HardwareSecret` backends). No envelope
  schema change.
- ADRs: none. `docs/ARCHITECTURE.md` is not in this repo.

## User journey & surfaces

No new UI because desktop signup already says this build is
password-only and weaker (`identikey-desktop` `a8903d9`). A later
backend changes that sentence only when the matching spike has passed.

## Out of scope

- Implementing any backend while its spike is not `go`. Tracked here
  as the open ASK, not as code.
- RSA-OAEP fallback bytes. Unspecified; needs a new contract and a
  fresh advise.
- Assisted recovery, social recovery, multi-device sync, mobile,
  envelope payload changes, Argon2id parameter changes.
- Closing `ikp-wrq.3`'s device-slot acceptance. That acceptance is
  this change.

## Preparation

- Upstream: archive `openspec/changes/archive/2026-12-05-add-wallet-hardware-wrap`, protocol `477e4ad`. Trait is `HardwareSecret` in `crates/identikey-auth/src/secret.rs`.
- Spike: `docs/spikes/hardware-secret-agree/finding.md`, verdict `inconclusive`. Session macOS ECDH matched. Unsigned persist OSStatus -34018. Windows, Linux, presence, and a Developer ID build were not run.
- Desktop password gate: `identikey-desktop` `a8903d9`.
- Outcome: `revised` only in the sense that this change must not become ACTIVE BUILD on the current evidence.
- Authority: "activate and run" on `ikp-wrq`. Bounds include "do not implement a backend whose spike has not passed."
