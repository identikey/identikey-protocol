> **ADVISE:** send-back
> **READER:** astra-arch-review
> **SPAWN:** delegate-task advise-wallet-hw-wrap

Reviewed the current `design.md` and `tasks.md` after recording the blind ten-line take in `2026-12-05-independent-astra.md`. This is an architecture review, not implementation or hardware validation.

## Blocking: creation compares different cryptographic values

In `design.md`, “How a slot is made,” step 2 computes `Z_sw = x(e · hw_key)`, while step 3 assigns `hardware.agree(E)` to `Z_hw`. The `HardwareSecret` contract explicitly returns `SHA-256(Z)`, not `Z`. Step 4 then compares these values and refuses to write if they differ. A conforming backend therefore fails creation even when its ECDH operation is correct.

The rule that must change is the creation-time proof-of-reopen comparison: compare `SHA-256(Z_sw)` against the returned hardware secret in constant time, then feed that same normalized 32-byte secret into the specified HKDF. Hash exactly once on each side. This is an executable algorithm correction, not a request to rename `Z_hw`. Require a creation-path test with the conforming software stand-in that succeeds, plus a backend returning a different secret that fails before any wallet file is committed. Deterministic codec vectors alone do not establish this check.

I added one owed checkbox to `tasks.md`. `Fresh advise after preparation` remains unchecked.

## Steelman against the independent take

The design answers the main custody concerns well: a random wallet-scoped key stays in identikey-wallet; agreement remains in identikey-auth with separate persistent keys and load-only lookup on open; no REK crate is introduced. New bound files have one device slot, backups have a fresh wallet key, and v3 bypasses the persistent credential cache. These choices preserve both-factor protection against a copied live file and avoid letting a cracked backup unlock subsequent live ciphertext.

The layout bounds slot count and lengths, validates compressed points, authenticates the full header with the body, and preserves unknown slots on rewrite. Multiple slots are correctly treated as alternatives whose weakest protection governs the file. The separate `open_bound` API and explicit second-call password fallback fit the existing v2 API without silently changing protection. Keeping the unlocked wallet key in memory for persist is consistent with the stated at-rest threat model.

Hashing the agreement output is a reasonable cross-platform contract, provided the spike proves the exact normalized value. I do not require raw Z instead. macOS UserPresence is a defensible durability tradeoff against biometric-enrollment invalidation, but it includes login-password fallback; downstream UI must describe that honestly rather than promise biometric-only release.

## Nonblocking precision and remaining gate

The `WrongDevice` table promises no Argon2, while the general multi-slot opening algorithm tries password slots first. That promise holds for the single-device-slot files emitted here; qualify it for mixed files when documenting the public error. Also specify reader behavior for an unknown `hw_kind` separately from an unknown `slot_type`; kind 0x02 remains reserved and must not acquire an improvised implementation from the fallback sketch.

The platform table is a hypothesis, not evidence that any backend enforces presence or produces the agreed bytes. The existing `hardware-secret-agree` spike must prove persistence/reload, agreement normalization, and actual presence behavior. `run` must spike the unverified hypothesis before act; accepting an amended architecture would not certify hardware support. An RSA fallback that changes the trait and slot bytes needs a completed contract and fresh review before implementation.

No implementation, proposal, design, living-standard, or banner edits were made. No tests were run: this pass reviewed the contract and existing cited code only.
