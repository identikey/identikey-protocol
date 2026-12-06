---
spike_id: hardware-secret-agree
hypothesis_id: hardware-secret-agree
source_synthesis: null
run_at: 2026-12-05T00:00:00Z
time_spent_min: 15
verdict: inconclusive
version-pinned: null
---

# Spike: hardware P-256 secret agreement

## Claim Tested

P-256 secret agreement works for a non-exportable key on the targeted Windows TPM via NCrypt, on Linux via tss-esapi TPM2_ECDH_ZGen without assuming tss group membership, and on a Developer ID macOS build.

## Minimal Test

A session-only Secure Enclave P-256 key on this Mac agreed with a CryptoKit software key. Both sides produced the same 32-byte x-coordinate. SHA-256 of that value is the normalized secret the design uses. A permanent keychain write of the same key, unsigned, failed. Windows, Linux, Touch ID, and a Developer ID signature were not exercised.

## Evidence

`evidence.log` from `repro-command.sh`. Source is `Spike.swift`.

## Verdict: inconclusive

This Mac can compute a non-exportable Secure Enclave ECDH shared secret that matches software, and an unsigned build cannot store that key. That does not prove the Windows TPM, the Linux TPM, user presence, or a signed macOS build.

## What Blocked Validation

No Windows TPM and no Linux TPM are on this machine. Persistence needs a Developer ID signed build with the keychain access group (Team ID 3GZ9RHNYZM). The spike omitted `UserPresence` so it would not sit on a Touch ID prompt.

## Recommended Follow-Up

Re-run the same agreement on a signed macOS build, on a Windows TPM with `MS_PLATFORM_CRYPTO_PROVIDER`, and on Linux `TPM2_ECDH_ZGen` without the `tss` group. Until those three pass, do not treat the device slot as shippable on those platforms. The session-only macOS result is enough to keep the hashed-Z contract.
