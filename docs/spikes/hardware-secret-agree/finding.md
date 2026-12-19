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

A Developer ID signed spike app (`io.identikey.desktop`, Team ID `3GZ9RHNYZM`, keychain group `3GZ9RHNYZM.io.identikey.desktop`, embedded `PapyrusProvisioning.provisionprofile`) created a Secure Enclave P-256 key, persisted it, reloaded it, and agreed with a CryptoKit software key. Both the session key and the reloaded key produced the same 32-byte x-coordinate as CryptoKit. The same pass succeeded with `UserPresence`. An earlier unsigned run could not persist (OSStatus -34018). Windows and Linux were not exercised.

## Evidence

`evidence.log` from `repro-command.sh` on 2026-12-18. Source is `Spike.swift`. Both runs printed `PASS signed-persist-ecdh`, including `persist presence=true`.

## Verdict: inconclusive

macOS signed persist and ECDH, with and without `UserPresence`, passed on this machine. That does not prove the Windows TPM or the Linux TPM.

## What Blocked Validation

No Windows TPM and no Linux TPM are on this machine.

## Recommended Follow-Up

A macOS `SecureEnclaveSecret` can be written against this result. Do not add the Windows or Linux backend until `MS_PLATFORM_CRYPTO_PROVIDER` and `TPM2_ECDH_ZGen` each return `go`.
