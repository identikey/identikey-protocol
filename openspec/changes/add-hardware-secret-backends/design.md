# Design

No new envelope. The v3 slot and `HardwareSecret` trait already
landed. This change adds platform types behind that trait.

`hardware_secret` stays SHA-256 of the P-256 ECDH x-coordinate.
`hw_kind` `0x02` (RSA-OAEP) stays reserved and unimplemented.

Each backend is a separate spike. A `go` on macOS does not authorize
the Windows or Linux type. `SoftwareSecret` stays the test stand-in
and must not be presented as device protection.

## Unverified hypotheses

- `hardware-secret-agree` — P-256 secret agreement works for a non-exportable key on a Developer ID macOS build, on Windows TPM via NCrypt, and on Linux via tss-esapi `TPM2_ECDH_ZGen` without the `tss` group. Confidence: low outside session-only macOS ECDH. Verification: `docs/spikes/hardware-secret-agree/`. Synthesis: do not write the backend until that platform's verdict is `go`.
