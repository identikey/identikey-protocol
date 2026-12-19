# Tasks

- [ ] ASK: spike hardware-secret-agree no-go — re-steer

The 2026-12-05 spike was `inconclusive`. On 2026-12-18 the signed
macOS half passed (`docs/spikes/hardware-secret-agree/finding.md`):
persist, reload, ECDH match, and `UserPresence`. Campaign authority
does not check this box. A `go` on one platform unblocks only that
platform:

- Signed macOS build, Team ID `3GZ9RHNYZM`, persist plus `UserPresence`. Passed 2026-12-18.
- Windows `MS_PLATFORM_CRYPTO_PROVIDER` P-256 ECDH.
- Linux `TPM2_ECDH_ZGen` via tss-esapi without assuming the `tss` group.
