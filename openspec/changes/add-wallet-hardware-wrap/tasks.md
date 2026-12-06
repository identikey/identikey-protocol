# Tasks

- [x] `HardwareSecret` in `identikey-auth` (`secret.rs`): `P256Point`, `agree` returns `Result` of `SHA-256(Z)`, `SoftwareSecret`, `NoHardware` and `Cancelled`
- [x] v3 slot codec in `identikey-wallet` `slots.rs`: device slot and password slot, header AAD, HKDF as in `design.md`
- [x] `create_bound` writes one device slot and refuses when hardware cannot agree. No silent v2 fallback inside the call
- [x] `open` reads v2 and a v3 password slot. `open_bound` also tries the device slot for the passed hardware key
- [x] `export_backup` writes a new wallet key under a caller-supplied backup password, mode 0600, refuses overwrite and an empty password
- [x] `slots()` reports password, device, hardware, user presence, and whether the slot is this device
- [x] v3 `persist` reuses the stored header and a fresh body nonce, with no password and no hardware prompt
- [x] Software-stand-in vectors: v2 still opens, device slot opens only with the stand-in, backup opens with the backup password alone, wrong device does not run Argon2
- [x] `docs/standards/wallet-envelope-format.md` §5 describes the v3 shell and points at the vectors

Platform backends are a later bead, not this change. Steer 2026-12-05: land the format and the software stand-in; a Secure Enclave, Windows TPM, or Linux TPM backend waits until that platform's spike passes.

- macOS `SecureEnclaveSecret`
- Windows `TpmSecret`
- Linux `TpmSecret`
- [x] Fresh advise after preparation
- [ ] ASK: spike hardware-secret-agree no-go — re-steer. Session Secure Enclave ECDH matched CryptoKit. Unsigned persist failed (-34018). Windows, Linux, presence, and a Developer ID build were not tested. Finding: docs/spikes/hardware-secret-agree/finding.md
- [x] Advise 2026-12-05: creation compares SHA-256 of the software x-coordinate with `agree`'s already-hashed output. `device_slot_round_trip_and_backup` and `mismatched_secret_writes_nothing` cover it.
- [x] ASK: spike hardware-secret-agree no-go — re-steer. Decided 2026-12-05: land the format and software stand-in. Platform backends wait.
