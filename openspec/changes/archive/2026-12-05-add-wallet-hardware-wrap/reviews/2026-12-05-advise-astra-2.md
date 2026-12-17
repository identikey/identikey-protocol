> **ADVISE:** accept
> **READER:** astra-arch-review
> **SPAWN:** delegate-task advise-wallet-hw-wrap-2

Contract: `openspec/changes/add-wallet-hardware-wrap/design.md`, specifically “How a slot is made,” the slot derivation, and `HardwareSecret::agree`. This is the one material re-read of the previous send-back, not implementation or hardware validation.

The blocking algorithm rule is fixed. For hardware scalar `h`, public key `hw_key = hG`, and ephemeral pair `(e, E = eG)`, software computes `Z_sw = x(e(hG))`; a conforming backend computes the same ECDH x-coordinate `x(h(eG))`. Step 2 hashes the software value once. Step 3 consumes `agree(E)` as its already-hashed 32-byte result, without hashing again. The constant-time comparison in step 4 therefore succeeds for a conforming backend. Step 5 feeds that same `secret_hw` into the specified HKDF alongside `pw_key`, so creation and reopening agree on the slot key.

A mismatching secret or an agreement error exits at step 4 with no write, before step 5 wraps the wallet key and emits the slot. The Wallet API repeats the no-write requirement and requires an explicit separate call for password-only fallback. The amended contract preserves the proof-of-reopen gate.

Unknown `hw_kind`, including reserved `0x02`, is now explicitly skipped and preserved like an unknown slot type. The `WrongDevice` no-Argon2 guarantee is correctly limited to device attempts and the single-device-slot files emitted here; password slots in mixed files are tried first. No remaining material rule, gate-order, durability, or threat issue was found in this re-read.

Marked only “Fresh advise after preparation” complete in `tasks.md`. The owed creation success and mismatching-secret/no-file tests remain unchecked for act. No implementation tests were run; this acceptance establishes contract consistency, not backend correctness.

The `hardware-secret-agree` hypothesis remains unverified: run must spike persistence/reload, normalized agreement bytes, and presence behavior before act. Acceptance does not certify platform support or authorize implementing the unspecified RSA fallback without a completed contract and fresh review.
