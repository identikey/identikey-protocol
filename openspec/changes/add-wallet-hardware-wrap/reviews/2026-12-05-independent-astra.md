1. Pin the IKEYW key as a random wallet-scoped at-rest key; hardware operations belong in identikey-auth, with no separate REK crate.
2. Pin exact versioned framing, bounded slot parsing, canonical P-256 points, KDF inputs, and authenticated header coverage before implementing v3.
3. Require both password and a non-exportable device secret; refuse any password-only sibling slot that silently defeats a bound file's claim.
4. Pin agreement output normalization across platforms and separate agreement keys from existing authentication signing keys.
5. Refuse persistent caches of the wallet key or hardware secret that let a disk copy bypass either factor.
6. Require hardware availability and key identity checks before expensive password derivation, with cancellation distinct from unsupported hardware.
7. Refuse automatic downgrade on unlock or hardware failure; password-only creation must be an explicit caller choice.
8. Pin durable hardware-key lookup across restart and safe wallet persistence; missing keys must never be silently replaced while opening.
9. Require a portable backup with independent keying and explicit password-only protection, preserving envelope assertions and the original bound wallet.
10. Tradeoff: device binding improves stolen-file resistance but increases loss risk; backup/decline and honest presence guarantees must precede production claims.
