# steer add-wallet-hardware-wrap

**When.** 2026-12-05
**Depth.** explicit

## Decided
- Default protection: device slot whenever hardware works; password slot otherwise, shown as weaker. No silent switch. (user)
  Why: a copied file should be useless off this machine, and the user must see when that failed.
- User presence: Touch ID or Windows Hello in addition to the passphrase. Linux is passphrase plus the device. (user)
  Why: the Secure Enclave does not rate-limit agreement, so presence is the second gate on platforms that have it.
- Lost device: signup does not finish until a backup is exported or the user explicitly declines. Holds until assisted recovery exists. (user)
  Why: a device slot makes a dead machine a dead wallet.
- Backup passphrase: a separate, longer or generated passphrase, not the 9-character unlock passphrase. (user)
  Why: the backup file is password-only and will be attacked offline.

## Skipped
- none

## Decided later
- Spike hardware-secret-agree was inconclusive. Session Secure Enclave ECDH matched CryptoKit. Unsigned persist failed with OSStatus -34018. Windows, Linux, presence, and a Developer ID build were not tested. (user, 2026-12-05)
  Choice: land the v3 format and `SoftwareSecret` now. A platform backend waits until that platform's spike passes.

## Feeds change
New wallets take a device slot when hardware can produce a secret, and a password slot otherwise, and the UI says which. Releasing the hardware secret requires Touch ID or Windows Hello where that exists, plus the passphrase; Linux is passphrase plus the device. Signup does not finish until the user exports a backup or declines. The backup file uses its own longer or generated passphrase. `export_backup` stays a password-only file with no hardware and no server. The platform ECDH spike is still unverified and is not a reason to drop the device slot.
