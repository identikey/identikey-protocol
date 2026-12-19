## ADDED Requirements

### Requirement: Platform hardware secret
The system SHALL NOT link a platform `HardwareSecret` backend until
that platform's spike verdict is `go`. Session-only macOS ECDH and
`SoftwareSecret` do not satisfy this requirement.

#### Scenario: Inconclusive spike
- GIVEN the hardware-secret-agree spike verdict is inconclusive
- WHEN a desktop build is produced from this change
- THEN the build does not gain `SecureEnclaveSecret` or a TPM backend
- AND signup continues to describe the wallet file as password-only
