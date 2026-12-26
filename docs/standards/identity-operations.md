# IdentiKey identity operations

See [identity workflows](../../ikey/IDENTITY.md) and [offline capabilities](../../ikey/CAP.md).

### Requirement: Explicit custody
The system SHALL resolve a named wallet identity or file reference explicitly and locally. Never fall back to another identity. Public export excludes secret material.

#### Scenario: Explicit custody
- GIVEN a missing identity and another active identity
- WHEN a signing operation selects the missing identity
- THEN the operation fails without signing

### Requirement: Separate delegation mechanisms
The system SHALL keep signed authority changes separate from Biscuit attenuation and issuer-mediated delegation. Never claim live authorization from offline inspection.

#### Scenario: Separate delegation mechanisms
- GIVEN an attenuated token
- WHEN a holder requests an offline cross-key grant
- THEN the client refuses to mint a replacement issuer token

### Requirement: Owner operations
The system SHALL dispatch publication-specific authority operations to a trusted installed profile with explicit signer selection and no network.

#### Scenario: Owner operations
- GIVEN an absent profile
- WHEN a caller requests a publication authority
- THEN the CLI fails without using PATH discovery or sending keys

### Requirement: Explicit publication signer

The client SHALL select the requested Ed25519 identity and SHALL refuse a
failed unlock, unsupported scheme, mismatched public key or missing name.
Noninteractive operation SHALL fail if a prompt is required.

#### Scenario: Same seed, different custody

- GIVEN the same disposable key in a wallet and a protected file
- WHEN each signs the same canonical publication record
- THEN both envelopes have identical bytes

#### Scenario: Missing companion

- GIVEN an unrelated program of the same name on PATH
- WHEN the required co-installed helper is absent
- THEN the command fails without invoking the unrelated program
