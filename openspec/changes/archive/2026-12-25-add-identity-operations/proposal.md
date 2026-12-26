# Unified identity and publication operations

IMPLEMENTED · mjolnir-eayb · capability `identity-operations`

## Why

Unify signing and blob workflows before creating the Edgebox namespace.

## What Changes

- Resolve a named wallet identity or file reference explicitly and locally. Never fall back to another identity. Public export excludes secret material.
- Keep signed authority changes separate from Biscuit attenuation and issuer-mediated delegation. Never claim live authorization from offline inspection.
- Dispatch publication-specific authority operations to a trusted installed profile with explicit signer selection and no network.

No live activation, production keys or new wire formats.
