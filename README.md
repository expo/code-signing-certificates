# @expo/code-signing-certificates

A library for working with expo-updates code signing certificates.

## Migrating to 0.1

Keys are now native Node `KeyObject`s, and certificates and CSRs use package-owned types.
Replace Forge type annotations with the package's exported types; Forge inspection and mutation
methods are no longer available. Existing Expo credentials and manifest signatures
remain interoperable. Helpers remain synchronous.

- PEM imports read the first block. Compact blocks, JavaScript whitespace in the Base64
  body, surrounding quotes or assignment text, and adjacent blocks are supported.
  Imports reject a first block with a missing or mismatched footer, invalid Base64,
  or an unexpected label. Callers must decode literal escapes such as `\n` first.
- Development certificate project IDs and scope keys must be nonempty printable ASCII
  without commas or surrounding spaces. Scope keys are limited to 255 characters.
  Legacy slash-free scopes are supported. The caller validates project identity.
- Certificate and CSR imports reject RSA-PSS signatures with a message digest other than
  SHA-256, including during inspection. This restriction applies to the message digest
  independently of the MGF1 hash. Keys must be unrestricted RSA keys.
- Self-signed generation requires a strictly later end time. Both dates are truncated
  to whole seconds when encoded. A positive subsecond interval can encode to a single
  instant, so use a longer interval when a usable validity window is required.

[![tests](https://github.com/expo/code-signing-certificates/workflows/tests/badge.svg)](https://github.com/expo/code-signing-certificates/actions?query=workflow%3Atests)
[![codecov](https://codecov.io/gh/expo/code-signing-certificates/branch/main/graph/badge.svg?token=tZvsh5UDLO)](https://codecov.io/gh/expo/code-signing-certificates)
[![npm](https://img.shields.io/npm/v/@expo/code-signing-certificates)](https://www.npmjs.com/package/@expo/code-signing-certificates)
[![NPM](https://img.shields.io/npm/l/@expo/code-signing-certificates)](https://www.npmjs.com/package/@expo/code-signing-certificates)

# Running Scripts

Choose script you want to run from scripts directory and look up the corresponding yarn script in package.json.

1. `yarn`
1. `yarn <yarn-script-name>`
