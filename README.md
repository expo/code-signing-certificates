# @expo/code-signing-certificates

A library for working with expo-updates code signing certificates.

## Migrating to 0.1

Keys are now native Node `KeyObject`s, and certificates and CSRs use package-owned types.
Replace Forge type annotations with the package's exported types; Forge inspection and mutation
methods are no longer available. Existing PEM keys, certificates, CSRs, and manifest signatures
remain interoperable, so credentials do not need regeneration. Helpers remain synchronous.

## ML-DSA-87

Self-signed code signing certificates can use ML-DSA-87 (FIPS 204), a post-quantum signature
algorithm, in place of RSA. RSA stays the default.

```ts
const keyPair = generateKeyPair('ml-dsa-87');
const certificate = generateSelfSignedCodeSigningCertificate({ keyPair, ...rest });
const signature = signBufferMLDSA87AndVerify(keyPair.privateKey, certificate, manifest);
```

- ML-DSA-87 needs Node.js 24.7.0 or later. `isMLDSA87Supported()` reports whether the current
  runtime has it. On older runtimes the ML-DSA-87 functions throw an error that says so, and RSA
  keeps working.
- Certificates follow RFC 9881: the `id-ml-dsa-87` identifier, without parameters, names both the
  public key and the signature. A certificate that mixes RSA and ML-DSA-87 is rejected.
- Signatures are pure ML-DSA with an empty context string. The signed message is the buffer itself,
  not a hash of it.
- Private keys are written as PKCS #8 (`-----BEGIN PRIVATE KEY-----`).
- Development certificates, which are issued from a CSR, support RSA only.

[![tests](https://github.com/expo/code-signing-certificates/workflows/tests/badge.svg)](https://github.com/expo/code-signing-certificates/actions?query=workflow%3Atests)
[![codecov](https://codecov.io/gh/expo/code-signing-certificates/branch/main/graph/badge.svg?token=tZvsh5UDLO)](https://codecov.io/gh/expo/code-signing-certificates)
[![npm](https://img.shields.io/npm/v/@expo/code-signing-certificates)](https://www.npmjs.com/package/@expo/code-signing-certificates)
[![NPM](https://img.shields.io/npm/l/@expo/code-signing-certificates)](https://www.npmjs.com/package/@expo/code-signing-certificates)

# Running Scripts

Choose script you want to run from scripts directory and look up the corresponding yarn script in package.json.

1. `yarn`
1. `yarn <yarn-script-name>`
