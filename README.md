# @expo/code-signing-certificates

A library for working with expo-updates code signing certificates.

## Migrating to 0.1

Keys are now native Node `KeyObject`s, and certificates and CSRs use package-owned types.
Replace Forge type annotations with the package's exported types; Forge inspection and mutation
methods are no longer available. Existing Expo credentials and manifest signatures
remain interoperable. Helpers remain synchronous. Supported runtimes are Node 20.18.3 or
later in the 20.x line and Node 22 or later. Exchange certificates and CSRs between
different package versions through PEM. TypeScript treats their wrapper classes as
distinct types across versions.

- PEM output uses LF line endings. Common names must be nonempty, well-formed Unicode.
  Names outside the ASN.1 PrintableString repertoire use UTF8String. Issuance preserves
  the CSR's subject, including UTF-8 values and multi-valued relative distinguished names.
- Self-signed validation compares the DER encodings of the parsed issuer and subject.
  Two names can display identically while using different string types or grouping.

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

Before issuing a development certificate, the server must authorize the requester for
the project and check the issuer's trust, CA status, validity and private key match.
Issuance uses local calendar dates. It starts yesterday and sets the end date to
yesterday's day of the month plus 30 in the current month. Month overflow can extend
the interval, and daylight saving changes can shift its duration by an hour.

[![tests](https://github.com/expo/code-signing-certificates/workflows/tests/badge.svg)](https://github.com/expo/code-signing-certificates/actions?query=workflow%3Atests)
[![codecov](https://codecov.io/gh/expo/code-signing-certificates/branch/main/graph/badge.svg?token=tZvsh5UDLO)](https://codecov.io/gh/expo/code-signing-certificates)
[![npm](https://img.shields.io/npm/v/@expo/code-signing-certificates)](https://www.npmjs.com/package/@expo/code-signing-certificates)
[![NPM](https://img.shields.io/npm/l/@expo/code-signing-certificates)](https://www.npmjs.com/package/@expo/code-signing-certificates)

# Running Scripts

Choose script you want to run from scripts directory and look up the corresponding yarn script in package.json.

1. `yarn`
1. `yarn <yarn-script-name>`

## Verifying a release candidate

Use Node 24 and Yarn Classic for development. Run `yarn --frozen-lockfile`, `yarn lint`,
`yarn typecheck` and `yarn test --coverage`. The production build (`yarn tsc`) bundles
the ASN.1 libraries together so their decorators and parser share a registry. It also
generates declarations and third-party notices. Both `npm pack` and `yarn pack` run
this build automatically through `prepack` when lifecycle scripts are enabled.

Run `node --test scripts/packed-test.mjs` with npm, Yarn Classic, tar and OpenSSL
available. This builds a clean candidate and checks both archive formats, installed
consumers and certificate chains. Set `PACKED_OUTPUT` to a file path to keep the npm
archive. To repeat the installed consumer checks on a different supported Node version,
use the same file with the command below. This mode fails unless every installed check
runs, so do not select the checks with a test name filter.

```sh
PACKED_MODE=consumers PACKED_TARBALL=/path/to/candidate.tgz node --test scripts/packed-test.mjs
```

The suite compiles a cross-version consumer that exchanges PEM. Set
`CHECK_CROSS_VERSION_TYPES=1` to additionally probe direct object assignment, which
currently fails because the versions have separate private fields.
