<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<div align="center">

# ReallyMe rmdoc

**Rust reader and verifier for ISO/IEC 18013-5 mobile documents (mdocs) and mobile driving licences (mDLs)**

[![CI](https://github.com/reallyme/rmdoc/actions/workflows/ci.yml/badge.svg)](https://github.com/reallyme/rmdoc/actions/workflows/ci.yml)
[![MSRV](https://img.shields.io/badge/MSRV-1.100.1-475569)](.github/workflows/checks.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)

</div>

rmdoc reads and cryptographically verifies mdocs, including mDLs. It checks
issuer and device authentication and disclosure integrity, binding verified
disclosures to the original request and session.

The reader separates document verification from platform transport and deployment
trust. Applications supply engagement data, BLE or NFC transport, issuer trust
and certificate-status policy. Applications integrate through Rust APIs or scoped
C, Swift and Kotlin bindings.

## Installation

The minimum supported Rust version for the workspace is **1.100.1**. The
[`msrv` CI job](.github/workflows/checks.yml) runs each crate's tests with all
features and locked dependencies.

Until the first crates.io release, install the `reallyme-mdoc-reader` facade
from a local rmdoc checkout. This command assumes the checkout sits beside
your application's Cargo project.

```sh
cargo add --path ../rmdoc/crates/mdoc-reader --features native,sdk,mdl
```

The facade enables no features by default. Choose the provider feature for
your target and add `sdk` or `mdl` as needed. See
[feature selection](docs/rust_integration.md#packages-and-features).

| Feature | What it enables |
| --- | --- |
| `native` | Reader operations with the native Rust crypto provider |
| `wasm` | Reader operations with the WebAssembly crypto provider |
| `sdk` | Typed and binary Protobuf reader operations |
| `mdl` | mDL profile and acceptance policy |

## Quick start

Run the [Rust reader integration test](crates/mdoc-reader/tests/test_fresh_verified_sdk.rs)
from the rmdoc checkout. It uses a synthetic mDL and an in-process transport.

```sh
cargo test --locked -p reallyme-mdoc-reader --features native,sdk,mdl \
  --test fresh_verified_sdk \
  fresh_encrypted_exchanges_authenticate_and_project_only_requested_values -- --exact
```

The test requests `family_name` in an `EncodeRequest`. It sets up
`FreshReaderOperation` with a transport selection and factory, a crypto
provider, an entropy source and session control, then calls `verify_protobuf`
with issuer trust and certificate-status policy. The decoded `VerifyResponse`
contains the requested, authenticated family name and records the device proof.

Supply your own transport and trust inputs in an application. Use the
[verification outcome](docs/rust_integration.md#outcomes) and your deployment's
[mDL acceptance policy](docs/mdl_policy.md#batch-acceptance) to make an
application decision.

## Capabilities

| Area | Support |
| --- | --- |
| Proximity presentation | ISO/IEC 18013-5:2021 and [selected ISO/IEC DIS 18013-5 edition-2 draft features](docs/standards.md#edition-2-draft-features) over host-supplied BLE or NFC transport |
| Cryptographic verification | Issuer and device authentication, disclosure integrity, and binding to the original request and session |
| mDL profile and acceptance policy | ISO mDL data elements and AAMVA extensions, with [policy checks](docs/mdl_policy.md#issuer-authenticated-profile-decisions) for supported US REAL ID and European mDL profiles |
| Remote presentation verification | Issuer and device signature verification for supported ISO/IEC TS 18013-7:2025 and OpenID4VP 1.0 handovers. The host implements the presentation protocol and supplies the transaction-bound transcript |

See the [reader scope](READER_SCOPE.md) and [standards guide](docs/standards.md)
for supported profiles. The [validation guide](conformance/README.md) covers
automated tests, standards vectors, fuzzing and the limits of those checks.

## Documentation

| Guide | Contents |
| --- | --- |
| [Rust integration](docs/rust_integration.md) | Engagement, transport selection, sessions, reader operations and outcomes |
| [Native integration](docs/native_integration.md) | C, Swift and Kotlin bindings, callbacks, tickets and ownership |
| [Trust and certificates](docs/trust.md) | Issuer trust, certificate profiles, reader credentials and deployment trust |
| [mDL policy](docs/mdl_policy.md) | ISO, AAMVA, REAL ID and EU policy, age questions and batch acceptance |
| [Security model](docs/security_model.md) | Exact-byte handling, limits, ownership and what verification establishes |
| [Standards](docs/standards.md) | Profiles, algorithms and draft feature support |
| [SDK contract](contracts/README.md) | Protobuf schemas, native boundary and compatibility |
| [Validation](conformance/README.md) | Tests, vectors and fuzzing |
| [Releasing](docs/releasing.md) | Local checks, CI lanes and crate releases |

## Limitations

Issuer signature verification establishes the integrity and authenticity of the
signed data relative to the signing key. The deployment's approved certificate
authorities and certificate-status policy determine whether the signer is
trusted. Applications make their own acceptance decisions, including holder
liveness, consent and legal acceptance. Treat undisclosed attributes as unknown
and distinguish them from authenticated `false` values. See the
[security model](docs/security_model.md).

Physical BLE and NFC interoperability depends on the supplied platform
adapters. The project's [standards claims](docs/standards.md#conformance-statement)
cover individual features. Full standards conformance and certification are
outside the scope of those claims.

## Security

Report suspected vulnerabilities using the
[GitHub private vulnerability reporting form](https://github.com/reallyme/rmdoc/security/advisories/new)
and follow the [ReallyMe security policy](https://github.com/reallyme/.github/blob/main/SECURITY.md).

Include the affected crate, version or exact commit, potential impact and a
minimal synthetic reproduction. Exclude real identity documents, personal data,
credentials and private keys. Keep details private while maintainers investigate
and coordinate disclosure.

Consult the [releases](https://github.com/reallyme/rmdoc/releases) and
[security advisories](https://github.com/reallyme/rmdoc/security/advisories)
for versions containing security fixes.

## Contributing

Contributors sign the [ReallyMe Contributor License Agreement](https://github.com/reallyme/.github/blob/main/CLA.md)
through the check on their pull request. The workflow records signatures in
`signatures/cla.json` on the public `cla-signatures` branch. The pull request
signature comment is also public.

## License

The project source code is licensed under either the [MIT License](LICENSE-MIT)
or the [Apache License, Version 2.0](LICENSE-APACHE), at your option. See
[NOTICE](NOTICE) for third-party licence terms.

## Copyright and Trademarks

Copyright © 2026 ReallyMe Technologies Limited.

ReallyMe is a trademark of ReallyMe LLC.
