<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Reader scope

## Product boundary

rMdoc implements ISO/IEC 18013-5 reader operations for mobile documents
(mdocs), including mobile driving licences (mDLs). It provides a Rust API and
C, Swift and Kotlin bindings for use in applications that supply transport
and trust policy. The mDL profile builds on generic mdoc verification.

## Components

| Component | Scope | Notes |
| --- | --- | --- |
| Proximity reader | Included | QR and NFC engagement, request encoding, and session encryption over application-supplied BLE or NFC transport |
| Verification and reader authentication | Included | Issuer and device authentication, item digests, certificate profiles, validity, and request signing with a host-supplied signing capability |
| mDL policy | Included | ISO attributes, driving privileges, age statements, and explicit AAMVA, US REAL ID and European profile decisions |
| Native bindings and SDK | Included | C, Swift and Kotlin/JNI adapters and versioned Protobuf contracts |
| Externally supplied presentation context | Adapter only | Verification against an expected transcript supplied and bound by a host protocol |
| OpenID4VP and other remote protocols | Excluded | Request processing, handover construction and response delivery belong to the host protocol implementation |
| Credential issuance, wallet storage, holder presentation | Excluded | |
| BLE and NFC hardware stacks | Excluded | Platform adapters own radio access, NDEF, GATT and APDU handling, permissions and lifecycle |
| Trust-list ingestion and status fetching | Excluded | Injected by the deployment |
| Biometric liveness and image validation | Excluded | |

## Standards baseline

ISO/IEC 18013-5:2021 is the published baseline. Callers select a separate
profile for the supported edition-2 draft (DIS) features. The
[standards guide](docs/standards.md) lists supported profiles, algorithms and
host-supplied transcripts. The [security model](docs/security_model.md)
defines local resource limits and what verification establishes.

## Integration responsibilities

The library owns session freshness, ephemeral keys, transcript and handover
binding, direction-specific encryption, counters, termination and typed
outcomes. The host supplies:

- camera, NFC and BLE access, permissions and lifecycle;
- the captured engagement and handover;
- entropy, a trusted clock and cancellation;
- issuer trust anchors, certificate-status providers, issuer qualification,
  credential status and jurisdictional rules;
- reader certificates and signing keys, if reader authentication is used;
- for remote presentation, an expected transcript independently bound to a
  single-use transaction.

Physical interoperability depends on the platform adapters supplied by the
host. No claim of full ISO/IEC 18013-5 conformance or certification is made.

Start with the [Rust integration guide](docs/rust_integration.md) or the
[native integration guide](docs/native_integration.md).
