<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Rust integration

This guide describes how a Rust embedder runs a proximity exchange with the
`reallyme-mdoc-reader` facade and the crates beneath it. Native C, Swift and
Kotlin consumers use the same operations through the
[native integration](native_integration.md) layer. See the
[security model](security_model.md) for trust boundaries and data ownership.

## Packages and features

See [installation](../README.md#installation) to add the facade. The minimum
supported Rust version is 1.100.1.

| Feature | Effect |
| --- | --- |
| `native` | Reader operations with the native Rust cryptographic provider |
| `wasm` | Reader operations with the WebAssembly cryptographic provider |
| `sdk` | Typed and binary Protobuf operations (`EncodeRequest`, `VerifyResponse`) |
| `mdl` | mDL profile policy, age witnesses and aggregate batch acceptance |

For deployment, enable `native` on native targets or `wasm` on
`wasm32-unknown-unknown`. Native CI also checks both features together with
`--all-features`. The application passes the crypto provider explicitly when it
starts the reader operation.

The facade has an empty default feature set. Cargo can enable `sdk` and `mdl`
independently. To use their facade operations, also enable `native` or `wasm`.
The aggregate batch operation requires both `sdk` and `mdl`.

## What the host supplies

The library owns request encoding, session cryptography, verification and
typed outcomes. The host supplies every input that depends on the platform or
the deployment:

| Input | Responsibility |
| --- | --- |
| Acquisition | The scanned `mdoc:` URI, or the original NFC Handover Select (and Request, for negotiated handover) plus the carrier record from the same tap |
| Native transport | A `NativeTransportFactory` that prepares one BLE or NFC channel and exchanges complete session messages |
| Entropy | A trusted entropy source for ephemeral reader keys |
| Operation control | Cancellation and deadline signals that the native channel also honours while blocked |
| Trusted clock | A clock sampled after the channel closes, used for issuer, status and mDL policy |
| Issuer trust | Approved IACA certificates, a trust-source identity and certificate-status providers (see [trust](trust.md)) |
| mDL policy | Regional profile and purpose, credential status and jurisdictional rule providers (see [mDL policy](mdl_policy.md)) |
| Reader credential | Optional: a current reader certificate path and an opaque signing capability |

Platform code owns camera and radio access, permissions, NDEF parsing, GATT
fragmentation, ISO-DEP/APDU chaining and application lifecycle.

## Device engagement and acquisition

The reader binds the session to the exact engagement and handover the host
captured. Received fields never choose the acquisition method.

- **QR.** `QrDeviceEngagement::decode` accepts the `mdoc:` scheme
  (case-insensitive, per [RFC 3986 section 3.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.1))
  followed by canonical unpadded base64url. Padding, authority, query, fragment
  and percent escapes are rejected. QR engagement must carry retrieval methods.
- **Static NFC.** The Handover component carries the exact Handover Select
  message and a null Request. Engagement must not carry retrieval methods;
  NFC uses Alternative Carrier Records.
- **Negotiated NFC.** The Handover component carries both exact messages. An
  empty Request is rejected rather than treated as static handover.

The Handover structure follows ISO/IEC 18013-5:2021 clause 9.1.5.1 (draft
12.7.1). Decoded and re-encoded NDEF records cannot replace the original
message bytes in the session transcript.

### Retrieval methods

`DeviceRetrievalMethods` validates the received method list (2021 clause
8.2.1.1, draft 9.1). Wi-Fi Aware and unknown method versions are recognised
but reported as unsupported; they never become usable transports.

| Options | Checked by the reader | Left to the platform adapter |
| --- | --- | --- |
| NFC | Command data-field limit 255–65535 bytes, response limit 256–65536 bytes (2021 8.3.3.1.2, draft 11.2) | Effective platform limits, APDU framing and chaining |
| BLE | Mode flags agree with UUID presence; 16-byte UUIDs, RFC 4122 variant 1 (2021 8.3.3.1.1.2, draft 11.1.2) | Mode selection, scanning, advertising and connection |
| BLE address | Allowed only with mdoc peripheral-server support; six octets plus address type | Address allocation and availability |
| Draft L2CAP PSM | Preserved as an unverified hint | Any L2CAP channel; the hint enables nothing |

### Transport selection

`ReaderAcquisition::with_transport_plan` scopes a transport plan to the
original capture:

- For QR, pass the scanned URI and either an advertised method index or
  `QrMethodSelection::FirstCompatible`, which takes the first entry supporting
  the selected transport and BLE role.
- For NFC, pass the original Select (and Request) bytes, the DeviceEngagement
  record payload and the selected carrier projected by the native NDEF parser
  from the same capture.

`NfcReaderPlan` intersects the peer's advertised capacities with the native
adapter's data-field limits. Short-length APDUs cap command and response data
at 255 and 256 bytes. `BleGattReaderPlan` fixes the GATT role, service UUID and
characteristic UUIDs. The draft (clause 11.1.3.1) recommends mdoc
central-client mode when both modes are available, which makes the reader a
peripheral server. Only a reader GATT server exposes the Ident
characteristic; its 16-byte value is HKDF-SHA256 over the exact received
`EDeviceKeyBytes`, with no salt and the label `BLEIdent` (2021 8.3.3.1.1.3).
Ident is routing metadata and is not an authentication decision.

Invalid selections fail with a typed reason before any native preparation.

## Session lifecycle

`ReaderSession::open_on` combines the acquisition-bound plan, the locally
encoded session transcript, session-key derivation and the native factory. It
checks that the plan and the transcript come from the same acquisition before
the factory runs. The lower-level `ReaderSession::open` accepts an externally
configured channel; its caller then owns that association.

| Phase | Behaviour |
| --- | --- |
| Preparation | The factory returns an unactivated channel. It may allocate a native handle but must not send protocol messages or retain borrowed plans |
| First request | Sent as `SessionEstablishment` with the exact `EReaderKeyBytes` used in the transcript |
| Later requests | Sent as `SessionData`; each call sends once and receives one complete message |
| Termination | `finish` sends status 20 and releases the channel. Received status 10, 11 or 20 ends the session |
| Failure | Decoding or decryption failure triggers at most one unencrypted status 10 or 11 report, then closure. The original typed error is preserved |
| Interruption | Cancellation and deadline checks run around native I/O, before plaintext is exposed and after closure. Any failure destroys the session keys |

The session never retries a message, resets a counter, clones its state or
reconnects silently. Data accompanying status 20 must pass AEAD before
plaintext is returned. Status codes are outside ciphertext authentication and
establish no identity or acceptance. BLE End is reported as a distinct native
event.

The native adapter must release handles promptly on close without waiting for
remote progress, release them on destruction even after a failed close, and run
off platform UI and binder threads.

## Reader operations

### Fresh single-document operation

With the `sdk` feature, `FreshReaderOperation` takes a binary
`EncodeRequest`, validates it and the engagement profile before generating
keys or preparing a channel, runs the exchange, and returns a generated
`VerifyResponse` after the session ends.

```rust,ignore
use mdoc_reader::FreshReaderOperation;

let outcome = FreshReaderOperation {
    selection: &transport_selection,
    factory: &mut transport_factory,
    crypto: &crypto,
    entropy: &mut entropy,
    control: &mut control,
}
.verify_protobuf(protobuf_request_bytes, verification_policy, configure_issuer_trust)?;
```

The verified branch contains only matched, authenticated disclosures and a
count of requested elements that were not returned. A rejected request, an
absent document and a failed verification are distinct results. Source:
[`verify_fresh_request.rs`](../crates/mdoc-reader/src/verify_fresh_request.rs).

### Active session

Callers that already own a [`ReaderSession`](../crates/mdoc-proximity/src/manage_session.rs)
can send unsigned or reader-signed requests through
[`request_verified_document.rs`](../crates/mdoc-reader/src/request_verified_document.rs).

### Typed exchange

[`complete_reader_request`](../crates/mdoc-reader/src/complete_reader_request.rs)
sends a typed request (ordered requests, draft use cases and encrypted groups
are supported) and completes channel release before returning a
`CompletedReaderExchange`. Failed sends, uncertain delivery, peer failure,
malformed or absent responses, failed close and interruptions produce no
exchange. Consume it once with `with_response`; the resulting
`DeliveredReaderResponse` exposes the original outer response together with the
sent request and session transcript. With the `mdl` feature,
`bind_delivered_mdl_batch` accepts an accepted mDL batch only if it was built
from those same objects, and re-checks operation control after verification.

### Aggregate batch operation

With `native,sdk,mdl` (or `wasm,sdk,mdl`), `FreshReaderOperation::verify_batch`
accepts a generated `VerifyBatchRequest` and `verify_batch_protobuf` accepts
its binary form. On an existing session use `verify_batch_request` or
`verify_batch_request_protobuf`. The command, providers and results are
described in [mDL policy](mdl_policy.md#aggregate-batch-operation).

The pipeline completes and closes the channel, opens every encrypted group,
authenticates each associated document once, evaluates each original
request's regional policy and then assesses the whole batch. A later
authentication, profile, allocation or control failure suppresses earlier
successes. A configured `BatchReaderAuthentication` uses the session's current
reader credential; the command cannot disable signers that the deployment
requires.

### Reader authentication

1. Resolve the reader certificate path at the signing time with
   `resolve_ssi_reader_credential`.
2. Compose its certificate profile with `verify_reader_certificate_profile`
   (see [trust](trust.md#reader-credentials)).
3. Create a `ReaderRequestSigner` from that profile. Its edition must match the
   session transcript.
4. Call `ReaderSession::authenticate_request` with an opaque signing
   capability. The signer produces a detached, untagged COSE_Sign1 with
   ES256/P-256, ES384/P-384 or ES512/P-521 and empty external AAD. The library
   verifies the signature against the validated certificate key before the
   request can be sent.
5. Send with `request_authenticated_response`, or
   `request_authenticated_response_with_encryption` for a draft request with
   document encryption. Both check the request was signed over this session's
   transcript.

Whole-request authentication (`ReaderAuthAll`) requires the draft engagement
to advertise that capability (draft clause 10.2.6). Per-document
authentication remains available otherwise. Private keys never enter Rust;
the signing capability can be backed by a platform key store.

### Encrypted document responses (edition-2 draft)

1. Generate a separate `mdoc_crypto::DocumentResponseKey` and encode its public
   key with `mdoc_core::encode_encryption_parameters`.
2. Attach the parameters to the corresponding document request with
   `DocumentRequestInfo::with_response_encryption`, or set
   `DocumentInfo.response_encryption` in the generated `EncodeRequest`.
3. Send with `ReaderSession::request_response_with_encryption`.
4. Bind each returned group with `BoundEncryptedDocuments::bind`, the actual
   transcript and the original request. The group's `docRequestID` must select
   a request that advertised encryption parameters.
5. `DocumentResponseKey::open` checks that the recipient matches the
   advertised key and differs from the session key, then opens the group with
   HPKE Base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and AES-128-GCM.
6. Verify with `with_verified_encrypted_document` (device signature) or
   `with_verified_encrypted_device_mac` (P-256 device MAC with the session's
   `EReaderKey`).

The HPKE `info` is the alternate transcript carrying the exact encryption
parameters in its second slot (draft clauses 10.3.5, 12.6.4 and 12.7.1).
Opening a group does not authenticate it.

### Externally supplied presentation context

The library can verify documents received through a host presentation
protocol. It does not implement that protocol. The host supplies an expected
session transcript that it has independently bound to a single-use
transaction.

- The [remote transcript model](../crates/mdoc-core/src/parse_remote_transcript.rs)
  checks raw expected transcripts for ISO/IEC TS 18013-7:2025 clauses B.4.4
  and C.5 and for the two OpenID4VP 1.0 appendix B.2.6 variants.
- [`with_verified_remote_document`](../crates/mdoc-verifier/src/verify_remote_document.rs)
  binds issuer and device signature verification to those exact bytes.
- [`with_authenticated_remote_documents`](../crates/mdoc-verifier/src/authenticate_remote_documents.rs)
  authenticates every associated plain or opened document atomically before
  one consumer runs.
- `BoundEncryptedDocuments::bind_remote` requires the explicit draft A.8
  out-of-band retrieval context for document encryption. Final OpenID4VP 1.0
  handovers retain their own response-encryption flow and do not enable draft
  encrypted groups.

The host owns protocol validation, request construction, browser or wallet
invocation, and handover construction with the verifier identity required by
the selected protocol. It also owns nonce and expiry handling, one-time
consumption, response encryption and disclosure-query enforcement. A verified
result establishes the device's binding to the expected transcript. The host
establishes the transaction context and freshness of that transcript. Remote
device authentication uses signatures.

## Outcomes

| Result | Meaning |
| --- | --- |
| Verified document | Issuer and device authentication, certificate path, status and MSO validity passed at the sampled time; only requested, authenticated disclosures are returned |
| No document | The peer returned no document. No attribute value is implied |
| Rejected request | The command failed validation before a channel was activated |
| Failure | Session, authentication, trust or resource failure. No partial values are returned |

A verified result does not establish holder liveness, consent, legal
acceptance or current driving privileges. See the
[security model](security_model.md#what-verification-establishes).

Host tests use synthetic credentials and injected channels. Physical BLE and
NFC interoperability depends on the platform adapters you supply.
