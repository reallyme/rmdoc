<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Security model

This page describes the properties the reader is designed to maintain, the
limits that apply, and what a successful verification does and does not
establish. It does not claim an audit, certification or any security
guarantee beyond the documented behaviour.

## Trust boundaries

| Component | Trusted for |
| --- | --- |
| The reader library | Wire interpretation, session cryptography, verification composition and typed outcomes |
| ReallyMe Codec, COSE, Crypto and SSI | CBOR, COSE, cryptographic primitives, certificate path, signature and status evaluation |
| Injected providers | Entropy, clock, cryptographic provider, certificate status, issuer qualification, credential status, jurisdictional rules and reader signing keys. A dishonest provider can produce wrong decisions; the library cannot detect this |
| Native transport | Delivering complete messages and honouring cancellation. Session AEAD protects encrypted payloads. Verified results require separate issuer and device authentication |
| Peer device and received data | Nothing. All received input is untrusted until verified |

The library never accepts a caller-supplied success flag, a platform status
or a serialised result as proof of verification. Generated Protobuf summaries
cannot be turned back into proof capabilities.

## Exact-byte preservation

Signatures, digests, MACs and transcripts are computed over the bytes that
were actually received or sent:

- Issuer-item digests cover the complete received `IssuerSignedItemBytes`
  wrapper, including wider headers permitted in 2021.
- Issuer authentication, device authentication and reader authentication use
  the original protected COSE headers and payloads.
- The session transcript preserves the original engagement, reader key and
  Handover encodings, including the captured NFC messages.
- Parsed views borrow their source; later stages require the same owner
  objects, so a byte-identical reconstructed copy cannot substitute for the
  original.

The reader authenticates the issuer-signed MSO before using its digest map,
device key or key authorisations. It checks disclosed items and device grants
against that MSO and binds device authentication to the same document and
expected transcript. Batch operations authenticate every associated document
and complete the selected coverage and policy checks before releasing an
accepted result. Unverified parsing results carry no proof of authenticity.

## Bounded parsing

Parsers validate structure eagerly and fail with typed reasons on malformed,
truncated, oversized, duplicated or excessively nested input. Arithmetic on
lengths, offsets and counters is checked, and allocations are fallible.

### Local resource limits

The limits below are hardening choices made by this repository to bound memory
and work. They are not limits defined by ISO/IEC 18013-5 or any other
standard. Many byte ceilings can be lowered by the caller.

| Boundary | Limit |
| --- | --- |
| Tag-24 wrapper | 1 MiB |
| DeviceEngagement | 131,072 bytes; 16,384 bytes per Security or legacy server container; 32 origins |
| Retrieval methods | 65,536 bytes; 32 methods |
| Handover | Each NFC message 1–65,536 bytes; component 131,083 bytes |
| Reader key wrapper / establishment / transcript | 16,384 / 1,048,576 / 524,288 bytes |
| DeviceResponse | 1,048,576 bytes; 32 plain documents |
| Issuer or device namespaces | 262,144 bytes; 32 namespaces; 64 entries per namespace; 256 total |
| Issuer item model | Depth 16; 4,096 nodes; 256 entries per container |
| Identifiers | 1–255 bytes |
| MSO / validity component | 262,144 / 4,096 bytes |
| ValueDigests | 65,536 bytes; 32 namespaces; 64 per namespace; 256 total |
| DeviceKeyInfo | 65,536 bytes; metadata 16,384 bytes and 32 entries |
| KeyAuthorizations | 262,144 bytes; 32 namespace grants; 64 element grants per namespace; 256 total |
| Error reports | 65,536 bytes per collection; 32 document reports; 256 element reports |
| Request plan | 16 documents; 1,024 elements; 16 use cases; 16 sets per use case; 16 references per set; 256 references in total |
| Disclosure selection | 32 namespaces; 64 elements per namespace; 256 elements |
| Request information | 16 extensions per map; 65,536 bytes per extension value; 32 issuer identifiers; 16 purpose controllers |
| Encoded request / authentication payloads | 1 MiB |
| Disclosure matching | 512 fields; 262,144 comparisons |
| Request coverage | 512 associations; 16 selected use cases; 32 documents |
| Batch acceptance | 8,388,608 semantic comparisons |
| Protobuf commands | 2 MiB raw; 8 MiB decoded accounting; depth 16 |
| Protobuf results | 2 MiB; batch policy 128 bytes; batch summary 65,536 bytes |
| Deployment snapshot | 4 MiB; depth 8; 64 qualifications; 1,024 decisions per collection |

Some rejections are also local policy rather than standard requirements, for
example rejecting an element present in both issuer and device data under the
2021 profile, rejecting repeated element identifiers under the draft, and
requiring every returned document to be assigned to a request.

## Sensitive data ownership

- Owned identity data, PII and cryptographic material are held in protected
  owners that clear their memory on drop, on both success and failure paths.
- Sensitive types do not implement `Clone`, `Copy`, `Display` or
  serialisation, and their `Debug` output is redacted.
- Borrowed views cannot outlive their owners; compile-fail tests enforce this.
- Session keys cannot be exported, cloned or serialised.
- Reader signing keys can stay in platform key stores; Rust receives only an
  opaque signing capability.

### Limits of clearing

Clearing applies to memory the library owns. It cannot clear:

- copies held by the caller, including input buffers passed in;
- copies made by Swift, Kotlin or JNI runtimes, garbage-collected heaps,
  image decoders, analytics, logs or persistence layers;
- data the compiler places in registers or temporaries outside the protected
  owners.

Native bindings clear their own staging buffers and response handles; explicit
application copies are the application's responsibility. See
[native integration](native_integration.md#limits-of-native-cleanup).

## Errors

Errors are typed enums with fixed variants. They never contain received
credential content, identifiers, certificate text, keys or dependency error
messages, and constructing them does not allocate. Native callers receive
stable negative status codes defined by `NativeErrorReason`. Panics are not
used for error handling, and unwinding never crosses a foreign boundary.

## Session integrity

- Fresh ephemeral reader keys for every session; the reader key is bound to
  the transcript.
- Separate keys per direction (`SKReader`, `SKDevice`) and independent 32-bit
  counters starting at 1. An exhausted direction cannot be retried.
- Tampering, replay, reordering, decoding failure and provider failure close
  the session and destroy its keys.
- No message retry, counter reset or silent reconnection. An uncertain send
  ends the session.
- Status 10, 11 and 20 are terminal. Status codes are not covered by AEAD and
  carry no identity or acceptance meaning.
- Cancellation and deadlines are checked around native I/O, before plaintext is
  released and after channel closure.

## What verification establishes

A successful verification establishes, at one trusted evaluation time:

- the MSO signature was made by a document signer
  whose certificate chains to a configured IACA, with the configured
  certificate-status checks;
- each verified issuer-signed item matches a digest in the authenticated MSO;
- the device holding the MSO device key authenticated this session's
  transcript, document type and device namespaces;
- the returned values are the requested ones, under the selected policy.

It does not establish:

- **Liveness or presence.** Device authentication proves possession of a key,
  not that a particular person is present.
- **Consent.** The library cannot observe what the holder approved.
- **Undisclosed values.** An element that was not returned is unknown, not
  false. An absent age witness is undetermined.
- **Legal acceptance.** Certificate trust, trust-list membership and a
  successful profile decision do not establish acceptance by an authority,
  REAL ID compliance for a particular purpose, or a current driving privilege.
- **Credential status** unless a status provider is configured; certificate
  status and credential status are separate.
- **Image or biometric validity.** Portrait and signature images are exact
  bytes; their content is not validated.
- **Physical interoperability.** BLE and NFC behaviour depends on the
  platform adapters you supply.

No claim of full ISO/IEC 18013-5 conformance or certification is made. See
[standards](standards.md#conformance-statement).
