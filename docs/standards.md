<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Standards support

This page lists the standards the reader targets and the profiles, algorithms
and optional features it supports. Clause numbers refer to
ISO/IEC 18013-5:2021 ("2021") and the ISO/IEC 18013-5 edition-2 draft (DIS)
("draft") unless stated otherwise. Support for a feature means the library
implements it with permanent tests; it is not a claim of conformance or
certification.

## Publications

| Publication | Use in this library |
| --- | --- |
| [ISO/IEC 18013-5:2021] | Published baseline: mDL data model, QR and NFC engagement, BLE and NFC retrieval, session encryption, issuer, device and reader authentication |
| [ISO/IEC 18013-5 edition-2 draft (DIS)][ISO/IEC DIS 18013-5] | A separate, caller-selected profile for selected draft features. It does not replace the 2021 rules. ISO lists edition 2 as under development |
| [ISO/IEC TS 18013-6:2025] | Defines functional conformity tests for mDL readers. The library has not been assessed against it |
| [ISO/IEC TS 18013-7:2025] | Internet presentation profiles. The library verifies documents against an expected transcript supplied by a host implementing these profiles |
| [AAMVA mDL Implementation Guidelines 1.6](https://www.aamva.org/getmedia/1bc1f2b3-bc7b-4e44-8112-127a4110ad94/mDLImplementationGuidelines-16.pdf) | AAMVA extension namespace and US profile |
| [Regulation (EU) 2026/2266](https://eur-lex.europa.eu/eli/reg_impl/2026/2266/oj/eng), [Directive (EU) 2025/2205](https://eur-lex.europa.eu/eli/dir/2025/2205/oj/eng) | European mDL data model and categories |
| [6 CFR 37.8 and 37.9](https://www.ecfr.gov/current/title-6/chapter-I/part-37/subpart-A/section-37.8) | US REAL ID federal waiver route |
| RFC 8949, RFC 9052/9053, RFC 9360, RFC 9180, RFC 5280, RFC 5869 | CBOR, COSE, COSE X.509 headers, HPKE, X.509 and HKDF as referenced by the ISO profiles |

The caller selects `Iso2021` or `Edition2Draft` explicitly for every
encoding-sensitive operation.

## Encoding rules

| Profile | Received encoding rules |
| --- | --- |
| 2021, clause 8.1 | Shortest integer and length arguments, definite lengths, unique map keys (sorting not required). Wider valid tag and float encodings are accepted and preserved |
| Draft, clause 8.3 | Preferred serialization ([RFC 8949 section 4.2.1](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2.1)) including tags and floats, definite lengths, unique map keys. Text-keyed RFU fields are permitted where the draft defines them |

Both profiles accept an unknown minor version when the major version is
supported. Cryptographic operations use the received byte strings; the
library never re-encodes a structure before hashing, signing or MAC
verification.

## Part 5 requirements

| Clause | Requirement and where it is handled |
| --- | --- |
| 7.2.1, 7.2.4, 7.2.5 | mDL data elements, driving privileges and age statements. See [mDL policy](mdl_policy.md) |
| 8.2.1.1, 8.2.2 | Device engagement and NFC handover bound to the actual acquisition. See [Rust integration](rust_integration.md#device-engagement-and-acquisition) |
| 8.3.2.1.2.1 | DeviceRequest with explicit retention intention per element |
| 8.3.2.1.2.2–.3 | DeviceResponse, documents, issuer and device signed data, status and errors. A nonzero status excludes returned documents |
| 8.3.3.1.1–.2 | BLE and NFC retrieval parameters applied at the native transport boundary |
| 9.1.1.4–.5 | SessionEstablishment, SessionData and session encryption with direction-specific keys |
| 9.1.2.4–.5 | MSO, digest algorithm, value digests over exact IssuerSignedItemBytes, key authorisations and validity |
| 9.1.2.4, Annex B.1.1 | Document signer in unprotected `x5chain` ([RFC 9360 section 2](https://www.rfc-editor.org/rfc/rfc9360.html#section-2)); the IACA is omitted |
| 9.1.3.4–.6 | Device authentication bound to transcript, document type and device namespaces; device MAC (HMAC 256/256) and device signature |
| 9.1.4.4 | Reader authentication over the exact request and transcript |
| 9.1.5.1 | SessionTranscript and its tagged byte-string form; QR and NFC handover |
| 9.3.1, 9.3.3 | Issuer authentication at MSO signing time and IACA validity at presentation time |
| B.1.2–B.1.4, Tables B.1–B.3 | IACA, IACA link and document-signer profiles |
| B.1.7, Table B.6 | Reader certificate profile, including conditional OCSP (B.1.5 in the draft) |
| B.2 | IACA CRL profile |

See the [security model](security_model.md) for verification guarantees and
[trust](trust.md) for certificate rules.

## Algorithms

The ISO profiles use the COSE registrations ES256 (`-7`), ES384 (`-35`),
ES512 (`-36`) and EdDSA (`-8`) ([RFC 8152 section 8.1](https://www.rfc-editor.org/rfc/rfc8152.html#section-8.1)).
Fully specified newer registrations are distinct identities and are not
substituted. The key curve is selected separately and incompatible
combinations are rejected. ES512 uses P-521 with SHA-512.

### Reader support by operation

| Operation | Supported |
| --- | --- |
| Session key agreement | ECDH P-256, HKDF-SHA256, AES-256-GCM (cipher suite 1) |
| Device MAC | P-256 agreement, HMAC 256/256 (COSE algorithm 5) |
| Issuer authentication | ES256/P-256, ES384/P-384, ES512/P-521 |
| Device signature | ES256/P-256, ES384/P-384, ES512/P-521, EdDSA/Ed25519 |
| Reader request signing | ES256/P-256, ES384/P-384, ES512/P-521 |
| Certificate and CRL signatures | ECDSA over P-256, P-384 and P-521 with SHA-256, SHA-384 or SHA-512 (all nine combinations) |
| MSO digests | SHA-256, SHA-384, SHA-512 |
| Draft document encryption | HPKE Base mode: DHKEM(P-256, HKDF-SHA256) `0x0010`, HKDF-SHA256 `0x0001`, AES-128-GCM `0x0001` |

### Curves

| Curve | COSE curve | Status in the reader |
| --- | --- | --- |
| P-256 | 1 | Agreement, device MAC, issuer, device and reader signatures |
| P-384 | 2 | Issuer, device and reader signatures |
| P-521 | 3 | Issuer, device and reader signatures |
| Ed25519 | 6 | Device signatures |
| X25519 | 4 | Not supported |
| X448 | 5 | Not supported |
| Ed448 | 7 | Not supported |
| brainpoolP256r1, P320r1, P384r1, P512r1 | 256–259 | Not supported |

ISO/IEC 18013-5 lists curves for agreement and signatures (2021 Table 22,
draft Table 17) beyond those the reader supports. The library therefore does
not cover every curve the standard requires a reader to support. Unsupported
algorithms fail with a typed reason.

The reader requires full EC2 coordinates for `EReaderKey` and accepts
point compression for `EDeviceKey`. COSE enforces the caller-selected
agreement, curve, public-only and coordinate policy.

### Primitive parameters

| Purpose | Parameters |
| --- | --- |
| Session KDF | HKDF-SHA256, salt = SHA-256 of the complete tagged SessionTranscriptBytes, info `SKReader` / `SKDevice`, 32-byte keys |
| Session AEAD | AES-256-GCM, 12-byte nonce (8-byte direction identifier and 32-bit big-endian counter starting at 1), 16-byte tag, empty AAD |
| Device MAC | Detached untagged COSE_Mac0, HMAC 256/256, 32-byte key and tag, empty external AAD |
| Device and reader signatures | Detached untagged COSE_Sign1, empty external AAD, protected algorithm |
| Ephemeral keys | Injected entropy, rejection-sampled nonzero scalar, bounded retries |
| Certificate key identifier | RFC 5280 method one over the subjectPublicKey bits |

## Edition-2 draft features

| Draft clause | Feature | Status |
| --- | --- | --- |
| 8.3 | Preferred serialization, RFU fields, known-major/future-minor versions | Supported |
| 9.1 | DeviceRetrievalMethods type/version uniqueness; BLE option key 21 (L2CAP PSM) | Parsed; PSM retained as an unverified hint, L2CAP not supported |
| 10.2.4 | Document request information: alternative elements, issuer identifiers, unique document set, maximum response size, extensions | Supported for generation; issuer filters enforced against authenticated signer AKIs |
| 10.2.5, 10.2.8 | Use cases, alternative document sets, purpose hints | Supported |
| 10.2.6, 12.5.4 | Whole-request reader authentication (`ReaderAuthAll`) | Supported when advertised by the engagement |
| 10.2.7, 10.3.4 | Zero-knowledge proof requests and documents | Not supported; `zkDocuments` returns a typed unsupported result and `zkRequest` cannot be added as an extension |
| 10.3.5, 12.6.4, 12.7.1 | Encrypted document responses | Supported with the HPKE suite above, for device signature and P-256 device MAC |
| 12.3.4, 12.5.4 | Certificate header placement and x5t handling | Supported under the selected profile |
| 12.3.6 | MSO status (identifier list and indexed status list) | Wire models supported; verification through the explicit [deployment adapter](trust.md#administrative-and-technical-status) |
| 12.4.4–12.4.6 | Device signature and device MAC | Supported for the algorithms listed above |
| 13.4.6 | Age statements | Supported |
| 11.1.3.1 | BLE role recommendation and Ident | Supported |
| Handover-time session establishment | Early session establishment | Not supported; capability flags enable nothing |
| Annex F (informative) | RICAL | Not supported |

The MSO status reference wire format follows [Token Status List draft 12
section 6.3](https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-12.html#section-6.3),
as referenced by the draft. A service targeting another revision needs its own
compatibility review.

## Internet presentation (Part 7)

| Provision | Mechanism | Library role |
| --- | --- | --- |
| ISO/IEC TS 18013-7:2025 Annex A | Device retrieval to a website with its own engagement and session | Not supported |
| Annex B, clause B.4.4 | mdoc retrieval using OpenID4VP | Expected transcript validation and signature verification |
| Annex C, clause C.5 | Digital Credentials API, `org-iso-mdoc` ([W3C protocol registry](https://www.w3.org/TR/digital-credentials/#protocols)) | Expected transcript validation and signature verification |
| [OpenID4VP 1.0] appendix B.2.6 | Redirect and browser handovers (two variants) | Expected transcript validation and signature verification |

The host owns the presentation protocol, handover construction, transaction
binding and response encryption. OpenID4VP 1.0 handovers are distinct from the
Part 7 handovers and are not interchangeable. Remote verification supports
device signatures, not device MAC. Draft document encryption in this mode
requires the explicit A.8 out-of-band context. See
[Rust integration](rust_integration.md#externally-supplied-presentation-context).

## Conformance statement

No claim of full ISO/IEC 18013-5 conformance, ISO/IEC TS 18013-6 conformity,
AAMVA, US or European certification is made. Passing the repository's tests
does not establish a conformity verdict for any deployment.

[ISO/IEC 18013-5:2021]: https://www.iso.org/standard/69084.html
[ISO/IEC DIS 18013-5]: https://www.iso.org/standard/91081.html
[ISO/IEC TS 18013-6:2025]: https://www.iso.org/standard/91153.html
[ISO/IEC TS 18013-7:2025]: https://www.iso.org/standard/91154.html
[OpenID4VP 1.0]: https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html#appendix-B.2.6
