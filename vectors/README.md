<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Retained standards vectors

Permanent known-answer tests and fixtures. They run without external
implementations, source trees or captured exchanges. All keys, certificates
and identities are synthetic or come from published examples.

| Source | Retained data | Product tests |
| --- | --- | --- |
| [RFC 4648 section 10](https://www.rfc-editor.org/rfc/rfc4648.html#section-10) | Unpadded forms of the published base64 examples | `crates/mdoc-core/tests/test_encoding_tests.rs` |
| [RFC 5869 appendix A](https://www.rfc-editor.org/rfc/rfc5869.html#appendix-A) | SHA-256 test cases 1 and 3, with 42-byte expected output | `crates/mdoc-crypto/tests/test_provider_tests.rs` |
| [RFC 5903 section 8.1](https://www.rfc-editor.org/rfc/rfc5903.html#section-8.1) | P-256 initiator/responder scalars, public coordinates, and raw shared x-coordinate | `crates/mdoc-crypto/tests/test_agreement_tests.rs` |
| [RFC 9052 section 6.3](https://www.rfc-editor.org/rfc/rfc9052.html#section-6.3) and [RFC 9053 section 3.1](https://www.rfc-editor.org/rfc/rfc9053.html#section-3.1) | Synthetic HMAC 256/256 MAC_structure fixtures, with independently calculated standard-library expected tags for basic, header-order/AAD, and maximum-input cases | `crates/mdoc-crypto/tests/test_mac0_tests.rs` |
| [NIST GCM examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_GCM.pdf) | GCM-AES256 examples 1–4, pages 21–26: 96-bit IVs and 128-bit tags, with empty/nonempty plaintext and AAD | `crates/mdoc-crypto/tests/test_provider_tests.rs` |
| [NIST SHA examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHA_All.pdf) | SHA-256/384/512 one- and two-block samples, pages 16, 19, 23, 30, 34 and 41; fixed empty, 1 MiB zero and raw-CBOR byte fixtures calculated independently with standard-library hashing | `crates/mdoc-crypto/tests/test_digest_tests.rs` |

These are published synthetic cryptographic inputs. They do not contain live
credentials or production keys. The retained constants establish known answers;
round-trip and property tests provide additional boundary coverage.

## Request vectors

| Directory | Provenance and coverage |
| --- | --- |
| `requests` | Hand-assembled CBOR for ISO/IEC 18013-5:2021 clause 8.3.2.1.2.1 and draft clauses 10.2.2, 10.2.3 and 10.2.5. Covers request order, retention, alternatives, use cases, empty metadata and version selection. Assertions live in `crates/mdoc-core/tests/test_request_encoding_tests.rs` |
| `reader-authentication` | Hand-assembled, unsigned authentication inputs under 2021 clause 9.1.4.4 and draft clause 12.5.4. Uses a synthetic QR transcript and the common request fixture |
| `disclosures` | Independently specified version 1.0 response with an unverified synthetic device-signed false value for framing and original-byte borrowing |
| `authenticated-mso` | Synthetic responses signed with fixture scalar 2. Covers exact-byte MSO, digest, disclosure, signature and device-key authorisation boundaries, including an unverified test key container |
| `batch` | Mixed plain and HPKE-opened synthetic response. Independent request age targets are covered by authenticated age statements. Uses fixture issuer scalar 2, device scalar 1, recipient entropy filled with byte 5 and a controlled clock |
| `sdk_request`, `sdk_batch`, `sdk_deployment` | Independent text and binary Protobuf fixtures for commands, results and deployment evidence. Buf and the Rust SDK checks compare the encoded bytes. Aggregate results carry the selected synthetic age witness |

## SDK request vectors

For an intentional SDK fixture change, run the pinned Buf version from the
workspace root. The request fixtures pair each binary command with its
same-named ISO request vector.

```sh
buf convert . --type reallyme.mdoc.v1.EncodeRequest \
  --from vectors/sdk_request/common.txtpb --to vectors/sdk_request/common.binpb
```

## Certificate vectors

The certificate fixtures are independently signed synthetic X.509 data.
Known fixture keys and controlled clocks make the tests reproducible.

| Directory | Provenance and coverage |
| --- | --- |
| `issuer-trust` | IACA and signer paths, including signature, purpose, country, jurisdiction, validity and serial boundaries. Root and signer keys use fixture scalars 1–3. The synthetic Maltese paths cover European policy. The Ed25519 leaf exercises an unsupported issuer suite, while `unsupported-key.der` contains a supported P-384 key |
| `iaca-profile` | Table B.1 fields across P-256, P-384 and P-521, the 20-year leap-day boundary, original names, extensions larger than 16 KiB and edition-specific CRL pointer rules. Uses fixture scalars 71–74 |
| `iaca-link` | Synthetic old and new roots and link certificates, covering same or changed distinguished names, SAN, key IDs, validity, CA fields and signature and status boundaries |
| `reader-credential` and `certificate-pairs` | Synthetic reader profiles, deliberate role and field failures, and public-key known answers. Covers all supported combinations of certificate curve and signature hash, including both ECDSA S ranges. Uses EC fixture scalars 10, 11, 12 and 20 and a test-only RSA certificate |
| `reader-services` | Signed reader and CA cases for conditional OCSP service policy, URI validity, source binding, criticality and descriptor count and length boundaries |
| `document-signer-fields` | Signed synthetic Table B.3 cases for key purpose, validity limits, contacts, CRL locations and indirect IACA paths |
| `certificate-details` | Original ASN.1 names, conditional contacts, CRL rules and mailbox and URI syntax, including invalid and mixed inputs. Uses fixture scalars 51 and 52. The serial fixtures distinguish the mDL policy from caller-selected generic policy |

`scripts/create_deployment_fixtures.py` regenerates the
`issuer-trust/deployment-*` fixtures. These use a synthetic scalar-1 IACA,
scalar-2 signers on P-256, P-384 and P-521, and a synthetic `US-UT` issuer
scope to exercise deployment authority, status and rule association.
