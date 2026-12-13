<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# SDK contract and compatibility

Application-facing messages are defined in versioned Protobuf schemas and
generated with Buf and ReallyMe Buffa. ISO documents, session frames and radio
payloads keep the CBOR and COSE encodings defined by ISO/IEC 18013-5 and are
handled inside the Rust core.

The [ReallyMe engineering philosophy](https://github.com/reallyme/.github/blob/main/ENGINEERING_PHILOSOPHY.md)
and [architecture](https://github.com/reallyme/.github/blob/main/ARCHITECTURE.md)
describe the shared Protobuf contract conventions.

## Schemas

| Schema | Defines |
| --- | --- |
| [`request_encoding.proto`](../crates/proto/schema/reallyme/mdoc/v1/request_encoding.proto) | `EncodeRequest`, `EncodeResponse`, `VerifyResponse` and `NativeErrorReason` |
| [`batch_acceptance.proto`](../crates/proto/schema/reallyme/mdoc/v1/batch_acceptance.proto) | `BatchAcceptancePolicy`, `BatchAcceptanceOutcome`, `VerifyBatchRequest` and `VerifyBatchResponse` |
| [`deployment_trust.proto`](../crates/proto/schema/reallyme/mdoc/v1/deployment_trust.proto) | Trusted deployment provisioning and authenticated status and rule observations |
| [`native_transport.proto`](../crates/proto/schema/reallyme/mdoc/v1/native_transport.proto) | Native callback statuses, BLE roles, close dispositions and BLE/NFC plan fields |
| [`native_layout.proto`](../crates/proto/schema/reallyme/mdoc/native/v1/native_layout.proto) | Fixed byte-width options for the C and Rust ABI projections |

## Packages

| Package | Role |
| --- | --- |
| `reallyme-mdoc-reader-core`, `-verifier`, `-mdl` | Wire models and reader policy |
| `reallyme-mdoc-reader-crypto` | Cryptographic provider adapters |
| `reallyme-mdoc-reader-trust` | Certificate, status and trust policy |
| `reallyme-mdoc-reader-proximity` | Proximity sessions over injected transport |
| `reallyme-mdoc-reader-proto` | Schemas and generated messages (Rust library `rmdoc_proto`) |
| `reallyme-mdoc-reader-proto-codec` | Request validation and ISO encoding adapter (Rust library `rmdoc_proto_codec`) |
| `reallyme-mdoc-reader` | Rust facade, including the `sdk` operations |
| `reallyme-mdoc-reader-ffi` | C, Swift and Kotlin bindings |

The proto-codec package has no SSI, COSE or mDL dependency. The pure ISO wire
core does not depend on Protobuf.

## Request encoding

`rmdoc_proto_codec::encode_request_protobuf` takes a binary
`reallyme.mdoc.v1.EncodeRequest` and returns a binary `EncodeResponse`.
`encode_request` accepts the generated message directly. A successful response
contains the ISO `DeviceRequest` bytes produced by the core encoder; it carries
no authentication or transport state.

- The wire profile and every retention intention are explicit.
- Document and element arrays keep their order. Use cases refer to original
  document positions, including when two selections share a document type.
- Presence is preserved for metadata such as a false uniqueness requirement, a
  zero size hint and an empty 2021 document-info map.
- `DocumentInfo.response_encryption` carries the exact tagged public
  `EncryptionParametersBytes` for one document request. The adapter checks the
  ISO structure and emits the bytes unchanged in `docResponseEncryption`. The
  recipient key owner keeps the private key and performs HPKE opening.

The binary adapter rejects unknown fields, unsupported enumeration values,
invalid UTF-8 and commands outside its limits: 2 MiB raw command, 8 MiB decoded
container accounting and 1 MiB ISO output. Failures use schema-defined reasons
without input text. An outer Rust error means no response could be produced.

Generated messages use guarded storage that clears on drop; generated clones
clear independently, and diagnostic output is redacted. The caller owns the
input bytes and any copies made across a native boundary.

## Verification results

With the facade's `sdk` feature, a verification operation binds the generated
request to the active session and returns `VerifyResponse` as a generated
message or protected binary Protobuf. The verified branch includes only
matched, authenticated disclosures and the number of requested elements not
returned. Absence, a rejected request and a failed verification are distinct
branches. See [Rust integration](../docs/rust_integration.md#reader-operations).

## Batch acceptance and aggregate verification

`BatchAcceptancePolicy` holds the relying party's age and size-hint policy and
`BatchAcceptanceOutcome` the generated summary.
`decode_batch_acceptance_policy_protobuf` rejects unknown fields and limits a
policy to 128 bytes; the mDL operation also rejects unspecified or unsupported
enumeration values. `encode_batch_acceptance_protobuf` returns a protected
summary of at most 65,536 bytes. Summaries contain original request and
association indices and counts, not credential values.

`VerifyBatchRequest` and `VerifyBatchResponse` drive the aggregate mDL
operation described in [mDL policy](../docs/mdl_policy.md#aggregate-batch-operation).
Command input is limited to 2 MiB with 8 MiB decoded accounting; returned
results and projected field data each have a 2 MiB limit.

The Rust types `CompletedReaderExchange`, `DeliveredReaderResponse`,
`DeliveredMdlBatch` and `AcceptedMdlBatch` are opaque capabilities that keep
the actual channel, response and verification owners. They are not messages:
decoding or editing a generated summary cannot recreate them.

## Deployment trust

`deployment_trust.proto` defines trusted provisioning and authenticated
host-service observations. Wallet requests cannot install these messages. See
[trust](../docs/trust.md#deployment-trust).

## Native boundary and runtime formats

| Boundary | Authoritative representation | Adapter responsibility |
| --- | --- | --- |
| Application requests and results | Generated `EncodeRequest`, `EncodeResponse`, `VerifyResponse`, `VerifyBatchRequest`, `VerifyBatchResponse` | Decode within limits, validate, invoke Rust and return guarded generated results |
| Native operation failures | Generated `NativeErrorReason` | Preserve negative ABI values and map to idiomatic native errors |
| Handles and transport callbacks | Versioned native ownership ABI with schema-generated fixed-width structs | Validate pointers, lifetimes, worker affinity and destruction; carry binary Protobuf |
| ISO documents, session frames, radio payloads | ISO CBOR/COSE in Rust domain models | Preserve exact standardised bytes |
| Trust, clocks, entropy, hardware | Injected Rust or native capabilities | Supply authoritative evidence and I/O; a caller success flag is never cryptographic proof |

`NativeErrorReason` preserves the existing negative C ABI values. The C, Swift
and Kotlin enum declarations and the fixed-width transport structs are
generated from Buf's compiled descriptors by `scripts/create_native_errors.py`
and `scripts/create_native_transport.py` and checked for drift. Changes start
in the schema; hand-edited numeric lists fail the check. Compiler descriptor
JSON is build metadata only.

The runtime has no JSON interface. The contract check rejects known runtime
JSON libraries and keeps Buffa JSON generation disabled; this supplements
source review and is not a proof about future source or transitive
dependencies.

## Compatibility

| Surface | Policy |
| --- | --- |
| Protobuf schemas | `FILE`-level Buf compatibility against the recorded baselines and, in CI, the previous schema tree. New fields are additive; senders must coordinate new fields with receivers because unknown fields are rejected |
| Native ABI | Versioned entry points (`_v1`). Negative status values and fixed byte widths are stable; a change that keeps Protobuf compatibility but alters a fixed width is caught by the layout check |
| ISO wire profiles | `Iso2021` and `Edition2Draft` are selected explicitly by the caller. A newer draft never silently replaces the 2021 rules |
| Rust API | Public items are explicitly re-exported from each crate root; module paths are not part of the API. All workspace crates are published to crates.io |

Original authenticated byte strings remain authoritative for hashes,
signatures, MACs and transcript binding; parsing alone never establishes
authentication. Owned sensitive data has a defined destruction boundary, and
error reasons are typed, deterministic and free of credential content.

No complete-reader conformance or certification claim follows from passing
the contract or release checks.

## Generation and checks

CI runs `python3 scripts/check_protobuf.py` on pull requests and `main` with
Buf 1.76.0 and `protoc-gen-reallyme-buffa` 0.1.3. It checks:

- formatting and lint;
- `FILE` compatibility against the [complete SDK descriptor](mdoc_v1.binpb),
  the [initial request descriptor](request_encoding_v1.binpb) and, when CI
  supplies `PROTOBUF_BASE_REF`, the previous schema tree;
- byte-identical regeneration of the Rust bindings and native declarations;
- reproduction of the independent command and result fixtures in
  [`vectors/sdk_request`](../vectors/README.md#sdk-request-vectors),
  `vectors/sdk_batch` and `vectors/sdk_deployment`;
- conversion of the request fixtures through the Rust adapter, comparing the
  resulting CBOR with the [ISO request vectors](../vectors/README.md#request-vectors).

Refresh generated Rust after a compatible schema change with:

```sh
python3 scripts/check_protobuf.py --write-generated
```

This runs Buf and adds the project licence header. Keep both descriptor
baselines fixed. The complete SDK baseline embeds the Protobuf
`google/protobuf/descriptor.proto` descriptor and source information.
Its upstream licence is recorded in [NOTICE](../NOTICE).

The initial request baseline was generated with:

```sh
buf build --exclude-source-info --as-file-descriptor-set -o contracts/request_encoding_v1.binpb
```
