<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Native integration

`reallyme-mdoc-reader-ffi` exposes the reader to C, Swift and Kotlin. Native
code exchanges binary Protobuf messages defined by the
[SDK contract](../contracts/README.md); ISO CBOR and COSE stay inside Rust.
An embedding Rust component provisions transport, trust and clocks, then hands
a scoped ticket to native code for each operation.

## Features and files

| Feature | Enables |
| --- | --- |
| (none) | Request encoding (`EncodeRequest` to `EncodeResponse`) |
| `native-transport` | The native callback transport factory |
| `native-verification` | Scoped single-document verification (implies `native-transport`) |
| `native-batch` | Scoped aggregate mDL verification (implies `native-verification`) |
| `jni` | The Android JNI entry points |

| Platform | Integration |
| --- | --- |
| C | [`reallyme_mdoc_reader.h`](../crates/mdoc-ffi/include/reallyme_mdoc_reader.h) |
| iOS | Link the arm64 static library, import the [module map](../crates/mdoc-ffi/include/module.modulemap) and compile [`ReaderRequestEncoder.swift`](../crates/mdoc-ffi/bindings/swift/ReaderRequestEncoder.swift) and [`ReaderVerifier.swift`](../crates/mdoc-ffi/bindings/swift/ReaderVerifier.swift) in one module. Aggregate consumers also compile [`VerifyBatch.swift`](../crates/mdoc-ffi/bindings/swift/VerifyBatch.swift); single-document builds can omit it to avoid linking batch symbols |
| Android | Build the shared library with `jni`, package `libreallyme_mdoc_reader_ffi.so` per ABI, compile [`ReaderRequestEncoder.kt`](../crates/mdoc-ffi/bindings/android/ReaderRequestEncoder.kt) (which also defines `ReaderVerifier`) and apply the [consumer rules](../crates/mdoc-ffi/bindings/android/consumer-rules.pro) when shrinking |

## Request encoding

The C ABI declares four versioned operations: encode, length, copy and
release. Encode returns a positive response handle; length and copy return
byte counts; release returns zero. Failures return fixed negative
`NativeErrorReason` values. A valid handle may contain
`EncodeResponse.failure` when the request fails SDK validation.

Swift and Kotlin provide `withEncodedRequest`. Call it on a worker thread and
decode the response inside the callback. The temporary response is cleared
when the callback returns, including when a Kotlin callback throws. Swift
throws only the schema-owned `ReaderNativeError`; return a typed `Result` from
the callback for application or decoding failures.

## Transport callbacks

Populate `reallyme_mdoc_transport_callbacks_v1` in the native adapter and pass
it to the embedding Rust component. `NativeCallbackFactoryV1::adopt` validates
the table and takes ownership; if adoption fails, the context stays with its
original owner. Use the adopted factory as `FreshReaderOperation.factory`.

- Provide `prepare_ble`, `prepare_nfc` or both for the transports the platform
  supports. Preparation receives the checked BLE role, UUIDs and optional
  Ident, or the NFC command and response data-field limits. `open` activates
  the channel.
- The adapter implements scanning, permissions, GATT fragmentation and
  reassembly, or ISO-DEP/ENVELOPE chaining. Rust sends and receives complete
  session messages.
- Bound BLE reassembly before appending a fragment. Discard partial messages
  when the candidate is rejected, the connection closes, or a fragment fails
  validation. Serialize connection state and ignore callbacks for a retired
  connection, including after a callback that can close or replace it.
- In reader peripheral-server mode, expose the Ident bytes supplied in the
  prepared plan. Candidate discovery may continue after a pre-Start rejection.
  A failed exchange after Start ends that session and requires a fresh activation.
- Transport callbacks return `OK = 1` or `PEER_END = 2`; zero is rejected.
  Close receives `ABORT = 1` or `GRACEFUL = 2`.
- Each I/O callback borrows its buffer and a control function for the duration
  of the call. Poll the control function while waiting and propagate its
  cancellation and deadline to the platform operation. A failed poll
  suppresses a later success status.
- A partial or uncertain send ends the session. Never retry it.
- The factory prepares one channel and destroys the native context exactly
  once, including after validation failures and failed closes. Destroy native
  copies of session data with the channel.

Callback statuses, BLE roles, close dispositions and plan fields are defined
in [`native_transport.proto`](../crates/proto/schema/reallyme/mdoc/v1/native_transport.proto).
The fixed-width C and Rust projections are generated from that schema.

## Single-document verification

Build with `native-verification` (plus `jni` for Android). The embedding Rust
worker builds an `IssuerTrustProvision`, adopts the callback table and
provisions one invocation:

```rust,ignore
use mdoc_proximity::{QrMethodSelection, QrTransport, ReaderAcquisition};
use mdoc_reader::ProvisionedProximityVerification;
use reallyme_mdoc_reader_ffi::{
    AcquiredNativeVerification, NativeCancellation, NativeSessionControl,
};
use mdoc_trust::IssuerTrustProvision;

let issuer = IssuerTrustProvision::mdl_from_iaca_der(
    &approved_iaca_der,
    trust_source,
    issuer_status_sources,
)?;

let cancellation = NativeCancellation::default();
let mut control = NativeSessionControl::with_timeout(&cancellation, worker_timeout)?;

AcquiredNativeVerification {
    acquisition: ReaderAcquisition::Qr {
        uri: scanned_uri,
        method: QrMethodSelection::FirstCompatible,
        transport: QrTransport::Ble { role, native: ble_capabilities },
    },
    profile,
    factory,
    entropy: &mut entropy,
    control: &mut control,
}
.with_provisioned_invocation(
    ProvisionedProximityVerification { issuer, device_suites, device_limits },
    trusted_presentation_clock,
    |ticket| invoke_native_reader(ticket),
)?;
```

For an NFC tap, use `ReaderAcquisition::Nfc` with the original handover and
the carrier from the same transaction. For a preconfigured plan, use
`NativeVerificationSession` directly. `NativeSessionControl` uses a monotonic
deadline; the platform lifecycle can share its cancellation signal and must
wake blocked radio operations when it cancels.

Inside the closure, pass the ticket and a binary `EncodeRequest` to Swift
`ReaderVerifier.withVerifiedResponse(ticket:request:read:)`, Kotlin
`ReaderVerifier.withVerifiedResponse`, or C
`reallyme_mdoc_reader_verify_proximity_v1`. Decode the generated
`VerifyResponse` inside the read callback.

The reader samples the trusted clock once, after a complete candidate document
has arrived and the channel has closed. An absent document or rejected command
skips the clock.

## Aggregate verification

Build with `native-batch` (plus `jni` for Android). Provision
`NativeVerificationSession::with_batch_invocation` or
`AcquiredNativeVerification::with_batch_invocation` with trusted
`BatchVerificationProviders` and a post-receive clock. Submit a binary
`VerifyBatchRequest` through C `reallyme_mdoc_reader_verify_batch_v1`, Swift
`ReaderVerifier.withVerifiedBatchResponse` or Kotlin
`ReaderVerifier.withVerifiedBatchResponse`, and decode the
`VerifyBatchResponse` inside the read callback.

Trust, status, profile policy, reader signers and draft opening keys come only
from the host's provisioning. A Protobuf command cannot supply trusted
assertions. The result contains disclosed values only when the whole batch is
accepted; see [mDL policy](mdl_policy.md#aggregate-batch-operation).

## Tickets, threads and ownership

| Rule | Behaviour |
| --- | --- |
| One worker | Call the native entry point synchronously on the worker that provisioned the ticket. A call from another worker returns `InvalidHandle` |
| One use | A ticket can be consumed once. A stale or repeated ticket returns `InvalidHandle`. The ticket expires when the provisioning call returns |
| No nesting | A nested invocation on the same worker returns `ResourceExhausted` |
| Operation-specific | Single-document and batch tickets are distinct; using the wrong entry point is rejected without consuming the ticket |
| Output slots | Rust reserves an output slot before session work. If the pool is full the call returns `ResourceExhausted` and the ticket remains usable within its scope. At most sixteen responses are live at once |
| Response handles | C and JNI return a positive owned response handle or a negative status. C clients copy through the common response operations and must release the handle. A response can outlive its invocation |
| Language helpers | Swift and Kotlin release the handle and clear their staging buffer when the callback returns or throws |
| Claim and failure | ABI input validation and output-slot reservation happen before the operation claims the ticket. Once claimed, the ticket is consumed even if verification or output publication fails. Unused native contexts are destroyed when the scope ends |

ABI callers must pass live pointers for the duration of each synchronous call,
provide one bounded, initialised, exclusive destination per copy, and destroy
their own copies. The native buffer limit is 2 MiB. Android method-local array
references stay on the calling thread.

## Limits of native cleanup

Rust clears its own buffers on success and failure. It cannot clear copies
held by the caller, the managed runtime, image libraries, analytics or
persistence layers. Swift borrows its staging buffer only during the callback;
Kotlin clears its staging array. Explicit copies made by application code are
the application's responsibility.

Unwinding never crosses the foreign boundary; native entry points return
deterministic status codes. Native calls are synchronous and block the calling
worker, so never call them on a UI or binder thread.

## Validation and interoperability

Run `python3 scripts/check_native_batch.py` on macOS to check the C, Swift
and Kotlin bindings with synthetic inputs. See [releasing](releasing.md)
for the Kotlin tools and Java version.

These host tests do not exercise operating-system lifecycle events or
physical radios. Before deploying, qualify each supported platform with the
shipping binding and your platform transport: QR with BLE, direct NFC and NFC
with BLE handover; cancellation before and during I/O; deadline expiry;
backgrounding; permission and radio loss; peer disconnect; uncertain delivery;
and close failure. On every failure, expect no accepted disclosure, no replay
of an uncertain send, one-time context destruction and a fresh session for the
next attempt. An NFC link lost while waiting for holder consent cannot be
resumed.
