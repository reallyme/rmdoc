// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native entry points for the mdoc reader's binary Protobuf contract.

// Production code uses checked arithmetic and `TryFrom` conversions; tests may
// use plain arithmetic on fixed fixtures.
#![cfg_attr(
    not(test),
    deny(clippy::arithmetic_side_effects, clippy::as_conversions)
)]

#[allow(
    unsafe_code,
    reason = "the C ABI validates ranges before borrowing foreign memory"
)]
mod bind_c;
#[cfg(feature = "jni")]
#[allow(
    unsafe_code,
    reason = "Android resolves these JNI entry points by their exported names"
)]
mod bind_jni;
#[cfg(feature = "native-transport")]
#[allow(
    unsafe_code,
    reason = "scope the Rust controller to one native worker callback"
)]
mod bind_native_control;
#[cfg(feature = "native-transport")]
#[allow(
    unsafe_code,
    reason = "invoke owned native I/O callbacks under the versioned ABI contract"
)]
mod bind_native_transport;
#[cfg(feature = "native-verification")]
#[allow(
    unsafe_code,
    reason = "bounded immutable C buffers for the scoped verification call"
)]
mod bind_verification_c;
mod define_error;
#[cfg(feature = "native-transport")]
mod define_native_transport;
mod manage_responses;
#[cfg(feature = "native-verification")]
#[allow(
    unsafe_code,
    reason = "type-erase a scoped worker-local job without sharing policy across FFI"
)]
mod manage_verification;
#[cfg(all(feature = "native-transport", not(target_family = "wasm")))]
mod provide_native_session_control;
#[cfg(feature = "native-verification")]
mod verify_native_acquisition;
#[cfg(feature = "native-verification")]
mod verify_native_session;

pub use bind_c::{
    reallyme_mdoc_reader_request_encode_v1, reallyme_mdoc_reader_response_copy_v1,
    reallyme_mdoc_reader_response_length_v1, reallyme_mdoc_reader_response_release_v1,
};
#[cfg(feature = "native-transport")]
pub use bind_native_transport::{NativeCallbackChannelV1, NativeCallbackFactoryV1};
#[cfg(feature = "native-verification")]
pub use bind_verification_c::reallyme_mdoc_reader_verify_proximity_v1;
pub use define_error::NativeReaderError;
#[cfg(feature = "native-transport")]
pub use define_native_transport::{
    NativeBlePlanV1, NativeBleRole, NativeCloseDisposition, NativeCloseV1, NativeDestroyV1,
    NativeNfcPlanV1, NativeOpenV1, NativeOperationControlV1, NativePrepareBleV1,
    NativePrepareNfcV1, NativeReceiveV1, NativeSendV1, NativeTransportCallbacksV1,
    NativeTransportSetupErrorReason, NativeTransportStatus,
};
#[cfg(all(feature = "native-transport", not(target_family = "wasm")))]
pub use provide_native_session_control::{NativeCancellation, NativeSessionControl};
#[cfg(feature = "native-verification")]
pub use verify_native_acquisition::{AcquiredNativeVerification, NativeAcquisitionErrorReason};
#[cfg(feature = "native-verification")]
pub use verify_native_session::NativeVerificationSession;

#[cfg(feature = "native-batch")]
mod verify_native_batch;
#[cfg(feature = "native-batch")]
pub use bind_verification_c::reallyme_mdoc_reader_verify_batch_v1;
