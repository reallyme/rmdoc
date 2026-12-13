// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Session-bound verification of ISO/IEC 18013-5 mobile documents (mdoc),
//! including mobile driving licences (mDL).
//!
//! Enable `native` or `wasm` to use the reader workflow.
//!
//! Standards citations in this crate use `2021 x.y` for ISO/IEC 18013-5:2021 and
//! `DIS x.y` for the ISO/IEC DIS 18013-5 second-edition draft profile.

#![forbid(unsafe_code)]
// Production code uses checked arithmetic and `TryFrom` conversions; tests may
// use plain arithmetic on fixed fixtures.
#![cfg_attr(
    not(test),
    deny(clippy::arithmetic_side_effects, clippy::as_conversions)
)]

#[cfg(any(feature = "native", feature = "wasm"))]
mod complete_reader_request;
#[cfg(any(feature = "native", feature = "wasm"))]
mod define_completed_exchange;
#[cfg(any(feature = "native", feature = "wasm"))]
mod define_exchange;
#[cfg(any(feature = "native", feature = "wasm"))]
mod request_verified_document;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use complete_reader_request::complete_reader_request;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use define_completed_exchange::{CompletedReaderExchange, DeliveredReaderResponse};
#[cfg(all(feature = "mdl", any(feature = "native", feature = "wasm")))]
mod bind_delivered_batch;
#[cfg(all(feature = "mdl", any(feature = "native", feature = "wasm")))]
pub use bind_delivered_batch::{DeliveredMdlBatch, bind_delivered_mdl_batch};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use define_exchange::{
    ExchangeError, ExchangeVerification, ReaderRequest, VerifiedDocument, VerifiedResponse,
};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use mdoc_verifier::{IssuerVerification, ProximityDocumentVerification};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use request_verified_document::request_verified_document;

#[cfg(all(feature = "sdk", any(feature = "native", feature = "wasm")))]
mod verify_fresh_request;
#[cfg(all(feature = "sdk", any(feature = "native", feature = "wasm")))]
mod verify_provisioned_request;
#[cfg(all(feature = "sdk", any(feature = "native", feature = "wasm")))]
mod verify_sdk_request;
#[cfg(all(feature = "sdk", any(feature = "native", feature = "wasm")))]
pub use verify_fresh_request::FreshReaderOperation;
#[cfg(all(feature = "sdk", any(feature = "native", feature = "wasm")))]
pub use verify_provisioned_request::ProvisionedProximityVerification;
#[cfg(all(feature = "sdk", any(feature = "native", feature = "wasm")))]
pub use verify_sdk_request::{verify_sdk_request, verify_sdk_request_protobuf};

#[cfg(any(feature = "native", feature = "wasm"))]
pub use mdoc_core::{ExpectedRemoteTranscript, RemotePresentationProfile};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use mdoc_verifier::{DeviceSignatureVerification, with_verified_remote_document};

#[cfg(any(feature = "native", feature = "wasm"))]
pub use mdoc_proximity::{FreshReaderError, with_fresh_reader_session};

#[cfg(all(
    feature = "mdl",
    feature = "sdk",
    any(feature = "native", feature = "wasm")
))]
mod define_batch_operation;

#[cfg(all(
    feature = "mdl",
    feature = "sdk",
    any(feature = "native", feature = "wasm")
))]
mod define_batch_error;

#[cfg(all(
    feature = "mdl",
    feature = "sdk",
    any(feature = "native", feature = "wasm")
))]
mod prepare_batch_command;

#[cfg(all(
    feature = "mdl",
    feature = "sdk",
    any(feature = "native", feature = "wasm")
))]
mod verify_batch_delivery;

#[cfg(all(
    feature = "mdl",
    feature = "sdk",
    any(feature = "native", feature = "wasm")
))]
mod create_batch_outcome;

#[cfg(all(
    feature = "mdl",
    feature = "sdk",
    any(feature = "native", feature = "wasm")
))]
mod verify_batch_request;

#[cfg(all(
    feature = "mdl",
    feature = "sdk",
    any(feature = "native", feature = "wasm")
))]
pub use define_batch_operation::{
    BatchReaderAuthentication, BatchRecipient, BatchVerificationProviders,
};
#[cfg(all(
    feature = "mdl",
    feature = "sdk",
    any(feature = "native", feature = "wasm")
))]
pub use verify_batch_request::{verify_batch_request, verify_batch_request_protobuf};

#[cfg(all(
    feature = "mdl",
    feature = "sdk",
    any(feature = "native", feature = "wasm")
))]
mod encode_batch_result;

#[cfg(all(
    feature = "mdl",
    feature = "sdk",
    any(feature = "native", feature = "wasm")
))]
mod resolve_batch_associations;

#[cfg(all(
    feature = "mdl",
    feature = "sdk",
    any(feature = "native", feature = "wasm")
))]
mod bind_profile_calendar;
