// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{MAX_SESSION_MESSAGE_BYTES, SessionError, SessionErrorReason};
use codec_cbor::general::{
    CborError, EncodedCbor, ErrorReason, LengthPolicy, Limits, MapEntry, Profile, ValueRef, encode,
    frame_exact,
};
use mdoc_core::{EncodedProximityTranscript, SessionData, UnverifiedSessionEstablishment};

pub(crate) fn request(
    transcript: &EncodedProximityTranscript<'_>,
    ciphertext: &[u8],
    first: bool,
) -> Result<EncodedCbor, SessionError> {
    let limits = limits()?;
    let encoded = if first {
        // Preserve the complete original reader-key wrapper hashed in this transcript.
        // 2021 9.1.1.4 / DIS 12.2.4 use this same EReaderKeyBytes in establishment.
        let key = frame_exact(
            transcript.reader_key().as_encoded(),
            limits,
            LengthPolicy::DefiniteOnly,
        )
        .map_err(map_error)?;
        encode(
            &ValueRef::Map(&[
                MapEntry::new(ValueRef::Text("eReaderKey"), ValueRef::Received(&key)),
                MapEntry::new(ValueRef::Text("data"), ValueRef::Bytes(ciphertext)),
            ]),
            Profile::received(),
            limits,
        )
        .map_err(map_error)?
    } else {
        encode(
            &ValueRef::Map(&[MapEntry::new(
                ValueRef::Text("data"),
                ValueRef::Bytes(ciphertext),
            )]),
            Profile::preferred(),
            limits,
        )
        .map_err(map_error)?
    };
    let profile = transcript.context().engagement().encoding_profile();
    if first {
        UnverifiedSessionEstablishment::parse::<MAX_SESSION_MESSAGE_BYTES>(
            encoded.as_bytes(),
            profile,
        )?;
    } else {
        SessionData::parse::<MAX_SESSION_MESSAGE_BYTES>(encoded.as_bytes(), profile)?;
    }
    Ok(encoded)
}
pub(crate) fn status(code: u64) -> Result<EncodedCbor, SessionError> {
    encode(
        &ValueRef::Map(&[MapEntry::new(
            ValueRef::Text("status"),
            ValueRef::Unsigned(code),
        )]),
        Profile::preferred(),
        limits()?,
    )
    .map_err(map_error)
}
fn limits() -> Result<Limits, SessionError> {
    Limits::default()
        .with_output_bytes(MAX_SESSION_MESSAGE_BYTES)
        .map_err(map_error)
}
fn map_error(error: CborError) -> SessionError {
    match error.reason() {
        ErrorReason::OutputLimit
        | ErrorReason::ByteStringLimit
        | ErrorReason::InputLimit
        | ErrorReason::TextLimit => SessionErrorReason::MessageTooLarge.into(),
        ErrorReason::AllocationFailure => SessionErrorReason::AllocationFailed.into(),
        _ => SessionErrorReason::EncodingFailed.into(),
    }
}
