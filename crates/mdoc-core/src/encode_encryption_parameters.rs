// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{
    DocumentEncryptionErrorReason, EncryptionParametersBytes, IsoEncodingProfile,
    MAX_ENCRYPTION_PARAMETERS_BYTES, ReaderError,
};
use codec_cbor::general::{EncodedCbor, Limits, MajorType, MapEntry, Profile, ValueRef, encode};

const ENCODED_CBOR_TAG: u64 = 24;

/// Encode DIS 10.2.4 recipient parameters using a validated public COSE_Key.
/// The supplied key's wire shape is checked here. Its cryptographic suitability
/// is the responsibility of the caller or HPKE key provider.
/// # Errors
/// Returns fixed draft CBOR, key shape, output or local resource errors.
pub fn encode_encryption_parameters(
    recipient_key_cbor: &[u8],
    nonce: Option<&[u8]>,
) -> Result<EncodedCbor, ReaderError> {
    let key = validate_model(
        recipient_key_cbor,
        IsoEncodingProfile::Edition2Draft,
        MAX_ENCRYPTION_PARAMETERS_BYTES,
    )?;
    if key.frame().header().major_type() != MajorType::Map {
        return Err(DocumentEncryptionErrorReason::InvalidParameters.into());
    }
    let limits = Limits::default()
        .with_output_bytes(MAX_ENCRYPTION_PARAMETERS_BYTES)
        .map_err(map_codec_error)?;
    let key_frame = key.frame();
    let field = MapEntry::new(
        ValueRef::Text("recipientPublicKey"),
        ValueRef::Received(key_frame),
    );
    let fields = [
        field,
        MapEntry::new(
            ValueRef::Text("nonce"),
            ValueRef::Bytes(nonce.unwrap_or_default()),
        ),
    ];
    let count = if nonce.is_some() { 2 } else { 1 };
    let map = fields
        .get(..count)
        .ok_or(crate::WireErrorReason::ProviderContract)?;
    let encoded =
        encode(&ValueRef::Map(map), Profile::preferred(), limits).map_err(map_codec_error)?;
    let output = encode(
        &ValueRef::Tag(ENCODED_CBOR_TAG, &ValueRef::Bytes(encoded.as_bytes())),
        Profile::preferred(),
        limits,
    )
    .map_err(map_codec_error)?;
    EncryptionParametersBytes::parse::<MAX_ENCRYPTION_PARAMETERS_BYTES>(output.as_bytes())?;
    Ok(output)
}
