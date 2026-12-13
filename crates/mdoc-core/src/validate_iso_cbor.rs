// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{
    CborError, ErrorReason as CodecReason, FloatPolicy, Item, LengthPolicy, Limits, MAX_BYTES,
    MajorType, MapOrdering, Profile, Serialization, validate_exact,
};

use crate::{ErrorReason, ReaderError, WireErrorReason};

// These are reader work limits, not limits specified by ISO. Generic scanning,
// uniqueness, UTF-8 and structural accounting remain in the shared codec.
pub(crate) const MAX_MODEL_DEPTH: usize = 16;
const MAX_MODEL_NODES: usize = 4096;
const MAX_MODEL_ENTRIES: usize = 256;
const MAX_MODEL_WORK: usize = 4_194_304;

/// Explicit ISO encoding target, independent of protocol version negotiation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IsoEncodingProfile {
    /// ISO/IEC 18013-5:2021 section 8.1 rules for major types zero through five.
    Iso2021,
    /// Edition-2 DIS section 8.3 preferred arguments and floats.
    Edition2Draft,
}

/// Validate a complete mdoc attribute value using the selected ISO encoding rules.
/// Shared codec receipts retain exact received bytes and bound all generic work.
///
/// # Errors
/// Returns fixed encoding, malformed-input or local resource-limit reasons.
pub fn validate_iso_value<const MAX_ENCODED_BYTES: usize>(
    input: &[u8],
    profile: IsoEncodingProfile,
) -> Result<Item<'_>, ReaderError> {
    validate_model(input, profile, MAX_ENCODED_BYTES)
}

pub(crate) fn validate_model(
    input: &[u8],
    profile: IsoEncodingProfile,
    ceiling: usize,
) -> Result<Item<'_>, ReaderError> {
    let limits = Limits::default()
        .with_input_bytes(ceiling.min(MAX_BYTES))
        .and_then(|limits| limits.with_depth(MAX_MODEL_DEPTH))
        .and_then(|limits| limits.with_nodes(MAX_MODEL_NODES))
        .and_then(|limits| limits.with_entries(MAX_MODEL_ENTRIES))
        .and_then(|limits| limits.with_work(MAX_MODEL_WORK))
        .map_err(map_codec_error)?;
    let shared_profile = match profile {
        IsoEncodingProfile::Iso2021 => Profile::new(
            Serialization::Received,
            LengthPolicy::DefiniteOnly,
            FloatPolicy::All,
            MapOrdering::Received,
        )
        .map_err(map_codec_error)?,
        IsoEncodingProfile::Edition2Draft => Profile::preferred(),
    };
    let item = validate_exact(input, shared_profile, limits).map_err(map_codec_error)?;
    if profile == IsoEncodingProfile::Iso2021 {
        check_2021_headers(&item, 0)?;
    }
    Ok(item)
}

fn check_2021_headers(item: &Item<'_>, depth: usize) -> Result<(), ReaderError> {
    if depth > MAX_MODEL_DEPTH {
        return Err(WireErrorReason::ResourceLimit.into());
    }
    let header = item.frame().header();
    let major = header.major_type();
    // 2021 8.1 adopts minimum arguments for types 0-5, not minimum tag or
    // floating-point widths. Inspect codec-validated receipts to apply that ISO
    // predicate; do not silently substitute the stricter DIS profile.
    if matches!(
        major,
        MajorType::Unsigned
            | MajorType::Negative
            | MajorType::Bytes
            | MajorType::Text
            | MajorType::Array
            | MajorType::Map
    ) && header.has_preferred_argument() == Some(false)
    {
        return Err(WireErrorReason::EncodingRule.into());
    }
    if matches!(major, MajorType::Array | MajorType::Map | MajorType::Tag) {
        let next_depth = depth.checked_add(1).ok_or(ErrorReason::LengthOverflow)?;
        // The initial codec receipt bounds the whole model's nodes and depth.
        // Children retain basic validity; this walk applies only ISO policy.
        for child in item.children().map_err(map_codec_error)? {
            check_2021_headers(&child.map_err(map_codec_error)?, next_depth)?;
        }
    }
    Ok(())
}

pub(crate) fn map_codec_error(error: CborError) -> ReaderError {
    match error.reason() {
        CodecReason::InputLimit => ErrorReason::InputTooLarge.into(),
        CodecReason::AllocationFailure => ErrorReason::AllocationFailed.into(),
        CodecReason::ArithmeticOverflow => ErrorReason::LengthOverflow.into(),
        CodecReason::DuplicateMapKey => WireErrorReason::DuplicateKey.into(),
        CodecReason::InvalidUtf8 => WireErrorReason::InvalidText.into(),
        CodecReason::NonPreferredArgument
        | CodecReason::NonPreferredFloat
        | CodecReason::IndefiniteNotAllowed => WireErrorReason::EncodingRule.into(),
        CodecReason::DepthLimit
        | CodecReason::NodeLimit
        | CodecReason::EntryLimit
        | CodecReason::ByteStringLimit
        | CodecReason::TextLimit
        | CodecReason::WorkLimit => WireErrorReason::ResourceLimit.into(),
        CodecReason::InvalidLimit | CodecReason::UnsupportedPolicy => {
            WireErrorReason::ProviderContract.into()
        }
        _ => WireErrorReason::MalformedCbor.into(),
    }
}
