// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Known ISO wrappers validate embedded models separately from byte framing.

#[path = "support/create_mso.rs"]
mod support;
use mdoc_core::{
    DeviceNameSpacesBytes, EncryptionParametersBytes, ErrorReason, IsoEncodingProfile,
    IssuerSignedItemBytes, ProximityHandoverMethod, ReaderError, Tag24Bytes, UnverifiedMso,
    UnverifiedProximityTranscriptBytes, UnverifiedReaderKeyBytes, WireErrorReason,
};
use support::TestError;

type Parser = fn(&[u8], IsoEncodingProfile) -> Result<(), ReaderError>;
const PARSERS: [Parser; 5] = [
    |b, p| UnverifiedMso::parse::<4096>(b, p).map(|_| ()),
    |b, p| IssuerSignedItemBytes::parse::<4096>(b, p).map(|_| ()),
    |b, p| DeviceNameSpacesBytes::parse::<4096>(b, p).map(|_| ()),
    |b, p| UnverifiedReaderKeyBytes::parse::<4096>(b, p).map(|_| ()),
    |b, p| {
        UnverifiedProximityTranscriptBytes::parse::<4096>(b, ProximityHandoverMethod::Qr, p)
            .map(|_| ())
    },
];

#[test]
fn opaque_wrapper_framing_never_bypasses_known_embedded_validation() -> Result<(), TestError> {
    for (payload, reason) in [
        (
            b"\xa2\x61x\x00\x61x\x01".as_slice(),
            WireErrorReason::DuplicateKey,
        ),
        (
            b"\xa1\x61x\x61\xff".as_slice(),
            WireErrorReason::InvalidText,
        ),
        (b"\xa0\x00".as_slice(), WireErrorReason::MalformedCbor),
        (b"\xa1\x61x".as_slice(), WireErrorReason::MalformedCbor),
        (
            b"\xa1\x61x\x18\x01".as_slice(),
            WireErrorReason::EncodingRule,
        ),
        (b"\xbf\xff".as_slice(), WireErrorReason::EncodingRule),
    ] {
        let wrapper = support::wrap(payload)?;
        // Tag24Bytes deliberately promises framing only. Known ISO schemas
        // must obtain a separate receipt for their embedded .cbor item.
        assert_eq!(
            Tag24Bytes::parse::<4096>(wrapper.as_bytes())?.as_payload(),
            payload
        );
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            for parse in PARSERS {
                assert_eq!(
                    parse(wrapper.as_bytes(), profile)
                        .err()
                        .map(ReaderError::reason),
                    Some(ErrorReason::Wire(reason))
                );
            }
        }
        assert_eq!(
            EncryptionParametersBytes::parse::<4096>(wrapper.as_bytes())
                .err()
                .map(ReaderError::reason),
            Some(ErrorReason::Wire(reason))
        );
    }
    Ok(())
}

#[test]
fn nested_duplicate_or_nonpreferred_models_cannot_hide_inside_an_embedded_map()
-> Result<(), TestError> {
    for (payload, reason) in [
        (
            b"\xa1\x61x\xa2\x61y\x00\x61y\x01".as_slice(),
            WireErrorReason::DuplicateKey,
        ),
        (
            b"\xa1\x61x\xa1\x61y\x19\x00\x01".as_slice(),
            WireErrorReason::EncodingRule,
        ),
    ] {
        let wrapper = support::wrap(payload)?;
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            for parse in PARSERS {
                assert_eq!(
                    parse(wrapper.as_bytes(), profile)
                        .err()
                        .map(ReaderError::reason),
                    Some(ErrorReason::Wire(reason))
                );
            }
        }
    }
    Ok(())
}

#[test]
fn legacy_float_and_tag_widths_preserve_both_layers_without_normalization() -> Result<(), TestError>
{
    // A device namespace with a synthetic value exactly 1.5, in binary64.
    let payload = b"\xa1\x61n\xa1\x61e\xfb\x3f\xf8\x00\x00\x00\x00\x00\x00";
    let encoded = support::wrap(payload)?;
    let mut wide = vec![0xdb, 0, 0, 0, 0, 0, 0, 0, 24];
    wide.extend_from_slice(&encoded.as_bytes()[2..]);
    for input in [encoded.as_bytes(), wide.as_slice()] {
        let view = DeviceNameSpacesBytes::parse::<4096>(input, IsoEncodingProfile::Iso2021)?;
        assert_eq!(view.as_encoded(), input);
        assert_eq!(view.as_encoded().as_ptr(), input.as_ptr());
        assert_eq!(
            DeviceNameSpacesBytes::parse::<4096>(input, IsoEncodingProfile::Edition2Draft)
                .err()
                .map(ReaderError::reason),
            Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
        );
    }
    Ok(())
}
