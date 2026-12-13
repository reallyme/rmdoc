// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Separate raw/wrapped transcript shapes, original spans and selected proximity methods.

#[path = "support/create_session_setup.rs"]
mod support;
use mdoc_core::{
    ErrorReason, HandoverErrorReason, IsoEncodingProfile, ProximityHandoverMethod as Method,
    ReaderError, SessionSetupErrorReason as Reason, Tag24ErrorReason,
    UnverifiedProximityTranscript, UnverifiedProximityTranscriptBytes, WireErrorReason,
};
use support::{TestError, reason};
const RAW: &[u8] = include_bytes!("../../../fuzz/seeds/session_setup/raw-qr");
const WRAPPED: &[u8] = include_bytes!("../../../fuzz/seeds/session_setup/wrapped-qr");
#[test]
fn raw_and_wrapped_transcripts_keep_distinct_exact_byte_spans() -> Result<(), TestError> {
    let wrapped = UnverifiedProximityTranscriptBytes::parse::<4096>(
        WRAPPED,
        Method::Qr,
        IsoEncodingProfile::Iso2021,
    )?;
    assert_eq!(wrapped.as_encoded().as_ptr(), WRAPPED.as_ptr());
    assert_eq!(wrapped.transcript().as_encoded(), RAW);
    let raw = wrapped.transcript();
    assert_eq!(
        raw.engagement().as_encoded(),
        raw.device_engagement_bytes().as_payload()
    );
    assert_eq!(raw.reader_key().as_encoded(), support::KEY);
    assert_eq!(raw.handover().as_encoded(), b"\xf6");
    assert_eq!(
        UnverifiedProximityTranscript::parse::<4096>(
            WRAPPED,
            Method::Qr,
            IsoEncodingProfile::Iso2021
        )
        .err()
        .map(ReaderError::reason),
        reason(Reason::ExpectedTranscriptArray)
    );
    assert_eq!(
        UnverifiedProximityTranscriptBytes::parse::<4096>(
            RAW,
            Method::Qr,
            IsoEncodingProfile::Iso2021
        )
        .err()
        .map(ReaderError::reason),
        Some(ErrorReason::Tag24(Tag24ErrorReason::UnexpectedTag))
    );
    assert_eq!(
        format!("{wrapped:?}"),
        "UnverifiedProximityTranscriptBytes(REDACTED)"
    );
    assert_eq!(
        format!("{raw:?}"),
        "UnverifiedProximityTranscript(REDACTED)"
    );
    Ok(())
}
#[test]
fn null_components_and_wrong_arity_are_explicitly_unsupported() {
    for (input, expected) in [
        (
            include_bytes!("../../../fuzz/seeds/session_setup/raw-null-engagement").as_slice(),
            Reason::UnsupportedNullEngagement,
        ),
        (
            include_bytes!("../../../fuzz/seeds/session_setup/raw-null-reader"),
            Reason::UnsupportedNullReaderKey,
        ),
        (
            include_bytes!("../../../fuzz/seeds/session_setup/raw-short"),
            Reason::TranscriptArity,
        ),
        (
            include_bytes!("../../../fuzz/seeds/session_setup/raw-long"),
            Reason::TranscriptArity,
        ),
    ] {
        assert_eq!(
            UnverifiedProximityTranscript::parse::<4096>(
                input,
                Method::Qr,
                IsoEncodingProfile::Edition2Draft
            )
            .err()
            .map(ReaderError::reason),
            reason(expected)
        );
    }
}
#[test]
fn all_proximity_handover_forms_require_the_selected_method() -> Result<(), TestError> {
    for (raw, method) in [
        (RAW, Method::Qr),
        (
            include_bytes!("../../../fuzz/seeds/session_setup/raw-static").as_slice(),
            Method::NfcStatic,
        ),
        (
            include_bytes!("../../../fuzz/seeds/session_setup/raw-negotiated").as_slice(),
            Method::NfcNegotiated,
        ),
    ] {
        let view =
            UnverifiedProximityTranscript::parse::<4096>(raw, method, IsoEncodingProfile::Iso2021)?;
        assert_eq!(view.handover().method(), method);
    }
    let input = include_bytes!("../../../fuzz/seeds/session_setup/raw-other-handover");
    assert_eq!(
        UnverifiedProximityTranscript::parse::<4096>(
            input,
            Method::Qr,
            IsoEncodingProfile::Iso2021
        )
        .err()
        .map(ReaderError::reason),
        Some(ErrorReason::Handover(HandoverErrorReason::InvalidShape))
    );
    Ok(())
}
#[test]
fn wide_tag_headers_remain_exact_in_2021_and_fail_draft_encoding() -> Result<(), TestError> {
    for input in [
        include_bytes!("../../../fuzz/seeds/session_setup/wrapped-wide-outer-tag").as_slice(),
        include_bytes!("../../../fuzz/seeds/session_setup/wrapped-wide-first-tag"),
        include_bytes!("../../../fuzz/seeds/session_setup/wrapped-wide-reader-tag"),
    ] {
        assert_eq!(
            UnverifiedProximityTranscriptBytes::parse::<4096>(
                input,
                Method::Qr,
                IsoEncodingProfile::Iso2021
            )?
            .as_encoded(),
            input
        );
        assert_eq!(
            UnverifiedProximityTranscriptBytes::parse::<4096>(
                input,
                Method::Qr,
                IsoEncodingProfile::Edition2Draft
            )
            .err()
            .map(ReaderError::reason),
            Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
        );
    }
    Ok(())
}
#[test]
fn truncation_and_selected_byte_caps_have_fixed_reasons() -> Result<(), TestError> {
    assert_eq!(
        UnverifiedProximityTranscriptBytes::parse::<4096>(
            include_bytes!("../../../fuzz/seeds/session_setup/truncated"),
            Method::Qr,
            IsoEncodingProfile::Iso2021
        )
        .err()
        .map(ReaderError::reason),
        Some(ErrorReason::Tag24(Tag24ErrorReason::Truncated))
    );
    assert_eq!(WRAPPED.len(), 44);
    assert!(
        UnverifiedProximityTranscriptBytes::parse::<44>(
            WRAPPED,
            Method::Qr,
            IsoEncodingProfile::Iso2021
        )
        .is_ok()
    );
    assert_eq!(
        UnverifiedProximityTranscriptBytes::parse::<43>(
            WRAPPED,
            Method::Qr,
            IsoEncodingProfile::Iso2021
        )
        .err()
        .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    let huge = vec![0; 524_289];
    assert_eq!(
        UnverifiedProximityTranscript::parse::<600000>(
            &huge,
            Method::Qr,
            IsoEncodingProfile::Iso2021
        )
        .err()
        .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    support::encoded(&codec_cbor::general::ValueRef::Null)?
        .as_bytes()
        .first()
        .ok_or(TestError::Missing)?;
    Ok(())
}
