// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Actual capture/handover binding and protected QR decoding regressions.

#[path = "support/create_engagement.rs"]
mod support;
use mdoc_core::{
    EngagementErrorReason as Reason, ErrorReason, HandoverCapture, HandoverErrorReason,
    IsoEncodingProfile, ProximityHandoverMethod, QrDeviceEngagement, ReaderError,
    UnverifiedDeviceEngagement, VersionErrorReason, match_proximity_engagement,
};
use static_assertions::{assert_impl_all, assert_not_impl_any};
use support::{METHODS, TestError, device, reason};
assert_impl_all!(QrDeviceEngagement:zeroize::ZeroizeOnDrop,Send,Sync);
assert_not_impl_any!(QrDeviceEngagement:Clone,Copy,core::fmt::Display);

#[test]
fn qr_static_and_negotiated_contexts_retain_the_actual_inputs() -> Result<(), TestError> {
    for capture in [
        HandoverCapture::qr(),
        HandoverCapture::nfc_static(b"synthetic-select")?,
        HandoverCapture::nfc_negotiated(b"synthetic-select", b"synthetic-request")?,
    ] {
        let methods = if capture.method() == ProximityHandoverMethod::Qr {
            Some(METHODS)
        } else {
            None
        };
        let input = device("1.0", methods, vec![], None)?;
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            let engagement = UnverifiedDeviceEngagement::parse::<4096>(input.as_bytes(), profile)?;
            let owned_handover = capture.encode::<1024>()?;
            let handover = owned_handover.view(profile)?;
            let context = match_proximity_engagement(&engagement, &capture, &handover)?;
            assert!(core::ptr::eq(context.engagement(), &engagement));
            assert!(core::ptr::eq(context.capture(), &capture));
            assert!(core::ptr::eq(context.handover(), &handover));
            assert_eq!(
                format!("{context:?}"),
                "ProximityEngagementContext(REDACTED)"
            );
        }
    }
    Ok(())
}
#[test]
fn retrieval_presence_is_checked_against_capture_not_received_hints() -> Result<(), TestError> {
    for (capture, methods, expected) in [
        (HandoverCapture::qr(), None, Reason::QrMethodsRequired),
        (
            HandoverCapture::nfc_static(b"select")?,
            Some(METHODS),
            Reason::NfcMethodsForbidden,
        ),
        (
            HandoverCapture::nfc_negotiated(b"select", b"request")?,
            Some(METHODS),
            Reason::NfcMethodsForbidden,
        ),
    ] {
        let input = device("1.0", methods, vec![], None)?;
        let engagement = UnverifiedDeviceEngagement::parse::<4096>(
            input.as_bytes(),
            IsoEncodingProfile::Iso2021,
        )?;
        let owned = capture.encode::<1024>()?;
        let handover = owned.view(IsoEncodingProfile::Iso2021)?;
        assert_eq!(
            match_proximity_engagement(&engagement, &capture, &handover)
                .err()
                .map(ReaderError::reason),
            reason(expected)
        );
    }
    Ok(())
}
#[test]
fn handover_bytes_and_method_must_match_actual_capture() -> Result<(), TestError> {
    let input = device("1.0", None, vec![], None)?;
    let engagement = UnverifiedDeviceEngagement::parse::<4096>(
        input.as_bytes(),
        IsoEncodingProfile::Edition2Draft,
    )?;
    let original = HandoverCapture::nfc_static(b"original")?;
    let owned = original.encode::<1024>()?;
    let handover = owned.view(IsoEncodingProfile::Iso2021)?;
    for (capture, expected) in [
        (
            HandoverCapture::nfc_static(b"changed")?,
            HandoverErrorReason::CaptureMismatch,
        ),
        (
            HandoverCapture::nfc_negotiated(b"original", b"request")?,
            HandoverErrorReason::MethodMismatch,
        ),
    ] {
        assert_eq!(
            match_proximity_engagement(&engagement, &capture, &handover)
                .err()
                .map(ReaderError::reason),
            Some(ErrorReason::Handover(expected))
        );
    }
    Ok(())
}
#[test]
fn unsupported_major_is_preserved_by_wire_parse_and_rejected_at_binding() -> Result<(), TestError> {
    let input = device("2.0", Some(METHODS), vec![], None)?;
    let engagement =
        UnverifiedDeviceEngagement::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    assert_eq!(engagement.version().as_str(), "2.0");
    let capture = HandoverCapture::qr();
    let owned = capture.encode::<1>()?;
    let handover = owned.view(IsoEncodingProfile::Iso2021)?;
    assert_eq!(
        match_proximity_engagement(&engagement, &capture, &handover)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::Version(VersionErrorReason::UnsupportedMajor))
    );
    Ok(())
}
#[test]
fn protected_qr_owner_accepts_scheme_case_and_keeps_decoded_exact_bytes() -> Result<(), TestError> {
    let encoded = include_bytes!("../../../fuzz/seeds/device_engagement/qr-root");
    for uri in [
        include_bytes!("../../../fuzz/seeds/device_engagement/qr-uri").as_slice(),
        include_bytes!("../../../fuzz/seeds/device_engagement/qr-upper-scheme"),
    ] {
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            let owner = QrDeviceEngagement::decode(uri, profile)?;
            assert_eq!(owner.as_encoded(), encoded);
            let view = owner.engagement()?;
            assert_eq!(view.as_encoded().as_ptr(), owner.as_encoded().as_ptr());
            assert_eq!(format!("{owner:?}"), "QrDeviceEngagement(REDACTED)");
        }
    }
    let uri = include_bytes!("../../../fuzz/seeds/device_engagement/qr-draft-uri");
    let owner = QrDeviceEngagement::decode(uri, IsoEncodingProfile::Edition2Draft)?;
    assert_eq!(
        owner
            .engagement()?
            .capabilities()
            .ok_or(TestError::Missing)?
            .extended_request_support(),
        Some(false)
    );
    Ok(())
}
#[test]
fn qr_scheme_and_payload_failures_have_distinct_typed_reasons() {
    for input in [b"".as_slice(), b"mdoc", b"other:oA", b"mdocx:oA"] {
        assert_eq!(
            QrDeviceEngagement::decode(input, IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            reason(Reason::InvalidQrScheme)
        );
    }
    for input in [
        b"mdoc:Zh".as_slice(),
        b"mdoc:oA==",
        b"mdoc://oA",
        b"mdoc:oA?x",
        b"mdoc:oA#x",
        b"mdoc:%6fA",
        b"mdoc:oA\0",
    ] {
        assert_eq!(
            QrDeviceEngagement::decode(input, IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            Some(ErrorReason::InvalidBase64Url)
        );
    }
}
#[test]
fn qr_owner_validates_cbor_and_required_context_before_returning_ownership() -> Result<(), TestError>
{
    assert_eq!(
        QrDeviceEngagement::decode(b"mdoc:oA", IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        reason(Reason::MissingField(mdoc_core::EngagementField::Version))
    );
    let uri = include_bytes!("../../../fuzz/seeds/device_engagement/qr-no-methods");
    assert_eq!(
        QrDeviceEngagement::decode(uri, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        reason(Reason::QrMethodsRequired)
    );
    let uri = include_bytes!("../../../fuzz/seeds/device_engagement/qr-bad-major");
    assert_eq!(
        QrDeviceEngagement::decode(uri, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::Version(VersionErrorReason::UnsupportedMajor))
    );
    let mut oversized = vec![b'A'; 200_000];
    oversized
        .get_mut(..5)
        .ok_or(TestError::Missing)?
        .copy_from_slice(b"mdoc:");
    assert_eq!(
        QrDeviceEngagement::decode(&oversized, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    Ok(())
}
