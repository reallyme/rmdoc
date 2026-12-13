// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact QR/NFC handover, acquisition-method binding and protected codec output.

use mdoc_core::{
    EncodedHandover, ErrorReason, HandoverCapture, HandoverErrorReason, IsoEncodingProfile,
    MAX_HANDOVER_ENCODED_BYTES, MAX_HANDOVER_MESSAGE_BYTES, ProximityHandover,
    ProximityHandoverMethod, ReaderError, SensitiveBytes, WireErrorReason,
};
use proptest::prelude::{ProptestConfig, any, prop_assert_eq, proptest};
use static_assertions::{assert_impl_all, assert_not_impl_any};

assert_not_impl_any!(HandoverCapture<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(ProximityHandover<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(EncodedHandover: Clone, Copy, core::fmt::Display);
assert_impl_all!(EncodedHandover: zeroize::ZeroizeOnDrop);

// Synthetic NFC record bytes. Handover shape checking is not NDEF validation.
const SELECT: &[u8] = b"\xd1\x02\x01Hs\x15";
const REQUEST: &[u8] = b"\xd1\x02\x01Hr\x15";
const STATIC: &[u8] = b"\x82\x46\xd1\x02\x01Hs\x15\xf6";
const NEGOTIATED: &[u8] = b"\x82\x46\xd1\x02\x01Hs\x15\x46\xd1\x02\x01Hr\x15";

fn failure<T>(result: Result<T, ReaderError>) -> Option<ErrorReason> {
    result.err().map(ReaderError::reason)
}
fn reason(value: HandoverErrorReason) -> Option<ErrorReason> {
    Some(ErrorReason::Handover(value))
}

#[test]
fn known_qr_encoding_is_one_null_with_no_nfc_messages() -> Result<(), ReaderError> {
    let capture = HandoverCapture::qr();
    let encoded = capture.encode::<1>()?;
    assert_eq!(encoded.as_bytes(), &[0xf6]);
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let view = encoded.view(profile)?;
        view.bind_capture(&capture)?;
        assert_eq!(view.method(), ProximityHandoverMethod::Qr);
        assert!(view.select_message().is_none() && view.request_message().is_none());
        assert_eq!(view.as_encoded().as_ptr(), encoded.as_bytes().as_ptr());
    }
    assert_eq!(
        failure(capture.encode::<0>()),
        reason(HandoverErrorReason::OutputTooLarge)
    );
    assert_eq!(
        failure(ProximityHandover::parse::<0>(
            &[0xf6],
            ProximityHandoverMethod::Qr,
            IsoEncodingProfile::Iso2021
        )),
        Some(ErrorReason::InputTooLarge)
    );
    Ok(())
}

#[test]
fn static_and_negotiated_outputs_match_independent_known_bytes() -> Result<(), ReaderError> {
    let static_capture = HandoverCapture::nfc_static(SELECT)?;
    let negotiated_capture = HandoverCapture::nfc_negotiated(SELECT, REQUEST)?;
    assert_eq!(static_capture.method(), ProximityHandoverMethod::NfcStatic);
    assert_eq!(
        negotiated_capture.method(),
        ProximityHandoverMethod::NfcNegotiated
    );
    let static_encoded = static_capture.encode::<{ STATIC.len() }>()?;
    let negotiated_encoded = negotiated_capture.encode::<{ NEGOTIATED.len() }>()?;
    assert_eq!(static_encoded.as_bytes(), STATIC);
    assert_eq!(negotiated_encoded.as_bytes(), NEGOTIATED);
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let view = static_encoded.view(profile)?;
        view.bind_capture(&static_capture)?;
        assert_eq!(view.select_message(), Some(SELECT));
        assert!(view.request_message().is_none());
        let view = negotiated_encoded.view(profile)?;
        view.bind_capture(&negotiated_capture)?;
        assert_eq!(view.select_message(), Some(SELECT));
        assert_eq!(view.request_message(), Some(REQUEST));
    }
    Ok(())
}

#[test]
fn borrowed_spans_point_to_received_owner_and_output_survives_capture_destruction()
-> Result<(), ReaderError> {
    let owner = SensitiveBytes::<64>::copy_from_slice(NEGOTIATED)?;
    let view = ProximityHandover::parse::<64>(
        owner.as_slice(),
        ProximityHandoverMethod::NfcNegotiated,
        IsoEncodingProfile::Iso2021,
    )?;
    let select = view
        .select_message()
        .ok_or(HandoverErrorReason::InvalidMessageType)?;
    let request = view
        .request_message()
        .ok_or(HandoverErrorReason::InvalidMessageType)?;
    assert_eq!(select.as_ptr(), owner.as_slice()[2..].as_ptr());
    assert_eq!(request.as_ptr(), owner.as_slice()[9..].as_ptr());
    let output = {
        let select = SensitiveBytes::<64>::copy_from_slice(SELECT)?;
        HandoverCapture::nfc_static(select.as_slice())?.encode::<64>()?
    };
    assert_eq!(output.as_bytes(), STATIC);
    let select = {
        let view = output.view(IsoEncodingProfile::Iso2021)?;
        view.select_message()
    };
    assert_eq!(select, Some(SELECT));
    Ok(())
}

#[test]
fn received_method_must_match_actual_acquisition_in_every_pair() -> Result<(), ReaderError> {
    let cases = [
        (&[0xf6][..], ProximityHandoverMethod::Qr),
        (STATIC, ProximityHandoverMethod::NfcStatic),
        (NEGOTIATED, ProximityHandoverMethod::NfcNegotiated),
    ];
    for (input, actual) in cases {
        for (_, expected) in cases {
            let parsed =
                ProximityHandover::parse::<64>(input, expected, IsoEncodingProfile::Iso2021);
            if actual == expected {
                parsed?;
            } else {
                assert_eq!(failure(parsed), reason(HandoverErrorReason::MethodMismatch));
            }
        }
    }
    Ok(())
}

#[test]
fn exact_capture_binding_rejects_both_message_changes_and_route_changes() -> Result<(), ReaderError>
{
    let view = ProximityHandover::parse::<64>(
        NEGOTIATED,
        ProximityHandoverMethod::NfcNegotiated,
        IsoEncodingProfile::Iso2021,
    )?;
    assert_eq!(
        failure(view.bind_capture(&HandoverCapture::nfc_negotiated(
            b"changed-select",
            REQUEST
        )?)),
        reason(HandoverErrorReason::CaptureMismatch)
    );
    assert_eq!(
        failure(view.bind_capture(&HandoverCapture::nfc_negotiated(
            SELECT,
            b"changed-request"
        )?)),
        reason(HandoverErrorReason::CaptureMismatch)
    );
    assert_eq!(
        failure(view.bind_capture(&HandoverCapture::nfc_static(SELECT)?)),
        reason(HandoverErrorReason::MethodMismatch)
    );
    Ok(())
}

#[test]
fn local_nonempty_policy_does_not_turn_an_empty_request_into_static_nfc() {
    assert_eq!(
        failure(HandoverCapture::nfc_static(&[])),
        reason(HandoverErrorReason::EmptyMessage)
    );
    assert_eq!(
        failure(HandoverCapture::nfc_negotiated(SELECT, &[])),
        reason(HandoverErrorReason::EmptyMessage)
    );
    for (input, mode) in [
        (&[0x82, 0x40, 0xf6][..], ProximityHandoverMethod::NfcStatic),
        (
            &[0x82, 0x41, 1, 0x40][..],
            ProximityHandoverMethod::NfcNegotiated,
        ),
    ] {
        assert_eq!(
            failure(ProximityHandover::parse::<64>(
                input,
                mode,
                IsoEncodingProfile::Iso2021
            )),
            reason(HandoverErrorReason::EmptyMessage)
        );
    }
}

#[test]
fn schema_encoding_and_full_consumption_failures_are_distinct() {
    for (input, expected) in [
        (
            &[0][..],
            ErrorReason::Handover(HandoverErrorReason::InvalidShape),
        ),
        (
            &[0x80][..],
            ErrorReason::Handover(HandoverErrorReason::InvalidArrayLength),
        ),
        (
            &[0x81, 0x41, 1][..],
            ErrorReason::Handover(HandoverErrorReason::InvalidArrayLength),
        ),
        (
            &[0x83, 0x41, 1, 0xf6, 0][..],
            ErrorReason::Handover(HandoverErrorReason::InvalidArrayLength),
        ),
        (
            &[0x82, 0xf6, 0xf6][..],
            ErrorReason::Handover(HandoverErrorReason::InvalidMessageType),
        ),
        (
            &[0x82, 0x41, 1, 0][..],
            ErrorReason::Handover(HandoverErrorReason::InvalidMessageType),
        ),
        (
            &[0x82, 0x61, b'x', 0x61, b'y'][..],
            ErrorReason::Handover(HandoverErrorReason::InvalidMessageType),
        ),
        (
            &[0x82, 0x58, 1, 1, 0xf6][..],
            ErrorReason::Wire(WireErrorReason::EncodingRule),
        ),
        (
            &[0x9f, 0x41, 1, 0xf6, 0xff][..],
            ErrorReason::Wire(WireErrorReason::EncodingRule),
        ),
        (
            &[0xf6, 0][..],
            ErrorReason::Wire(WireErrorReason::MalformedCbor),
        ),
        (
            &[0x82, 0x41, 1][..],
            ErrorReason::Wire(WireErrorReason::MalformedCbor),
        ),
    ] {
        assert_eq!(
            failure(ProximityHandover::parse::<64>(
                input,
                ProximityHandoverMethod::NfcStatic,
                IsoEncodingProfile::Iso2021
            )),
            Some(expected)
        );
    }
}

#[test]
fn maximum_messages_and_encoded_limit_accept_exact_and_reject_over() -> Result<(), ReaderError> {
    let message = vec![0x42; MAX_HANDOVER_MESSAGE_BYTES];
    let capture = HandoverCapture::nfc_negotiated(&message, &message)?;
    let encoded = capture.encode::<MAX_HANDOVER_ENCODED_BYTES>()?;
    assert_eq!(encoded.as_bytes().len(), MAX_HANDOVER_ENCODED_BYTES);
    let view = encoded.view(IsoEncodingProfile::Iso2021)?;
    view.bind_capture(&capture)?;
    assert_eq!(
        view.select_message().map(<[u8]>::len),
        Some(MAX_HANDOVER_MESSAGE_BYTES)
    );
    assert_eq!(
        view.request_message().map(<[u8]>::len),
        Some(MAX_HANDOVER_MESSAGE_BYTES)
    );
    let over = MAX_HANDOVER_MESSAGE_BYTES
        .checked_add(1)
        .ok_or(ErrorReason::LengthOverflow)?;
    assert_eq!(
        failure(HandoverCapture::nfc_static(&vec![0x42; over])),
        reason(HandoverErrorReason::MessageTooLarge)
    );
    // Fixed preferred header for a 65,537-byte select message: within the
    // overall encoded cap but beyond the separate local message cap.
    let mut incoming = vec![0x82, 0x5a, 0, 1, 0, 1];
    incoming.extend_from_slice(&vec![0x42; over]);
    incoming.push(0xf6);
    assert_eq!(
        failure(ProximityHandover::parse::<MAX_HANDOVER_ENCODED_BYTES>(
            &incoming,
            ProximityHandoverMethod::NfcStatic,
            IsoEncodingProfile::Iso2021,
        )),
        reason(HandoverErrorReason::MessageTooLarge)
    );
    assert_eq!(
        failure(capture.encode::<1>()),
        reason(HandoverErrorReason::OutputTooLarge)
    );
    Ok(())
}

#[test]
fn redacted_diagnostics_and_fixed_failure_values_expose_no_capture_contents()
-> Result<(), ReaderError> {
    let capture = HandoverCapture::nfc_static(b"synthetic-sensitive-capture")?;
    let output = capture.encode::<64>()?;
    let view = output.view(IsoEncodingProfile::Iso2021)?;
    for text in [
        format!("{capture:?}"),
        format!("{output:?}"),
        format!("{view:?}"),
    ] {
        assert!(text.contains("REDACTED"));
        assert!(!text.contains("synthetic-sensitive-capture"));
    }
    for value in [
        HandoverErrorReason::InvalidShape,
        HandoverErrorReason::InvalidArrayLength,
        HandoverErrorReason::InvalidMessageType,
        HandoverErrorReason::EmptyMessage,
        HandoverErrorReason::MessageTooLarge,
        HandoverErrorReason::MethodMismatch,
        HandoverErrorReason::CaptureMismatch,
        HandoverErrorReason::OutputTooLarge,
    ] {
        let error = ReaderError::from(value);
        assert_eq!(error.reason(), ErrorReason::Handover(value));
        assert!(!error.to_string().contains("synthetic-sensitive-capture"));
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn every_changed_request_byte_breaks_the_exact_capture_binding(select in proptest::collection::vec(any::<u8>(), 1..256), request in proptest::collection::vec(any::<u8>(), 1..256)) {
        let capture = HandoverCapture::nfc_negotiated(&select, &request)?;
        let encoded = capture.encode::<1024>()?;
        let view = encoded.view(IsoEncodingProfile::Iso2021)?;
        view.bind_capture(&capture)?;
        let mut changed = request;
        if let Some(byte) = changed.first_mut() { *byte ^= 1; }
        let altered = HandoverCapture::nfc_negotiated(&select, &changed)?;
        prop_assert_eq!(failure(view.bind_capture(&altered)), reason(HandoverErrorReason::CaptureMismatch));
    }
}
