// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent ISO carrier bytes and platform/peer data-capacity intersections.
use mdoc_proximity::{
    NativeNfcCapabilities, NfcCarrierConfiguration, NfcError, NfcErrorReason, NfcExchangePlan,
};
const SHORT: &[u8] = &[1, 2, 1, 255, 3, 2, 1, 0];
const MAXIMUM: &[u8] = &[1, 3, 1, 255, 255, 4, 2, 1, 0, 0];
fn parse(input: &[u8]) -> Result<NfcCarrierConfiguration<'_>, NfcError> {
    NfcCarrierConfiguration::from_native_record(b"iso.org:18013:nfc", b"nfc", b"nfc", input)
}
#[test]
fn exact_carriers_cover_both_limits_and_padded_unsigned_values() -> Result<(), NfcError> {
    for (bytes, command, response) in [
        (SHORT, 255, 256),
        (MAXIMUM, 65535, 65536),
        (&[1, 5, 1, 0, 0, 0, 255, 5, 2, 0, 0, 1, 0], 255, 256),
    ] {
        let carrier = parse(bytes)?;
        assert_eq!(carrier.as_payload(), bytes);
        assert_eq!(carrier.max_command_data_bytes(), command);
        assert_eq!(carrier.max_response_data_bytes(), response);
        assert_eq!(format!("{carrier:?}"), "NfcCarrierConfiguration(REDACTED)");
    }
    Ok(())
}
#[test]
fn truncation_presence_duplicates_unknown_types_and_capacity_bounds_have_typed_errors() {
    let cases: &[(&[u8], NfcErrorReason)] = &[
        (&[], NfcErrorReason::Truncated),
        (&[2], NfcErrorReason::Version),
        (&[1], NfcErrorReason::MissingField),
        (&[1, 0], NfcErrorReason::FieldLength),
        (&[1, 1, 1], NfcErrorReason::FieldLength),
        (&[1, 2], NfcErrorReason::Truncated),
        (&[1, 6, 1, 0, 0, 0, 0, 255], NfcErrorReason::FieldLength),
        (&[1, 2, 3, 1], NfcErrorReason::UnknownField),
        (&[1, 3, 2, 1, 0, 2, 1, 255], NfcErrorReason::FieldOrder),
        (&[1, 2, 1, 255], NfcErrorReason::MissingField),
        (&[1, 2, 1, 255, 2, 1, 255], NfcErrorReason::DuplicateField),
        (&[1, 2, 1, 254, 3, 2, 1, 0], NfcErrorReason::PeerCapacity),
        (
            &[1, 4, 1, 1, 0, 0, 3, 2, 1, 0],
            NfcErrorReason::PeerCapacity,
        ),
        (&[1, 2, 1, 255, 2, 2, 255], NfcErrorReason::PeerCapacity),
        (&[1, 2, 1, 255, 4, 2, 1, 0, 1], NfcErrorReason::PeerCapacity),
    ];
    for (bytes, reason) in cases {
        assert_eq!(parse(bytes).err().map(|e| e.reason()), Some(*reason));
    }
    for end in 0..MAXIMUM.len() {
        assert!(parse(&MAXIMUM[..end]).is_err());
    }
    assert_eq!(
        parse(&[0; 65]).err().map(|e| e.reason()),
        Some(NfcErrorReason::PayloadLimit)
    );
}
#[test]
fn record_type_identifier_and_alternative_reference_must_all_match() {
    for (kind, id, reference) in [
        (b"wrong".as_slice(), b"nfc".as_slice(), b"nfc".as_slice()),
        (b"iso.org:18013:nfc", b"other", b"nfc"),
        (b"iso.org:18013:nfc", b"nfc", b"other"),
    ] {
        assert_eq!(
            NfcCarrierConfiguration::from_native_record(kind, id, reference, SHORT)
                .err()
                .map(|e| e.reason()),
            Some(NfcErrorReason::RecordBinding)
        );
    }
}
#[test]
fn native_and_peer_capacities_are_intersected_before_any_io() -> Result<(), NfcError> {
    let maximum = parse(MAXIMUM)?;
    for (command, response, extended, expected_command, expected_response) in [
        (65535, 65536, false, 255, 256),
        (65535, 65536, true, 65535, 65536),
        (512, 1024, true, 512, 1024),
        (128, 128, false, 128, 128),
    ] {
        let plan = NfcExchangePlan::from_carrier(
            &maximum,
            NativeNfcCapabilities::new(command, response, extended)?,
        )?;
        assert_eq!(plan.command_data_bytes(), expected_command);
        assert_eq!(plan.response_data_bytes(), expected_response);
        assert_eq!(plan.extended_length_supported(), extended);
    }
    let short = parse(SHORT)?;
    let plan =
        NfcExchangePlan::from_carrier(&short, NativeNfcCapabilities::new(65535, 65536, true)?)?;
    assert_eq!(plan.command_data_bytes(), 255);
    assert_eq!(plan.response_data_bytes(), 256);
    for (command, response) in [(0, 256), (255, 0), (65536, 256), (255, 65537)] {
        assert_eq!(
            NativeNfcCapabilities::new(command, response, true)
                .err()
                .map(|e| e.reason()),
            Some(NfcErrorReason::NativeCapacity)
        );
    }
    Ok(())
}

#[test]
fn qr_and_nfc_carrier_inputs_produce_the_same_native_limits() -> Result<(), NfcTestError> {
    // Synthetic, independently specified QR retrieval triple with the same short limits.
    let bytes = hex_literal::hex!("81830101a20018ff01190100");
    for profile in [
        mdoc_core::IsoEncodingProfile::Iso2021,
        mdoc_core::IsoEncodingProfile::Edition2Draft,
    ] {
        let methods = mdoc_core::DeviceRetrievalMethods::parse::<1024>(&bytes, profile)?;
        let mut count = 0;
        for method in methods.methods()? {
            let method = method?;
            if let mdoc_core::RetrievalOptions::Nfc(options) = method.options() {
                let native = NativeNfcCapabilities::new(65535, 65536, true)?;
                assert_eq!(
                    NfcExchangePlan::from_qr(options, native)?,
                    NfcExchangePlan::from_carrier(&parse(SHORT)?, native)?
                );
                count += 1;
            }
        }
        assert_eq!(count, 1);
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
enum NfcTestError {
    #[error("synthetic NFC test failed")]
    Nfc(#[from] NfcError),
    #[error("synthetic QR retrieval model failed")]
    Reader(#[from] mdoc_core::ReaderError),
}
