// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact device-authentication payloads and actual-input/ownership boundaries.
#[path = "support/create_device_authentication.rs"]
mod support;
use codec_cbor::general::{LengthPolicy, Limits, MajorType, MapEntry, ValueRef, frame_exact};
use mdoc_core::{
    DeviceAuthenticationErrorReason as Reason, EncodedDeviceAuthentication, ErrorReason,
    IsoEncodingProfile, ProximityHandoverMethod as Method, ReaderError, Tag24Bytes,
    UnverifiedDeviceResponse, UnverifiedProximityTranscript,
    encode_proximity_device_authentication, validate_iso_value,
};
use support::{TestError, encoded, response};
const TYPE: &str = "org.iso.18013.5.1.mDL";
const EMPTY: &[u8] = b"\xd8\x18\x41\xa0";
const RAW: &[u8] = include_bytes!("../../../fuzz/seeds/session_setup/raw-qr");
static_assertions::assert_impl_all!(EncodedDeviceAuthentication<'static>:zeroize::ZeroizeOnDrop,Send,Sync);
static_assertions::assert_not_impl_any!(EncodedDeviceAuthentication<'static>:Clone,Copy,core::fmt::Display);
#[test]
fn exact_fixed_expectation_uses_raw_transcript_and_full_namespace_wrapper() -> Result<(), TestError>
{
    // Independently assembled fixed wire layout: payload 88 bytes, then tag 24/bstr.
    let mut expected = zeroize::Zeroizing::new(vec![0xd8, 0x18, 0x58, 0x58, 0x84, 0x74]);
    expected.extend_from_slice(b"DeviceAuthentication");
    expected.extend_from_slice(RAW);
    expected.push(0x75);
    expected.extend_from_slice(TYPE.as_bytes());
    expected.extend_from_slice(EMPTY);
    assert_eq!(expected.len(), 92);
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let bytes = response(TYPE, EMPTY, "deviceSignature")?;
        let root = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), profile)?;
        let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
        let transcript = UnverifiedProximityTranscript::parse::<4096>(RAW, Method::Qr, profile)?;
        let actual = encode_proximity_device_authentication::<4096>(&doc, &transcript)?;
        assert_eq!(actual.as_encoded(), expected.as_slice());
        assert!(core::ptr::eq(actual.document(), &doc));
        assert!(core::ptr::eq(actual.transcript(), &transcript));
        assert_eq!(
            format!("{actual:?}"),
            "EncodedDeviceAuthentication(REDACTED)"
        );
    }
    Ok(())
}
#[test]
fn all_acquisition_methods_and_both_auth_choices_preserve_actual_components()
-> Result<(), TestError> {
    let inner = encoded(&ValueRef::Map(&[MapEntry::new(
        ValueRef::Text("org.example.n"),
        ValueRef::Map(&[MapEntry::new(
            ValueRef::Text("value"),
            ValueRef::Bool(false),
        )]),
    )]))?;
    let payload = ValueRef::Bytes(inner.as_bytes());
    let namespaces = encoded(&ValueRef::Tag(24, &payload))?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        for (method, raw) in [
            (Method::Qr, RAW),
            (
                Method::NfcStatic,
                include_bytes!("../../../fuzz/seeds/session_setup/raw-static").as_slice(),
            ),
            (
                Method::NfcNegotiated,
                include_bytes!("../../../fuzz/seeds/session_setup/raw-negotiated").as_slice(),
            ),
        ] {
            for mechanism in ["deviceSignature", "deviceMac"] {
                let bytes = response("org.example.é", namespaces.as_bytes(), mechanism)?;
                let root = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), profile)?;
                let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
                let transcript =
                    UnverifiedProximityTranscript::parse::<4096>(raw, method, profile)?;
                let output = encode_proximity_device_authentication::<4096>(&doc, &transcript)?;
                let wrapper = Tag24Bytes::parse::<4096>(output.as_encoded())?;
                wrapper.require_preferred_headers()?;
                let array = validate_iso_value::<4096>(wrapper.as_payload(), profile)?;
                assert_eq!(array.frame().header().major_type(), MajorType::Array);
                let fields = array.children()?.collect::<Result<Vec<_>, _>>()?;
                assert_eq!(fields.len(), 4);
                assert_eq!(
                    fields
                        .first()
                        .ok_or(TestError::Missing)?
                        .frame()
                        .as_text()?,
                    "DeviceAuthentication"
                );
                assert_eq!(
                    fields
                        .get(1)
                        .ok_or(TestError::Missing)?
                        .frame()
                        .received_bytes(),
                    raw
                );
                assert_eq!(
                    fields.get(2).ok_or(TestError::Missing)?.frame().as_text()?,
                    "org.example.é"
                );
                assert_eq!(
                    fields
                        .get(3)
                        .ok_or(TestError::Missing)?
                        .frame()
                        .received_bytes(),
                    namespaces.as_bytes()
                );
            }
        }
    }
    Ok(())
}
#[test]
fn mismatched_profiles_and_output_limits_have_precise_typed_reasons() -> Result<(), TestError> {
    let bytes = response(TYPE, EMPTY, "deviceSignature")?;
    let root =
        UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
    let draft = UnverifiedProximityTranscript::parse::<4096>(
        RAW,
        Method::Qr,
        IsoEncodingProfile::Edition2Draft,
    )?;
    assert_eq!(
        encode_proximity_device_authentication::<4096>(&doc, &draft)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::DeviceAuthentication(Reason::ProfileMismatch))
    );
    let transcript =
        UnverifiedProximityTranscript::parse::<4096>(RAW, Method::Qr, IsoEncodingProfile::Iso2021)?;
    for result in [
        encode_proximity_device_authentication::<0>(&doc, &transcript),
        encode_proximity_device_authentication::<1>(&doc, &transcript),
        encode_proximity_device_authentication::<91>(&doc, &transcript),
    ] {
        assert_eq!(
            result.err().map(ReaderError::reason),
            Some(ErrorReason::DeviceAuthentication(Reason::OutputTooLarge))
        );
    }
    assert_eq!(
        encode_proximity_device_authentication::<92>(&doc, &transcript)?
            .as_encoded()
            .len(),
        92
    );
    assert_eq!(
        encode_proximity_device_authentication::<93>(&doc, &transcript)?
            .as_encoded()
            .len(),
        92
    );
    Ok(())
}
#[test]
fn wider_received_namespace_tag_is_preserved_for_2021_and_rejected_by_draft()
-> Result<(), TestError> {
    let wide = b"\xd9\x00\x18\x41\xa0";
    let bytes = response(TYPE, wide, "deviceMac")?;
    let root =
        UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
    let transcript =
        UnverifiedProximityTranscript::parse::<4096>(RAW, Method::Qr, IsoEncodingProfile::Iso2021)?;
    let output = encode_proximity_device_authentication::<4096>(&doc, &transcript)?;
    let payload = Tag24Bytes::parse::<4096>(output.as_encoded())?;
    let array = frame_exact(
        payload.as_payload(),
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )?;
    let item = validate_iso_value::<4096>(array.received_bytes(), IsoEncodingProfile::Iso2021)?;
    let last = item.children()?.last().ok_or(TestError::Missing)??;
    assert_eq!(last.frame().received_bytes(), wide);
    assert_eq!(
        UnverifiedDeviceResponse::parse::<4096>(
            bytes.as_bytes(),
            IsoEncodingProfile::Edition2Draft
        )
        .err()
        .map(ReaderError::reason),
        Some(ErrorReason::Wire(mdoc_core::WireErrorReason::EncodingRule))
    );
    Ok(())
}
#[test]
fn wider_received_reader_key_tag_remains_inside_exact_raw_transcript() -> Result<(), TestError> {
    // Fixed 40-byte synthetic transcript: reader-key tag occupies bytes 33..35.
    const READER_TAG_START: usize = 33;
    const READER_TAG_END: usize = 35;
    let mut wide = zeroize::Zeroizing::new(Vec::new());
    wide.extend_from_slice(RAW.get(..READER_TAG_START).ok_or(TestError::Missing)?);
    wide.extend_from_slice(b"\xd9\x00\x18");
    wide.extend_from_slice(RAW.get(READER_TAG_END..).ok_or(TestError::Missing)?);
    let bytes = response(TYPE, EMPTY, "deviceSignature")?;
    let root =
        UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
    let transcript = UnverifiedProximityTranscript::parse::<4096>(
        &wide,
        Method::Qr,
        IsoEncodingProfile::Iso2021,
    )?;
    let output = encode_proximity_device_authentication::<4096>(&doc, &transcript)?;
    let wrapper = Tag24Bytes::parse::<4096>(output.as_encoded())?;
    let array = validate_iso_value::<4096>(wrapper.as_payload(), IsoEncodingProfile::Iso2021)?;
    assert_eq!(
        array
            .children()?
            .nth(1)
            .ok_or(TestError::Missing)??
            .frame()
            .received_bytes(),
        wide.as_slice()
    );
    assert_eq!(
        UnverifiedProximityTranscript::parse::<4096>(
            &wide,
            Method::Qr,
            IsoEncodingProfile::Edition2Draft
        )
        .err()
        .map(ReaderError::reason),
        Some(ErrorReason::Wire(mdoc_core::WireErrorReason::EncodingRule))
    );
    Ok(())
}
#[test]
fn document_text_and_response_position_stay_distinct_without_unicode_normalization()
-> Result<(), TestError> {
    let transcript =
        UnverifiedProximityTranscript::parse::<4096>(RAW, Method::Qr, IsoEncodingProfile::Iso2021)?;
    let first_bytes = response("org.example.é", EMPTY, "deviceSignature")?;
    let second_bytes = response("org.example.e\u{301}", EMPTY, "deviceSignature")?;
    let first = UnverifiedDeviceResponse::parse::<4096>(
        first_bytes.as_bytes(),
        IsoEncodingProfile::Iso2021,
    )?;
    let second = UnverifiedDeviceResponse::parse::<4096>(
        second_bytes.as_bytes(),
        IsoEncodingProfile::Iso2021,
    )?;
    let first_doc = first.document_at(0)?.ok_or(TestError::Missing)?;
    let second_doc = second.document_at(0)?.ok_or(TestError::Missing)?;
    let one = encode_proximity_device_authentication::<4096>(&first_doc, &transcript)?;
    let two = encode_proximity_device_authentication::<4096>(&second_doc, &transcript)?;
    assert_ne!(one.as_encoded(), two.as_encoded());
    assert!(core::ptr::eq(one.document(), &first_doc));
    assert!(core::ptr::eq(two.document(), &second_doc));
    Ok(())
}
#[test]
fn received_namespace_member_order_and_explicit_false_are_not_reencoded() -> Result<(), TestError> {
    let elements = [
        MapEntry::new(ValueRef::Text("z"), ValueRef::Bool(false)),
        MapEntry::new(ValueRef::Text("a"), ValueRef::Unsigned(0)),
    ];
    let namespace = [MapEntry::new(
        ValueRef::Text("org.example.n"),
        ValueRef::Map(&elements),
    )];
    let payload = encoded(&ValueRef::Map(&namespace))?;
    let bytes = ValueRef::Bytes(payload.as_bytes());
    let namespaces = encoded(&ValueRef::Tag(24, &bytes))?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let bytes = response(TYPE, namespaces.as_bytes(), "deviceSignature")?;
        let root = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), profile)?;
        let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
        let transcript = UnverifiedProximityTranscript::parse::<4096>(RAW, Method::Qr, profile)?;
        let output = encode_proximity_device_authentication::<4096>(&doc, &transcript)?;
        let wrapper = Tag24Bytes::parse::<4096>(output.as_encoded())?;
        let array = validate_iso_value::<4096>(wrapper.as_payload(), profile)?;
        let received = array.children()?.nth(3).ok_or(TestError::Missing)??;
        assert_eq!(received.frame().received_bytes(), namespaces.as_bytes());
    }
    Ok(())
}
