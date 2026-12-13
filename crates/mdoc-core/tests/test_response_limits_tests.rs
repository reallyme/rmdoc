// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Root response count/byte limits and complete received encoding checks.

#[path = "support/create_response.rs"]
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, ReaderError, ResponseWireErrorReason,
    UnverifiedDeviceResponse, WireErrorReason,
};
use support::{TestError, document, response};

#[test]
fn exact_document_count_and_response_positions_do_not_collapse_types() -> Result<(), TestError> {
    let doc = document("deviceSignature", "doc", None, None)?;
    for count in [32_usize, 33] {
        let docs = vec![doc.as_bytes(); count];
        let input = response("1.0", 0, Some(&docs), None)?;
        let result = UnverifiedDeviceResponse::parse::<1048576>(
            input.as_bytes(),
            IsoEncodingProfile::Iso2021,
        );
        if count == 32 {
            let view = result?;
            assert_eq!(view.document_count(), 32);
            assert_eq!(
                view.document_at(31)?
                    .ok_or(TestError::MissingView)?
                    .position(),
                31
            );
        } else {
            assert_eq!(
                result.err().map(ReaderError::reason),
                Some(ErrorReason::ResponseWire(
                    ResponseWireErrorReason::TooManyDocuments
                ))
            );
        }
    }
    Ok(())
}
#[test]
fn caller_exact_byte_cap_and_root_ceiling_are_enforced() -> Result<(), TestError> {
    let input = response("1.0", 0, None, None)?;
    assert_eq!(input.as_bytes().len(), 21);
    UnverifiedDeviceResponse::parse::<21>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    assert_eq!(
        UnverifiedDeviceResponse::parse::<20>(input.as_bytes(), IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    let excessive = vec![0; 1_048_577];
    assert_eq!(
        UnverifiedDeviceResponse::parse::<2_097_152>(&excessive, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    Ok(())
}

#[test]
fn device_response_requires_the_shortest_root_map_length() -> Result<(), TestError> {
    let doc = document("deviceSignature", "doc", None, None)?;
    let input = response("1.0", 0, Some(&[doc.as_bytes()]), None)?;
    let canonical = input.as_bytes();
    let body = canonical
        .strip_prefix(&[0xa3])
        .ok_or(TestError::MissingView)?;
    let mut wide = b"\xb9\x00\x03".to_vec();
    wide.extend_from_slice(body);

    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let view = UnverifiedDeviceResponse::parse::<4096>(canonical, profile)?;
        assert_eq!(view.document_count(), 1);
        assert_eq!(
            failure(&wide, profile),
            Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
        );
    }
    Ok(())
}

#[test]
fn exact_wide_namespace_tag_obeys_profile_and_complete_consumption() -> Result<(), TestError> {
    let doc = document("deviceSignature", "doc", None, None)?;
    // The last occurrence is the actual namespace component, after the opaque
    // issuer payload bytes. Widen only its tag header, preserving its contents.
    let position = doc
        .as_bytes()
        .windows(4)
        .rposition(|w| w == b"\xd8\x18\x41\xa0")
        .ok_or(TestError::MissingView)?;
    let end = position
        .checked_add(2)
        .ok_or(ReaderError::new(ErrorReason::LengthOverflow))?;
    let mut wide = doc.as_bytes()[..position].to_vec();
    wide.extend_from_slice(b"\xd9\x00\x18");
    wide.extend_from_slice(&doc.as_bytes()[end..]);
    let input = response("1.0", 0, Some(&[&wide]), None)?;
    let view =
        UnverifiedDeviceResponse::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    assert_eq!(
        view.document_at(0)?
            .ok_or(TestError::MissingView)?
            .device_signed()
            .namespaces()
            .as_encoded(),
        b"\xd9\x00\x18\x41\xa0"
    );
    assert_eq!(
        failure(input.as_bytes(), IsoEncodingProfile::Edition2Draft),
        Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
    );
    let mut trailing = input.as_bytes().to_vec();
    trailing.push(0xf6);
    assert_eq!(
        failure(&trailing, IsoEncodingProfile::Iso2021),
        Some(ErrorReason::Wire(WireErrorReason::MalformedCbor))
    );
    let huge = b"\xa1\x69documents\x9b\xff\xff\xff\xff\xff\xff\xff\xff";
    assert_eq!(
        failure(huge, IsoEncodingProfile::Iso2021),
        Some(ErrorReason::Wire(WireErrorReason::ResourceLimit))
    );
    let future = [ValueRef::Array(&[])];
    let input = response(
        "1.0",
        0,
        None,
        Some(MapEntry::new(
            ValueRef::Text("future"),
            ValueRef::Array(&future),
        )),
    )?;
    assert!(
        UnverifiedDeviceResponse::parse::<4096>(
            input.as_bytes(),
            IsoEncodingProfile::Edition2Draft
        )
        .is_ok()
    );
    Ok(())
}
fn failure(input: &[u8], profile: IsoEncodingProfile) -> Option<ErrorReason> {
    UnverifiedDeviceResponse::parse::<1048576>(input, profile)
        .err()
        .map(ReaderError::reason)
}
