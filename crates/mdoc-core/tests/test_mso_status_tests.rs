// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent draft status-reference wire, ownership and invalid-input checks.

#[path = "support/create_mso.rs"]
mod support;
use codec_cbor::general::{Limits, MapEntry, Profile, ValueRef, encode};
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, MsoErrorReason as Reason, MsoField, ReaderError,
    SensitiveBytes, UnverifiedIdentifierListReference, UnverifiedMso, UnverifiedMsoStatus,
    UnverifiedStatusListReference, WireErrorReason,
};
use static_assertions::{assert_impl_all, assert_not_impl_any};
use support::TestError;

impl From<Reason> for TestError {
    fn from(reason: Reason) -> Self {
        Self::Reader(reason.into())
    }
}

assert_impl_all!(UnverifiedMsoStatus<'static>: zeroize::ZeroizeOnDrop, Send, Sync);
assert_not_impl_any!(UnverifiedMsoStatus<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(UnverifiedIdentifierListReference<'static>: Clone, Copy, core::fmt::Display);
assert_not_impl_any!(UnverifiedStatusListReference<'static>: Clone, Copy, core::fmt::Display);

fn field<'a>(name: &'a str, value: ValueRef<'a>) -> MapEntry<'a> {
    MapEntry::new(ValueRef::Text(name), value)
}
fn failure(input: &[u8]) -> Option<ErrorReason> {
    UnverifiedMsoStatus::parse::<4096>(input)
        .err()
        .map(ReaderError::reason)
}
fn reason(value: Reason) -> Option<ErrorReason> {
    Some(ErrorReason::Mso(value))
}

#[test]
fn fixed_identifier_vector_preserves_all_original_spans() -> Result<(), TestError> {
    // Constructed directly from DIS 12.3.6.4's field types, with synthetic data.
    let input = SensitiveBytes::<128>::copy_from_slice(
        b"\xa1\x6fidentifier_list\xa3\x62id\x42\x00\xff\x63uri\x6aurn:test:x\x6bcertificate\x42\x30\x00")?;
    let view = UnverifiedMsoStatus::parse::<128>(input.as_slice())?;
    let reference = view
        .identifier_list()
        .ok_or(Reason::MissingField(MsoField::IdentifierList))?;
    assert_eq!(reference.identifier(), b"\x00\xff");
    assert_eq!(reference.unvalidated_uri(), "urn:test:x");
    assert_eq!(
        reference.unverified_certificate(),
        Some(b"\x30\x00".as_slice())
    );
    assert!(view.status_list().is_none());
    for span in [
        view.as_encoded(),
        reference.as_encoded(),
        reference.identifier(),
        reference.unvalidated_uri().as_bytes(),
        reference
            .unverified_certificate()
            .ok_or(Reason::MissingField(MsoField::StatusCertificate))?,
    ] {
        assert!(
            input
                .as_slice()
                .windows(span.len())
                .any(|w| core::ptr::eq(w, span))
        );
    }
    assert_eq!(format!("{view:?}"), "UnverifiedMsoStatus(REDACTED)");
    assert_eq!(
        format!("{reference:?}"),
        "UnverifiedIdentifierListReference(REDACTED)"
    );
    Ok(())
}

#[test]
fn both_reference_kinds_and_full_unsigned_index_are_independent() -> Result<(), TestError> {
    for index in [0, 1, u64::from(u32::MAX), u64::MAX] {
        let identifier = [
            field("id", ValueRef::Bytes(&[])),
            field("uri", ValueRef::Text("urn:i")),
        ];
        let future = [ValueRef::Null];
        let indexed = [
            field("idx", ValueRef::Unsigned(index)),
            field("uri", ValueRef::Text("urn:s")),
            field("future", ValueRef::Array(&future)),
        ];
        let map = [
            field("identifier_list", ValueRef::Map(&identifier)),
            field("status_list", ValueRef::Map(&indexed)),
            field("future", ValueRef::Bool(false)),
        ];
        let input = encode(
            &ValueRef::Map(&map),
            Profile::preferred(),
            Limits::default(),
        )?;
        let view = UnverifiedMsoStatus::parse::<4096>(input.as_bytes())?;
        let id = view
            .identifier_list()
            .ok_or(Reason::MissingField(MsoField::IdentifierList))?;
        let status = view
            .status_list()
            .ok_or(Reason::MissingField(MsoField::StatusList))?;
        assert!(id.identifier().is_empty());
        assert_eq!(id.unvalidated_uri(), "urn:i");
        assert_eq!(status.index(), index);
        assert_eq!(status.unvalidated_uri(), "urn:s");
        assert!(status.unverified_certificate().is_none());
        assert_eq!(
            format!("{status:?}"),
            "UnverifiedStatusListReference(REDACTED)"
        );
    }
    Ok(())
}

#[test]
fn known_status_references_are_validated_inside_the_actual_mso() -> Result<(), TestError> {
    let indexed = [
        field("idx", ValueRef::Unsigned(27)),
        field("uri", ValueRef::Text("urn:test:status")),
    ];
    let status = [field("status_list", ValueRef::Map(&indexed))];
    let input = support::mso(
        "1.81",
        "SHA-256",
        &[1; 32],
        "doc",
        None,
        Some(field("status", ValueRef::Map(&status))),
    )?;
    let view = UnverifiedMso::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Edition2Draft)?;
    let status = view
        .unverified_status()
        .ok_or(Reason::MissingField(MsoField::Status))?;
    assert_eq!(
        status
            .status_list()
            .ok_or(Reason::MissingField(MsoField::StatusList))?
            .index(),
        27
    );
    assert_eq!(view.unverified_status_cbor(), Some(status.as_encoded()));
    let invalid = [field("status_list", ValueRef::Map(&[]))];
    let input = support::mso(
        "1.0",
        "SHA-256",
        &[1; 32],
        "doc",
        None,
        Some(field("status", ValueRef::Map(&invalid))),
    )?;
    assert_eq!(
        UnverifiedMso::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Edition2Draft)
            .err()
            .map(ReaderError::reason),
        reason(Reason::MissingField(MsoField::StatusUri))
    );
    assert_eq!(
        UnverifiedMso::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        reason(Reason::UnexpectedField(MsoField::MobileSecurityObject))
    );
    Ok(())
}

#[test]
fn empty_future_only_and_opaque_certificate_bytes_never_claim_good_status() -> Result<(), TestError>
{
    for input in [b"\xa0".as_slice(), b"\xa1\x66future\xf6".as_slice()] {
        let view = UnverifiedMsoStatus::parse::<128>(input)?;
        assert!(view.identifier_list().is_none());
        assert!(view.status_list().is_none());
        assert_eq!(view.as_encoded(), input);
    }
    // Wire parsing does not turn malformed URI text or certificate bytes into
    // a usable endpoint, valid certificate, trust anchor or revocation result.
    let reference = [
        field("id", ValueRef::Bytes(&[])),
        field("uri", ValueRef::Text("")),
        field("certificate", ValueRef::Bytes(&[])),
    ];
    let input = encode(
        &ValueRef::Map(&[field("identifier_list", ValueRef::Map(&reference))]),
        Profile::preferred(),
        Limits::default(),
    )?;
    let view = UnverifiedMsoStatus::parse::<4096>(input.as_bytes())?;
    let reference = view
        .identifier_list()
        .ok_or(Reason::MissingField(MsoField::IdentifierList))?;
    assert_eq!(reference.unvalidated_uri(), "");
    assert_eq!(reference.unverified_certificate(), Some(b"".as_slice()));
    Ok(())
}

#[test]
fn required_and_known_wrong_type_fields_have_fixed_reasons() -> Result<(), TestError> {
    for (name, position, position_field, wrong_reason) in [
        (
            "identifier_list",
            "id",
            MsoField::StatusIdentifier,
            Reason::ExpectedBytes(MsoField::StatusIdentifier),
        ),
        (
            "status_list",
            "idx",
            MsoField::StatusIndex,
            Reason::ExpectedUnsigned(MsoField::StatusIndex),
        ),
    ] {
        let good = || {
            if position == "id" {
                ValueRef::Bytes(&[5])
            } else {
                ValueRef::Unsigned(3)
            }
        };
        for (fields, expected) in [
            (
                vec![field("uri", ValueRef::Text("urn:x"))],
                Reason::MissingField(position_field),
            ),
            (
                vec![field(position, good())],
                Reason::MissingField(MsoField::StatusUri),
            ),
            (
                vec![
                    field(position, ValueRef::Null),
                    field("uri", ValueRef::Text("urn:x")),
                ],
                wrong_reason,
            ),
            (
                vec![field(position, good()), field("uri", ValueRef::Null)],
                Reason::ExpectedText(MsoField::StatusUri),
            ),
            (
                vec![
                    field(position, good()),
                    field("uri", ValueRef::Text("urn:x")),
                    field("certificate", ValueRef::Null),
                ],
                Reason::ExpectedBytes(MsoField::StatusCertificate),
            ),
        ] {
            let input = encode(
                &ValueRef::Map(&[field(name, ValueRef::Map(&fields))]),
                Profile::preferred(),
                Limits::default(),
            )?;
            assert_eq!(failure(input.as_bytes()), reason(expected));
        }
        let input = encode(
            &ValueRef::Map(&[field(name, ValueRef::Null)]),
            Profile::preferred(),
            Limits::default(),
        )?;
        let expected = if name == "identifier_list" {
            MsoField::IdentifierList
        } else {
            MsoField::StatusList
        };
        assert_eq!(
            failure(input.as_bytes()),
            reason(Reason::ExpectedMap(expected))
        );
    }
    Ok(())
}

#[test]
fn duplicate_trailing_wrong_labels_and_nonpreferred_input_are_rejected() {
    for input in [
        b"\xa2\x6fidentifier_list\xa0\x6fidentifier_list\xa0".as_slice(),
        b"\xa1\x6fidentifier_list\xa2\x62id\x40\x62id\x40".as_slice(),
    ] {
        assert_eq!(
            failure(input),
            Some(ErrorReason::Wire(WireErrorReason::DuplicateKey))
        );
    }
    for input in [b"\xa0\x00".as_slice(), b"\xa1\x6bstatus_list".as_slice()] {
        assert_eq!(
            failure(input),
            Some(ErrorReason::Wire(WireErrorReason::MalformedCbor))
        );
    }
    for input in [
        b"\xb8\x00".as_slice(),
        b"\xa1\x66future\xfa\x3f\xc0\x00\x00".as_slice(),
    ] {
        assert_eq!(
            failure(input),
            Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
        );
    }
    for input in [
        b"\xa1\x00\xf6".as_slice(),
        b"\xa1\x6fidentifier_list\xa1\x00\xf6".as_slice(),
    ] {
        assert_eq!(failure(input), reason(Reason::ExpectedTextKey));
    }
    assert_eq!(
        failure(b"\xf6"),
        reason(Reason::ExpectedMap(MsoField::Status))
    );
}

#[test]
fn explicit_input_limits_and_every_truncation_are_enforced() -> Result<(), TestError> {
    let input = b"\xa1\x6bstatus_list\xa2\x63idx\x00\x63uri\x65urn:x";
    assert!(UnverifiedMsoStatus::parse::<35>(input).is_ok());
    assert_eq!(
        UnverifiedMsoStatus::parse::<1>(input)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    for length in 0..input.len() {
        assert!(failure(&input[..length]).is_some());
    }
    Ok(())
}
