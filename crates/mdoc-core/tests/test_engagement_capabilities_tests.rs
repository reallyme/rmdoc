// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Draft version/OriginInfos/capability rules and profile-specific retrieval uniqueness.

#[path = "support/create_engagement.rs"]
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::{
    DeviceRetrievalMethods, EngagementErrorReason as Reason, EngagementField as Field, ErrorReason,
    IsoEncodingProfile, ReaderError, RetrievalErrorReason, UnverifiedDeviceEngagement,
};
use support::{TestError, device, entry, reason};

#[test]
fn empty_origins_and_known_capabilities_preserve_absence_and_false() -> Result<(), TestError> {
    let caps = [
        entry(2, ValueRef::Bool(true)),
        entry(3, ValueRef::Bool(true)),
        entry(4, ValueRef::Bool(false)),
    ];
    let input = device(
        "1.1",
        None,
        vec![
            entry(5, ValueRef::Array(&[])),
            entry(6, ValueRef::Map(&caps)),
        ],
        None,
    )?;
    let view = UnverifiedDeviceEngagement::parse::<4096>(
        input.as_bytes(),
        IsoEncodingProfile::Edition2Draft,
    )?;
    assert_eq!(view.origin_infos_cbor(), Some(b"\x80".as_slice()));
    let capabilities = view.capabilities().ok_or(TestError::Missing)?;
    assert!(capabilities.handover_session_establishment_support());
    assert!(capabilities.reader_auth_all_support());
    assert_eq!(capabilities.extended_request_support(), Some(false));
    assert_eq!(
        format!("{capabilities:?}"),
        "DraftEngagementCapabilities(REDACTED)"
    );
    let input = device(
        "1.1",
        None,
        vec![entry(5, ValueRef::Array(&[])), entry(6, ValueRef::Map(&[]))],
        None,
    )?;
    let view = UnverifiedDeviceEngagement::parse::<4096>(
        input.as_bytes(),
        IsoEncodingProfile::Edition2Draft,
    )?;
    let capabilities = view.capabilities().ok_or(TestError::Missing)?;
    assert!(!capabilities.handover_session_establishment_support());
    assert!(!capabilities.reader_auth_all_support());
    assert_eq!(capabilities.extended_request_support(), None);
    Ok(())
}
#[test]
fn capabilities_requires_origin_presence_even_when_empty() -> Result<(), TestError> {
    let input = device("1.1", None, vec![entry(6, ValueRef::Map(&[]))], None)?;
    assert_eq!(
        UnverifiedDeviceEngagement::parse::<4096>(
            input.as_bytes(),
            IsoEncodingProfile::Edition2Draft
        )
        .err()
        .map(ReaderError::reason),
        reason(Reason::CapabilitiesWithoutOrigins)
    );
    Ok(())
}
#[test]
fn true_only_flags_and_extended_boolean_are_distinct() -> Result<(), TestError> {
    for (label, value, expected) in [
        (
            2,
            ValueRef::Bool(false),
            Reason::FalseCapability(Field::HandoverSessionEstablishmentSupport),
        ),
        (
            3,
            ValueRef::Bool(false),
            Reason::FalseCapability(Field::ReaderAuthAllSupport),
        ),
        (
            4,
            ValueRef::Unsigned(1),
            Reason::ExpectedBoolean(Field::ExtendedRequestSupport),
        ),
    ] {
        let caps = [entry(label, value)];
        let input = device(
            "1.1",
            None,
            vec![
                entry(5, ValueRef::Array(&[])),
                entry(6, ValueRef::Map(&caps)),
            ],
            None,
        )?;
        assert_eq!(
            UnverifiedDeviceEngagement::parse::<4096>(
                input.as_bytes(),
                IsoEncodingProfile::Edition2Draft
            )
            .err()
            .map(ReaderError::reason),
            reason(expected)
        );
    }
    Ok(())
}
#[test]
fn full_integer_rfu_and_opaque_origin_entries_do_not_grant_capabilities() -> Result<(), TestError> {
    let caps = [
        entry(u64::MAX, ValueRef::Bool(true)),
        MapEntry::new(ValueRef::Negative(u64::MAX), ValueRef::Text("synthetic")),
    ];
    let origins = [ValueRef::Null, ValueRef::Bool(false), ValueRef::Map(&[])];
    let input = device(
        "1.1",
        None,
        vec![
            entry(5, ValueRef::Array(&origins)),
            entry(6, ValueRef::Map(&caps)),
        ],
        None,
    )?;
    let view = UnverifiedDeviceEngagement::parse::<4096>(
        input.as_bytes(),
        IsoEncodingProfile::Edition2Draft,
    )?;
    let capabilities = view.capabilities().ok_or(TestError::Missing)?;
    assert!(!capabilities.reader_auth_all_support());
    assert!(!capabilities.handover_session_establishment_support());
    assert_eq!(capabilities.extended_request_support(), None);
    assert!(capabilities.as_encoded().len() > 20);
    Ok(())
}
#[test]
fn known_minor_field_rules_do_not_reject_unknown_minor_versions() -> Result<(), TestError> {
    for (version, origins, accepted) in [
        ("1.0", false, true),
        ("1.0", true, false),
        ("1.1", false, false),
        ("1.1", true, true),
        ("1.2", false, true),
        ("1.2", true, true),
        ("1.999999999999999999999999", false, true),
    ] {
        let extras = if origins {
            vec![entry(5, ValueRef::Array(&[]))]
        } else {
            vec![]
        };
        let input = device(version, None, extras, None)?;
        let result = UnverifiedDeviceEngagement::parse::<4096>(
            input.as_bytes(),
            IsoEncodingProfile::Edition2Draft,
        );
        if accepted {
            assert_eq!(result?.version().as_str(), version);
        } else {
            assert_eq!(
                result.err().map(ReaderError::reason),
                reason(Reason::VersionFieldsMismatch)
            );
        }
    }
    Ok(())
}
#[test]
fn draft_rejects_duplicate_pairs_including_unsupported_methods() -> Result<(), TestError> {
    for methods in [
        include_bytes!("../../../fuzz/seeds/retrieval_methods/mixed-repeated").as_slice(),
        b"\x82\x83\x18\x63\x01\xf6\x83\x18\x63\x01\xf5",
    ] {
        assert!(
            DeviceRetrievalMethods::parse::<4096>(methods, IsoEncodingProfile::Iso2021).is_ok()
        );
        assert_eq!(
            DeviceRetrievalMethods::parse::<4096>(methods, IsoEncodingProfile::Edition2Draft)
                .err()
                .map(ReaderError::reason),
            Some(ErrorReason::Retrieval(
                RetrievalErrorReason::DuplicateMethod
            ))
        );
        let input = device("1.0", Some(methods), vec![], None)?;
        assert_eq!(
            UnverifiedDeviceEngagement::parse::<4096>(
                input.as_bytes(),
                IsoEncodingProfile::Edition2Draft
            )
            .err()
            .map(ReaderError::reason),
            Some(ErrorReason::Retrieval(
                RetrievalErrorReason::DuplicateMethod
            ))
        );
    }
    let methods = b"\x82\x83\x18\x63\x01\xf6\x83\x18\x63\x02\xf5";
    assert_eq!(
        DeviceRetrievalMethods::parse::<4096>(methods, IsoEncodingProfile::Edition2Draft)?
            .method_count(),
        2
    );
    Ok(())
}
#[test]
fn draft_capability_and_origin_shapes_remain_strict() -> Result<(), TestError> {
    for (field, value, expected) in [
        (5, ValueRef::Null, Reason::ExpectedArray(Field::OriginInfos)),
        (6, ValueRef::Null, Reason::ExpectedMap(Field::Capabilities)),
        (
            6,
            ValueRef::Map(&[MapEntry::new(ValueRef::Text("2"), ValueRef::Bool(true))]),
            Reason::ExpectedIntegerLabel,
        ),
    ] {
        let input = device("1.1", None, vec![entry(field, value)], None)?;
        assert_eq!(
            UnverifiedDeviceEngagement::parse::<4096>(
                input.as_bytes(),
                IsoEncodingProfile::Edition2Draft
            )
            .err()
            .map(ReaderError::reason),
            reason(expected)
        );
    }
    Ok(())
}
