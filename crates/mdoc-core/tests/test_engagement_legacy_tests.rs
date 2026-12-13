// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Retained legacy server wire schema without URL/token or remote-flow acceptance.

#[path = "support/create_engagement.rs"]
mod support;
use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::{
    EngagementErrorReason as Reason, EngagementField as Field, IsoEncodingProfile, ReaderError,
    UnverifiedDeviceEngagement,
};
use support::{TestError, device, entry, reason};

#[test]
fn both_legacy_methods_preserve_exact_unverified_text_metadata() -> Result<(), TestError> {
    let triple = [
        ValueRef::Unsigned(1),
        ValueRef::Text("synthetic-not-a-url"),
        ValueRef::Text("synthetic-token"),
    ];
    let servers = [
        MapEntry::new(ValueRef::Text("webApi"), ValueRef::Array(&triple)),
        MapEntry::new(ValueRef::Text("oidc"), ValueRef::Array(&triple)),
    ];
    let input = device(
        "1.0",
        None,
        vec![
            entry(3, ValueRef::Map(&servers)),
            entry(4, ValueRef::Bool(false)),
        ],
        None,
    )?;
    let view =
        UnverifiedDeviceEngagement::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    assert!(
        view.legacy_server_retrieval_cbor()
            .ok_or(TestError::Missing)?
            .windows(15)
            .any(|w| w == b"synthetic-token")
    );
    assert_eq!(view.protocol_info_cbor(), Some(b"\xf4".as_slice()));
    let draft = UnverifiedDeviceEngagement::parse::<4096>(
        input.as_bytes(),
        IsoEncodingProfile::Edition2Draft,
    )?;
    assert!(draft.legacy_server_retrieval_cbor().is_none());
    assert!(draft.protocol_info_cbor().is_none());
    Ok(())
}
#[test]
fn legacy_map_is_nonempty_and_closed() -> Result<(), TestError> {
    for (value, expected) in [
        (ValueRef::Map(&[]), Reason::EmptyServerMethods),
        (
            ValueRef::Map(&[MapEntry::new(ValueRef::Text("other"), ValueRef::Null)]),
            Reason::UnexpectedServerField,
        ),
        (
            ValueRef::Map(&[entry(1, ValueRef::Null)]),
            Reason::ExpectedServerTextLabel,
        ),
    ] {
        let input = device("1.0", None, vec![entry(3, value)], None)?;
        assert_eq!(
            UnverifiedDeviceEngagement::parse::<4096>(
                input.as_bytes(),
                IsoEncodingProfile::Iso2021
            )
            .err()
            .map(ReaderError::reason),
            reason(expected)
        );
    }
    Ok(())
}
#[test]
fn legacy_triples_require_version_one_text_url_and_text_token() -> Result<(), TestError> {
    for (method, expected) in [
        (ValueRef::Null, Reason::ExpectedArray(Field::WebApi)),
        (ValueRef::Array(&[]), Reason::ServerMethodArity),
        (
            ValueRef::Array(&[
                ValueRef::Unsigned(2),
                ValueRef::Text(""),
                ValueRef::Text(""),
            ]),
            Reason::UnsupportedServerVersion,
        ),
        (
            ValueRef::Array(&[ValueRef::Unsigned(1), ValueRef::Null, ValueRef::Text("")]),
            Reason::ExpectedText(Field::IssuerUrl),
        ),
        (
            ValueRef::Array(&[ValueRef::Unsigned(1), ValueRef::Text(""), ValueRef::Null]),
            Reason::ExpectedText(Field::ServerToken),
        ),
    ] {
        let servers = [MapEntry::new(ValueRef::Text("webApi"), method)];
        let input = device("1.0", None, vec![entry(3, ValueRef::Map(&servers))], None)?;
        assert_eq!(
            UnverifiedDeviceEngagement::parse::<4096>(
                input.as_bytes(),
                IsoEncodingProfile::Iso2021
            )
            .err()
            .map(ReaderError::reason),
            reason(expected)
        );
    }
    Ok(())
}

#[test]
fn legacy_container_byte_ceiling_is_inclusive() -> Result<(), TestError> {
    // Map 1 + webApi label 7 + array 1 + version 1 + empty URL 1 + token head 3.
    const LEGACY_WITH_LONG_TOKEN_OVERHEAD: usize = 14;
    for total in [16_384_usize, 16_385] {
        let token = zeroize::Zeroizing::new(
            "t".repeat(
                total
                    .checked_sub(LEGACY_WITH_LONG_TOKEN_OVERHEAD)
                    .ok_or(TestError::Missing)?,
            ),
        );
        let triple = [
            ValueRef::Unsigned(1),
            ValueRef::Text(""),
            ValueRef::Text(&token),
        ];
        let servers = [MapEntry::new(
            ValueRef::Text("webApi"),
            ValueRef::Array(&triple),
        )];
        let input = device("1.0", None, vec![entry(3, ValueRef::Map(&servers))], None)?;
        let result = UnverifiedDeviceEngagement::parse::<131072>(
            input.as_bytes(),
            IsoEncodingProfile::Iso2021,
        );
        if total == 16_384 {
            assert_eq!(
                result?
                    .legacy_server_retrieval_cbor()
                    .ok_or(TestError::Missing)?
                    .len(),
                total
            );
        } else {
            assert_eq!(
                result.err().map(ReaderError::reason),
                Some(mdoc_core::ErrorReason::InputTooLarge)
            );
        }
    }
    Ok(())
}
