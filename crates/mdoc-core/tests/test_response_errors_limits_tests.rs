// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Explicit local collection work/byte budgets precede report exposure.

#[path = "support/create_response_errors.rs"]
mod support;
use codec_cbor::general::{EncodedCbor, MapEntry, ValueRef};
use mdoc_core::{
    DocumentErrors, ElementErrors, ErrorReason, IsoEncodingProfile, ReaderError,
    ResponseErrorReason, WireErrorReason,
};
use support::{TestError, encoded};

fn elements(counts: &[usize]) -> Result<EncodedCbor, TestError> {
    let names: Vec<_> = (0..counts.len()).map(|i| format!("n{i}")).collect();
    let ids: Vec<Vec<_>> = counts
        .iter()
        .map(|n| (0..*n).map(|i| format!("e{i}")).collect())
        .collect();
    let maps: Vec<Vec<_>> = ids
        .iter()
        .map(|ids| {
            ids.iter()
                .map(|id| MapEntry::new(ValueRef::Text(id), ValueRef::Unsigned(0)))
                .collect()
        })
        .collect();
    let fields: Vec<_> = names
        .iter()
        .zip(&maps)
        .map(|(name, map)| MapEntry::new(ValueRef::Text(name), ValueRef::Map(map)))
        .collect();
    encoded(&ValueRef::Map(&fields))
}
#[test]
fn document_array_budget_charges_repeated_document_types() -> Result<(), TestError> {
    let report = [MapEntry::new(ValueRef::Text("doc"), ValueRef::Unsigned(0))];
    for count in [32_usize, 33] {
        let entries: Vec<_> = (0..count).map(|_| ValueRef::Map(&report)).collect();
        let input = encoded(&ValueRef::Array(&entries))?;
        let result = DocumentErrors::parse::<65536>(input.as_bytes(), IsoEncodingProfile::Iso2021);
        if count == 32 {
            assert_eq!(result?.entry_count(), 32);
        } else {
            assert_eq!(
                result.err().map(ReaderError::reason),
                Some(ErrorReason::ResponseErrors(
                    ResponseErrorReason::TooManyDocumentErrors
                ))
            );
        }
    }
    Ok(())
}
#[test]
fn namespace_per_namespace_and_aggregate_budgets_are_independent() -> Result<(), TestError> {
    for (counts, reason) in [
        (vec![1; 32], None),
        (vec![1; 33], Some(ResponseErrorReason::TooManyNamespaces)),
        (vec![64], None),
        (vec![65], Some(ResponseErrorReason::TooManyElements)),
        (vec![64; 4], None),
        (
            vec![64, 64, 64, 64, 1],
            Some(ResponseErrorReason::TooManyTotalElements),
        ),
    ] {
        let input = elements(&counts)?;
        let result = ElementErrors::parse::<65536>(input.as_bytes(), IsoEncodingProfile::Iso2021);
        assert_eq!(
            result.err().map(ReaderError::reason),
            reason.map(ErrorReason::ResponseErrors)
        );
    }
    Ok(())
}
#[test]
fn exact_caller_byte_caps_and_collection_ceiling_are_enforced() -> Result<(), TestError> {
    DocumentErrors::parse::<5>(b"\x81\xa1\x61d\x00", IsoEncodingProfile::Iso2021)?;
    ElementErrors::parse::<7>(b"\xa1\x61n\xa1\x61x\x00", IsoEncodingProfile::Iso2021)?;
    assert_eq!(
        DocumentErrors::parse::<4>(b"\x81\xa1\x61d\x00", IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    assert_eq!(
        ElementErrors::parse::<6>(b"\xa1\x61n\xa1\x61x\x00", IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    let excessive = vec![0; 65537];
    assert_eq!(
        DocumentErrors::parse::<131072>(&excessive, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    assert_eq!(
        ElementErrors::parse::<131072>(&excessive, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    Ok(())
}
#[test]
fn huge_declared_containers_and_deep_wrong_typed_codes_reject_safely() {
    assert_eq!(
        DocumentErrors::parse::<65536>(
            b"\x9b\xff\xff\xff\xff\xff\xff\xff\xff",
            IsoEncodingProfile::Iso2021
        )
        .err()
        .map(ReaderError::reason),
        Some(ErrorReason::Wire(WireErrorReason::ResourceLimit))
    );
    let mut deep = b"\x81\xa1\x61d".to_vec();
    deep.extend_from_slice(&[0x81; 17]);
    deep.push(0);
    assert_eq!(
        DocumentErrors::parse::<65536>(&deep, IsoEncodingProfile::Iso2021)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::Wire(WireErrorReason::ResourceLimit))
    );
}

#[test]
fn document_namespace_and_element_identifier_limits_cover_exact_and_one_over()
-> Result<(), TestError> {
    for length in [255_usize, 256] {
        let text = "d".repeat(length);
        let document = [MapEntry::new(ValueRef::Text(&text), ValueRef::Unsigned(0))];
        let items = [ValueRef::Map(&document)];
        let input = encoded(&ValueRef::Array(&items))?;
        let reason = if length == 255 {
            None
        } else {
            Some(ErrorReason::IdentifierTooLong)
        };
        assert_eq!(
            DocumentErrors::parse::<65536>(input.as_bytes(), IsoEncodingProfile::Iso2021)
                .err()
                .map(ReaderError::reason),
            reason
        );
        for (name, id) in [(&text[..], "x"), ("n", &text[..])] {
            let entries = [MapEntry::new(ValueRef::Text(id), ValueRef::Unsigned(0))];
            let input = encoded(&ValueRef::Map(&[MapEntry::new(
                ValueRef::Text(name),
                ValueRef::Map(&entries),
            )]))?;
            assert_eq!(
                ElementErrors::parse::<65536>(input.as_bytes(), IsoEncodingProfile::Iso2021)
                    .err()
                    .map(ReaderError::reason),
                reason
            );
        }
    }
    Ok(())
}
