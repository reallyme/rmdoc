// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact shared-format handoff, unsupported representations and ownership.

#[path = "support/create_ssi_input.rs"]
mod support;
use codec_cbor::general::{LengthPolicy, Limits, MapEntry, ValueRef, frame_exact};
use mdoc_core::{IsoEncodingProfile, UnverifiedDeviceResponse};
use mdoc_verifier::{
    SsiInputErrorReason as Reason, SsiIssuerInput, VerificationErrorReason,
    prepare_ssi_issuer_input,
};
use static_assertions::{assert_impl_all, assert_not_impl_any, const_assert};
use support::{AUTH, TestError, encoded, issuer, item, response};
assert_impl_all!(SsiIssuerInput<'static>:zeroize::ZeroizeOnDrop,Send,Sync);
assert_not_impl_any!(SsiIssuerInput<'static>:Clone,Copy,core::fmt::Display);
const_assert!(mdoc_core::MAX_ISSUER_NAMESPACES <= ssi_mdoc::MAX_MDOC_NAMESPACES);
const_assert!(
    mdoc_core::MAX_ISSUER_ITEMS_PER_NAMESPACE <= ssi_mdoc::MAX_MDOC_ELEMENTS_PER_NAMESPACE
);
#[test]
fn absent_namespaces_and_original_parent_are_preserved() -> Result<(), TestError> {
    let issuer = issuer(None, AUTH)?;
    let bytes = response("org.example.mdoc", issuer.as_bytes())?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let root = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), profile)?;
        let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
        let prepared = prepare_ssi_issuer_input(&doc)?;
        assert!(core::ptr::eq(prepared.document(), &doc));
        assert!(core::ptr::eq(prepared.document().response(), &root));
        assert_eq!(prepared.ssi_document().doc_type, "org.example.mdoc");
        assert!(prepared.ssi_document().issuer_signed.name_spaces.is_none());
        assert_eq!(prepared.ssi_document().issuer_signed.issuer_auth, AUTH);
        assert_eq!(format!("{prepared:?}"), "SsiIssuerInput(REDACTED)");
    }
    Ok(())
}
#[test]
fn qualified_namespace_mapping_keeps_item_order_and_exact_payloads() -> Result<(), TestError> {
    let a = item(9, "first")?;
    let b = item(3, "second")?;
    let fa = frame_exact(a.as_bytes(), Limits::default(), LengthPolicy::DefiniteOnly)?;
    let fb = frame_exact(b.as_bytes(), Limits::default(), LengthPolicy::DefiniteOnly)?;
    let ns = encoded(&ValueRef::Map(&[
        MapEntry::new(
            ValueRef::Text("z"),
            ValueRef::Array(&[ValueRef::Received(&fa), ValueRef::Received(&fb)]),
        ),
        MapEntry::new(
            ValueRef::Text("a"),
            ValueRef::Array(&[ValueRef::Received(&fa)]),
        ),
    ]))?;
    let issuer = issuer(Some(ns.as_bytes()), AUTH)?;
    let bytes = response("org.example.mdoc", issuer.as_bytes())?;
    let root =
        UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
    let prepared = prepare_ssi_issuer_input(&doc)?;
    let model = prepared
        .ssi_document()
        .issuer_signed
        .name_spaces
        .as_ref()
        .ok_or(TestError::Missing)?;
    let originals = doc.issuer_signed().namespaces().ok_or(TestError::Missing)?;
    for ns in originals.namespaces()? {
        let ns = ns?;
        let mapped = model.get(ns.name().as_str()).ok_or(TestError::Missing)?;
        assert_eq!(mapped.len(), ns.item_count());
        for (index, item) in ns.items()?.enumerate() {
            let item = item?;
            assert_eq!(
                mapped.get(index).ok_or(TestError::Missing)?.bstr,
                item.as_payload()
            );
        }
    }
    Ok(())
}
#[test]
fn reader_namespace_and_aggregate_item_caps_fit_the_shared_decoder() -> Result<(), TestError> {
    // These are the reader's deployment limits, not ISO document limits. Test
    // the actual shared decoder at both corners before any dependency update.
    for (namespace_count, item_count) in [(32, 1), (4, 64)] {
        let items = (0..item_count)
            .map(|id| item(id, &format!("element{id}")))
            .collect::<Result<Vec<_>, _>>()?;
        let frames = items
            .iter()
            .map(|item| {
                frame_exact(
                    item.as_bytes(),
                    Limits::default(),
                    LengthPolicy::DefiniteOnly,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let values = frames.iter().map(ValueRef::Received).collect::<Vec<_>>();
        let names = (0..namespace_count)
            .map(|n| format!("namespace{n}"))
            .collect::<Vec<_>>();
        let entries = names
            .iter()
            .map(|name| MapEntry::new(ValueRef::Text(name), ValueRef::Array(&values)))
            .collect::<Vec<_>>();
        let namespaces = encoded(&ValueRef::Map(&entries))?;
        let issuer = issuer(Some(namespaces.as_bytes()), AUTH)?;
        let bytes = response("org.example.mdoc", issuer.as_bytes())?;
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            let root = UnverifiedDeviceResponse::parse::<65536>(bytes.as_bytes(), profile)?;
            let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
            let prepared = prepare_ssi_issuer_input(&doc)?;
            let shared = prepared
                .ssi_document()
                .issuer_signed
                .name_spaces
                .as_ref()
                .ok_or(TestError::Missing)?;
            assert_eq!(shared.len(), namespace_count);
            for items in shared.values() {
                assert_eq!(
                    items.len(),
                    usize::try_from(item_count).map_err(|_| TestError::Missing)?
                );
            }
        }
    }
    Ok(())
}
#[test]
fn valid_2021_wide_item_wrapper_retains_exact_received_bytes() -> Result<(), TestError> {
    let item = item(0, "first")?;
    let mut wide = zeroize::Zeroizing::new(vec![0xd9, 0, 24]);
    wide.extend_from_slice(item.as_bytes().get(2..).ok_or(TestError::Missing)?);
    let frame = frame_exact(&wide, Limits::default(), LengthPolicy::DefiniteOnly)?;
    let ns = encoded(&ValueRef::Map(&[MapEntry::new(
        ValueRef::Text("n"),
        ValueRef::Array(&[ValueRef::Received(&frame)]),
    )]))?;
    let issuer = issuer(Some(ns.as_bytes()), AUTH)?;
    let bytes = response("org.example.mdoc", issuer.as_bytes())?;
    let root =
        UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
    let input = prepare_ssi_issuer_input(&doc)?;
    let mapped = input
        .ssi_document()
        .issuer_signed
        .name_spaces
        .as_ref()
        .and_then(|names| names.get("n"))
        .and_then(|items| items.first())
        .ok_or(TestError::Missing)?;
    assert_eq!(mapped.received_cbor(), Some(wide.as_slice()));
    Ok(())
}
#[test]
fn received_issuer_auth_retains_nonpreferred_header_values_without_normalizing()
-> Result<(), TestError> {
    let auth = b"\x84\x40\xa1\x18\x2a\xfa\x3f\xc0\x00\x00\x40\x40";
    let issuer = issuer(None, auth)?;
    let bytes = response("org.example.mdoc", issuer.as_bytes())?;
    let root =
        UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
    assert_eq!(doc.issuer_signed().unverified_issuer_auth_cbor(), auth);
    let input = prepare_ssi_issuer_input(&doc)?;
    assert_eq!(
        input.ssi_document().issuer_signed.issuer_auth.as_slice(),
        auth
    );
    Ok(())
}
#[test]
fn shared_decoder_failures_use_a_fixed_reason_without_data() -> Result<(), TestError> {
    let issuer = issuer(None, b"\x80")?;
    let bytes = response("org.example.mdoc", issuer.as_bytes())?;
    let root =
        UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
    let error = prepare_ssi_issuer_input(&doc)
        .err()
        .ok_or(TestError::Missing)?;
    assert_eq!(
        error.reason(),
        VerificationErrorReason::SsiInput(Reason::SharedDecodeRejected)
    );
    assert!(!error.to_string().contains("org.example"));
    Ok(())
}
