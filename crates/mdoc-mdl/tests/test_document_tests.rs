// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Actual document/source association and selectively undisclosed attributes.
mod support;
use codec_cbor::general::ValueRef;
use mdoc_core::{IsoEncodingProfile as Profile, UnverifiedDeviceResponse};
use mdoc_mdl::{
    ISO_MDL_NAMESPACE, MDL_DOCUMENT_TYPE, MdlDocument, MdlError, MdlErrorReason as Reason,
    SignedAttributeSource,
};
use support::{Source, TestError, response};
#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("synthetic fixture failed")]
    Fixture(#[from] TestError),
    #[error("reader input failed")]
    Reader(#[from] mdoc_core::ReaderError),
    #[error("mDL interpretation failed")]
    Mdl(#[from] MdlError),
}
#[test]
fn actual_parent_and_issuer_carrier_are_retained_without_requiring_disclosure() -> Result<(), Error>
{
    let bytes = response(
        MDL_DOCUMENT_TYPE,
        ISO_MDL_NAMESPACE,
        "age_over_18",
        &ValueRef::Bool(true),
        Source::Issuer,
    )?;
    for profile in [Profile::Iso2021, Profile::Edition2Draft] {
        let root = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), profile)?;
        let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
        let mdl = MdlDocument::parse(&doc)?;
        assert!(core::ptr::eq(mdl.document(), &doc));
        let attribute = mdl.find_iso("age_over_18")?.ok_or(TestError::Missing)?;
        assert!(core::ptr::eq(attribute.document(), &mdl));
        assert_eq!(attribute.source(), SignedAttributeSource::Issuer);
        assert_eq!(attribute.attribute().identifier(), "age_over_18");
        assert!(mdl.find_iso("family_name")?.is_none());
    }
    Ok(())
}
#[test]
fn draft_device_carrier_is_distinct_from_the_2021_issuer_requirement() -> Result<(), Error> {
    let bytes = response(
        MDL_DOCUMENT_TYPE,
        ISO_MDL_NAMESPACE,
        "age_over_18",
        &ValueRef::Bool(false),
        Source::Device,
    )?;
    let root = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Profile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
    assert_eq!(
        MdlDocument::parse(&doc).err().map(MdlError::reason),
        Some(Reason::DisallowedSignedSource)
    );
    let root = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Profile::Edition2Draft)?;
    let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
    let mdl = MdlDocument::parse(&doc)?;
    let field = mdl.find_iso("age_over_18")?.ok_or(TestError::Missing)?;
    assert_eq!(field.source(), SignedAttributeSource::Device);
    Ok(())
}
#[test]
fn namespaced_lookups_and_exact_document_type_cannot_be_spoofed() -> Result<(), Error> {
    let bytes = response(
        MDL_DOCUMENT_TYPE,
        "org.example",
        "family_name",
        &ValueRef::Text("synthetic"),
        Source::Issuer,
    )?;
    let root = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Profile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
    let mdl = MdlDocument::parse(&doc)?;
    assert!(mdl.find_iso("family_name")?.is_none());
    let bytes = response(
        "org.iso.18013.5.1.mdl",
        ISO_MDL_NAMESPACE,
        "family_name",
        &ValueRef::Text("synthetic"),
        Source::Absent,
    )?;
    let root = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Profile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
    assert_eq!(
        MdlDocument::parse(&doc).err().map(MdlError::reason),
        Some(Reason::DocumentType)
    );
    Ok(())
}
#[test]
fn malformed_disclosed_known_values_are_validated_at_the_document_boundary() -> Result<(), Error> {
    let text = ValueRef::Text("2024-02-30");
    let bytes = response(
        MDL_DOCUMENT_TYPE,
        ISO_MDL_NAMESPACE,
        "birth_date",
        &ValueRef::Tag(1004, &text),
        Source::Issuer,
    )?;
    let root = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Profile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
    assert_eq!(
        MdlDocument::parse(&doc).err().map(MdlError::reason),
        Some(Reason::InvalidDate)
    );
    Ok(())
}
