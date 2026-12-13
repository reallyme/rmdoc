// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regional source and qualified namespace relationships, without authentication claims.
mod support;
use codec_cbor::general::ValueRef;
use mdoc_core::{IsoEncodingProfile as Profile, UnverifiedDeviceResponse};
use mdoc_mdl::{
    AAMVA_NAMESPACE, AamvaDocument, EU_MDL_NAMESPACE, EuMdlDocument, ISO_MDL_NAMESPACE,
    MDL_DOCUMENT_TYPE, MdlDocument, MdlError, MdlErrorReason as Reason,
};
use support::{Source, TestError, response_many};
#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("synthetic fixture failed")]
    Fixture(#[from] TestError),
    #[error("reader input failed")]
    Reader(#[from] mdoc_core::ReaderError),
    #[error("regional interpretation failed")]
    Mdl(#[from] MdlError),
}
#[test]
fn aamva_actual_parent_missing_disclosure_and_legacy_versions_are_preserved() -> Result<(), Error> {
    let bytes = response_many(&[
        (AAMVA_NAMESPACE, "DHS_compliance", &ValueRef::Text("F")),
        (AAMVA_NAMESPACE, "EDL_credential", &ValueRef::Unsigned(2)),
        (AAMVA_NAMESPACE, "resident_county", &ValueRef::Text("001")),
    ])?;
    let root = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Profile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
    let mdl = MdlDocument::parse(&doc)?;
    let aamva = AamvaDocument::parse(&mdl)?;
    assert!(core::ptr::eq(aamva.mdl(), &mdl));
    let attr = aamva.find("DHS_compliance")?.ok_or(TestError::Missing)?;
    assert!(core::ptr::eq(attr.document(), &aamva));
    assert!(aamva.find("EDL_credential.v2")?.is_none());
    assert!(aamva.find("resident_county.v2")?.is_none());
    assert!(aamva.find("organ_donor")?.is_none());
    Ok(())
}
#[test]
fn contradictory_disclosed_edl_and_dhs_noncompliance_are_rejected() -> Result<(), Error> {
    for edl in ["EDL_credential", "EDL_credential.v2"] {
        let bytes = response_many(&[
            (AAMVA_NAMESPACE, "DHS_compliance", &ValueRef::Text("N")),
            (AAMVA_NAMESPACE, edl, &ValueRef::Unsigned(1)),
        ])?;
        let root = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Profile::Iso2021)?;
        let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
        let mdl = MdlDocument::parse(&doc)?;
        assert_eq!(
            AamvaDocument::parse(&mdl).err().map(MdlError::reason),
            Some(Reason::ContradictoryAttributes)
        );
    }
    Ok(())
}
#[test]
fn namespace_specific_sex_values_cannot_be_merged_or_conflicted() -> Result<(), Error> {
    for (iso, aamva, valid) in [
        (1, 1, true),
        (2, 2, true),
        (9, 9, true),
        (0, 9, false),
        (1, 2, false),
    ] {
        let bytes = response_many(&[
            (ISO_MDL_NAMESPACE, "sex", &ValueRef::Unsigned(iso)),
            (AAMVA_NAMESPACE, "sex", &ValueRef::Unsigned(aamva)),
        ])?;
        let root = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Profile::Iso2021)?;
        let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
        let mdl = MdlDocument::parse(&doc)?;
        if valid {
            assert!(AamvaDocument::parse(&mdl).is_ok());
        } else {
            assert_eq!(
                AamvaDocument::parse(&mdl).err().map(MdlError::reason),
                Some(Reason::ContradictoryAttributes)
            );
        }
    }
    Ok(())
}
#[test]
fn current_regional_profiles_reject_device_signed_table_additions_even_under_draft_wire()
-> Result<(), Error> {
    for (namespace, name, value) in [
        (AAMVA_NAMESPACE, "DHS_compliance", ValueRef::Text("F")),
        (
            EU_MDL_NAMESPACE,
            "administrative_information",
            ValueRef::Text("synthetic"),
        ),
    ] {
        let bytes = support::response(MDL_DOCUMENT_TYPE, namespace, name, &value, Source::Device)?;
        let root =
            UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Profile::Edition2Draft)?;
        let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
        let mdl = MdlDocument::parse(&doc)?;
        let reason = if namespace == AAMVA_NAMESPACE {
            AamvaDocument::parse(&mdl).err().map(MdlError::reason)
        } else {
            EuMdlDocument::parse(&mdl).err().map(MdlError::reason)
        };
        assert_eq!(reason, Some(Reason::DisallowedSignedSource));
    }
    Ok(())
}
#[test]
fn eu_global_dates_are_full_date_and_uppercase_namespace_is_exact() -> Result<(), Error> {
    let text = ValueRef::Text("2030-01-01T00:00:00Z");
    let timestamp = ValueRef::Tag(0, &text);
    let bytes = response_many(&[(ISO_MDL_NAMESPACE, "expiry_date", &timestamp)])?;
    let root = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Profile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
    let mdl = MdlDocument::parse(&doc)?;
    assert_eq!(
        EuMdlDocument::parse(&mdl).err().map(MdlError::reason),
        Some(Reason::InvalidDate)
    );
    let bytes = response_many(&[(
        "org.iso.18013.5.1.eu",
        "administrative_information",
        &ValueRef::Text("synthetic"),
    )])?;
    let root = UnverifiedDeviceResponse::parse::<4096>(bytes.as_bytes(), Profile::Iso2021)?;
    let doc = root.document_at(0)?.ok_or(TestError::Missing)?;
    let mdl = MdlDocument::parse(&doc)?;
    let eu = EuMdlDocument::parse(&mdl)?;
    assert!(core::ptr::eq(eu.mdl(), &mdl));
    assert!(eu.find("administrative_information")?.is_none());
    Ok(())
}
