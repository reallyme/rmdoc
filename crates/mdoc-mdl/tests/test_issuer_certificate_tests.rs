// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Real signatures, selected certificate subjects and exact disclosure ownership.
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod trust;
use mdoc_core::{IsoEncodingProfile, UnverifiedDeviceResponse};
use mdoc_crypto::ReallyMeCrypto;
use mdoc_mdl::{
    IssuerSubjectClaimStatus as Status, MdlDocument, MdlError, MdlIssuerCertificateBinding,
    ProfileError, ProfileErrorReason as Reason, bind_mdl_issuer_certificate,
};
use mdoc_trust::{
    DocumentSignerFieldsErrorReason, IssuerCertificateScope, IssuerTrustErrorReason,
    SsiCertificateSignatures,
};
use mdoc_verifier::{
    VerificationError, VerificationErrorReason, authenticate_ssi_issuer_with_trust,
    bind_ssi_authenticated_mso, prepare_ssi_issuer_input, verify_ssi_mso_content_bindings,
};
use thiserror::Error;

const ROOT: &[u8] = include_bytes!("../../../vectors/issuer-certificate/root.der");
const GOOD: &[u8] = include_bytes!("../../../vectors/issuer-certificate/good.cbor");
const NOW: u64 = 1_700_000_200;
static_assertions::assert_impl_all!(MdlIssuerCertificateBinding<'static>: zeroize::ZeroizeOnDrop, Send, Sync);
static_assertions::assert_not_impl_any!(MdlIssuerCertificateBinding<'static>: Clone, Copy, core::fmt::Display);

#[test]
fn assessment_metadata_clears_to_no_disclosure_on_zeroize() {
    use zeroize::Zeroize;
    for mut status in [Status::Matched, Status::CountryPrefixOnly] {
        status.zeroize();
        assert_eq!(status, Status::NotDisclosed);
    }
}

#[derive(Debug, Error)]
enum TestError {
    #[error("synthetic response failed")]
    Wire(#[from] mdoc_core::ReaderError),
    #[error("synthetic mDL interpretation failed")]
    Mdl(#[from] MdlError),
    #[error("synthetic issuer proof failed")]
    Verification(#[from] VerificationError),
    #[error("synthetic certificate binding failed")]
    Profile(#[from] ProfileError),
    #[error("synthetic signer projection failed")]
    Signer(#[from] mdoc_trust::DocumentSignerFieldsError),
    #[error("synthetic object absent")]
    Missing,
}
fn inspect(
    bytes: &[u8],
    root: &[u8],
    profile: IsoEncodingProfile,
    scope: IssuerCertificateScope,
    positive: bool,
    status: &trust::Status,
) -> Result<(Status, Status), TestError> {
    let response = UnverifiedDeviceResponse::parse::<65536>(bytes, profile)?;
    let document = response.document_at(0)?.ok_or(TestError::Missing)?;
    let mdl = MdlDocument::parse(&document)?;
    let input = prepare_ssi_issuer_input(&document)?;
    let issuer = authenticate_ssi_issuer_with_trust(
        &input,
        NOW,
        scope,
        |signed| {
            let mut cfg = trust::configuration(root, signed)
                .map_err(|_| IssuerTrustErrorReason::ProviderContract)?;
            cfg.policy.require_positive_leaf_serial = positive;
            Ok(cfg)
        },
        &SsiCertificateSignatures,
        status,
    )?;
    let mso = bind_ssi_authenticated_mso(&issuer)?;
    let view = mso.view()?;
    let content = verify_ssi_mso_content_bindings(&ReallyMeCrypto, &view)?;
    let binding = bind_mdl_issuer_certificate(&mdl, &content)?;
    assert!(core::ptr::eq(binding.mdl(), &mdl));
    assert!(core::ptr::eq(binding.authenticated_content(), &content));
    assert!(core::ptr::eq(
        binding.signer_fields().context(),
        issuer.context()
    ));
    assert_eq!(
        binding.subject().country()?,
        binding.signer_fields().country()?
    );
    assert_eq!(
        binding.subject().certificate_jurisdiction()?,
        binding.signer_fields().certificate_jurisdiction()?
    );
    assert_eq!(binding.subject().effective_jurisdiction()?, None);
    assert_eq!(
        format!("{binding:?}"),
        "MdlIssuerCertificateBinding(REDACTED)"
    );
    assert_eq!(status.calls.get(), 1);
    assert_eq!(status.seen_time.get(), NOW);
    Ok((binding.country_binding(), binding.jurisdiction_binding()))
}
fn run(bytes: &[u8]) -> Result<(Status, Status), TestError> {
    inspect(
        bytes,
        ROOT,
        IsoEncodingProfile::Iso2021,
        IssuerCertificateScope::MobileDrivingLicence,
        true,
        &trust::Status::new(None),
    )
}

#[test]
fn real_issuer_signature_path_and_disclosures_bind_to_selected_subject() -> Result<(), TestError> {
    assert_eq!(run(GOOD)?, (Status::Matched, Status::Matched));
    assert_eq!(
        run(include_bytes!(
            "../../../vectors/issuer-certificate/expired-signer.cbor"
        ))?,
        (Status::Matched, Status::Matched)
    );
    Ok(())
}
#[test]
fn nondisclosure_remains_separate_from_matching() -> Result<(), TestError> {
    for (bytes, expected) in [
        (
            include_bytes!("../../../vectors/issuer-certificate/country-only.cbor").as_slice(),
            (Status::Matched, Status::NotDisclosed),
        ),
        (
            include_bytes!("../../../vectors/issuer-certificate/jurisdiction-only.cbor"),
            (Status::NotDisclosed, Status::Matched),
        ),
        (
            include_bytes!("../../../vectors/issuer-certificate/neither.cbor"),
            (Status::NotDisclosed, Status::NotDisclosed),
        ),
    ] {
        assert_eq!(run(bytes)?, expected);
    }
    Ok(())
}
#[test]
fn authenticated_country_and_jurisdiction_contradictions_are_precise() {
    for (bytes, expected) in [
        (
            include_bytes!("../../../vectors/issuer-certificate/wrong-country.cbor").as_slice(),
            Reason::IssuerCountryMismatch,
        ),
        (
            include_bytes!("../../../vectors/issuer-certificate/wrong-jurisdiction.cbor"),
            Reason::IssuerJurisdictionMismatch,
        ),
        (
            include_bytes!("../../../vectors/issuer-certificate/wrong-prefix.cbor"),
            Reason::IssuerJurisdictionMismatch,
        ),
    ] {
        assert!(matches!(run(bytes), Err(TestError::Profile(error)) if error.reason() == expected));
    }
}
#[test]
fn same_signing_key_does_not_substitute_another_issuers_jurisdiction() {
    let bytes = include_bytes!("../../../vectors/issuer-certificate/alternative-certificate.cbor");
    let root = include_bytes!("../../../vectors/issuer-certificate/alternative-root.der");
    assert!(matches!(inspect(bytes, root, IsoEncodingProfile::Iso2021,
        IssuerCertificateScope::MobileDrivingLicence, true, &trust::Status::new(None)),
        Err(TestError::Profile(error)) if error.reason() == Reason::IssuerJurisdictionMismatch));
}
#[test]
fn absent_certificate_state_is_country_prefix_only_not_registry_qualification()
-> Result<(), TestError> {
    let bytes = include_bytes!("../../../vectors/issuer-certificate/no-state.cbor");
    let root = include_bytes!("../../../vectors/issuer-certificate/no-state-root.der");
    assert_eq!(
        inspect(
            bytes,
            root,
            IsoEncodingProfile::Iso2021,
            IssuerCertificateScope::MobileDrivingLicence,
            true,
            &trust::Status::new(None)
        )?,
        (Status::Matched, Status::CountryPrefixOnly)
    );
    Ok(())
}
#[test]
fn certificate_subject_copy_obeys_the_existing_protected_owner_bound() {
    let bytes = include_bytes!("../../../vectors/issuer-certificate/long-state.cbor");
    let root = include_bytes!("../../../vectors/issuer-certificate/long-state-root.der");
    assert!(matches!(inspect(bytes, root, IsoEncodingProfile::Iso2021,
        IssuerCertificateScope::MobileDrivingLicence, true, &trust::Status::new(None)),
        Err(TestError::Profile(error)) if error.reason() == Reason::InvalidIssuerSubject));
}
#[test]
fn wrong_document_object_is_rejected_even_when_received_bytes_are_identical()
-> Result<(), TestError> {
    let response = UnverifiedDeviceResponse::parse::<65536>(GOOD, IsoEncodingProfile::Iso2021)?;
    let document = response.document_at(0)?.ok_or(TestError::Missing)?;
    let other_document = response.document_at(0)?.ok_or(TestError::Missing)?;
    let input = prepare_ssi_issuer_input(&document)?;
    let issuer = authenticate_ssi_issuer_with_trust(
        &input,
        NOW,
        IssuerCertificateScope::MobileDrivingLicence,
        |signed| {
            let mut cfg = trust::configuration(ROOT, signed)
                .map_err(|_| IssuerTrustErrorReason::ProviderContract)?;
            cfg.policy.require_positive_leaf_serial = true;
            Ok(cfg)
        },
        &SsiCertificateSignatures,
        &trust::Status::new(None),
    )?;
    let mso = bind_ssi_authenticated_mso(&issuer)?;
    let view = mso.view()?;
    let content = verify_ssi_mso_content_bindings(&ReallyMeCrypto, &view)?;
    let replacement = MdlDocument::parse(&other_document)?;
    assert_eq!(
        bind_mdl_issuer_certificate(&replacement, &content)
            .err()
            .map(ProfileError::reason),
        Some(Reason::ContextMismatch)
    );
    Ok(())
}
#[test]
fn issuer_namespace_grant_does_not_authenticate_device_jurisdiction() {
    let bytes = include_bytes!("../../../vectors/issuer-certificate/device-jurisdiction.cbor");
    assert!(
        matches!(inspect(bytes, ROOT, IsoEncodingProfile::Edition2Draft,
        IssuerCertificateScope::MobileDrivingLicence, true, &trust::Status::new(None)),
        Err(TestError::Profile(error)) if error.reason() == Reason::DeviceAuthenticationRequired)
    );
}
#[test]
fn generic_scope_and_weakened_serial_policy_cannot_mint_subject_binding() {
    for (scope, positive, expected) in [
        (
            IssuerCertificateScope::GenericMdoc,
            true,
            DocumentSignerFieldsErrorReason::ScopeRejected,
        ),
        (
            IssuerCertificateScope::MobileDrivingLicence,
            false,
            DocumentSignerFieldsErrorReason::ConfigurationRejected,
        ),
    ] {
        assert!(
            matches!(inspect(GOOD, ROOT, IsoEncodingProfile::Iso2021, scope, positive, &trust::Status::new(None)),
            Err(TestError::Profile(error)) if error.reason() == Reason::CertificateFields(expected.into()))
        );
    }
}
#[test]
fn bad_signature_or_item_digest_cannot_produce_authenticated_content() {
    for bytes in [
        include_bytes!("../../../vectors/issuer-certificate/tampered-item.cbor").as_slice(),
        include_bytes!("../../../vectors/issuer-certificate/bad-signature.cbor"),
    ] {
        assert!(matches!(run(bytes), Err(TestError::Verification(error))
            if error.reason() == VerificationErrorReason::IssuerAuthenticationFailed));
    }
}
#[test]
fn revoked_and_unavailable_status_cannot_produce_authenticated_content() {
    for (status, expected) in [
        (
            ssi_revocation::StatusCheckError::Revoked,
            IssuerTrustErrorReason::Revoked,
        ),
        (
            ssi_revocation::StatusCheckError::Unavailable,
            IssuerTrustErrorReason::PathIndeterminate,
        ),
    ] {
        assert!(matches!(inspect(GOOD, ROOT, IsoEncodingProfile::Iso2021,
            IssuerCertificateScope::MobileDrivingLicence, true, &trust::Status::new(Some(status))),
            Err(TestError::Verification(error)) if error.reason() == VerificationErrorReason::IssuerCertificateTrust(expected.into())));
    }
}
