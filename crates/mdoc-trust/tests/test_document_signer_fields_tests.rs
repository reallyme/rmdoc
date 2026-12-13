// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Real selected mDL certificate paths and supported Table B.3 field predicates.
mod support;
use mdoc_trust::{
    DocumentSignerFieldsError, DocumentSignerFieldsErrorReason as Reason, IssuerCertificateScope,
    IssuerTrustError, IssuerTrustErrorReason, MdlDocumentSignerFields, SsiCertificateSignatures,
    SsiIssuerTrustContext, resolve_ssi_issuer_path, verify_mdl_document_signer_fields,
};
use thiserror::Error;

const ROOT: &[u8] = include_bytes!("../../../vectors/document-signer-fields/root.der");
const GOOD: &[u8] = include_bytes!("../../../vectors/document-signer-fields/good.der");
const SIGNED: u64 = 1_700_000_000;
const NOW: u64 = 1_700_000_200;

static_assertions::assert_impl_all!(MdlDocumentSignerFields<'static>: Send, Sync);
static_assertions::assert_not_impl_any!(MdlDocumentSignerFields<'static>: Clone, Copy, core::fmt::Display);

#[derive(Debug, Error)]
enum TestError {
    #[error("synthetic signer trust setup failed")]
    Fixture(#[from] support::TestError),
    #[error("synthetic signer path failed")]
    Path(#[from] IssuerTrustError),
    #[error("synthetic signer field check failed")]
    Fields(#[from] DocumentSignerFieldsError),
    #[error("synthetic signer context unavailable")]
    InvalidFixture,
}
fn context(
    certificates: &[Vec<u8>],
    root: &[u8],
    scope: IssuerCertificateScope,
    positive_serial: bool,
    status: &support::Status,
) -> Result<SsiIssuerTrustContext, TestError> {
    let mut configuration = support::configuration(root, SIGNED)?;
    configuration.policy.require_positive_leaf_serial = positive_serial;
    let resolved = resolve_ssi_issuer_path(
        certificates,
        configuration,
        SIGNED,
        NOW,
        scope,
        &SsiCertificateSignatures,
        status,
    )?;
    let (_key, context) = resolved.into_key_and_context()?;
    Ok(context)
}
fn selected(der: &[u8]) -> Result<SsiIssuerTrustContext, TestError> {
    context(
        &[der.to_vec()],
        ROOT,
        IssuerCertificateScope::MobileDrivingLicence,
        true,
        &support::Status::new(None),
    )
}
fn rejected(der: &[u8], expected: Reason) -> Result<(), TestError> {
    let context = selected(der)?;
    assert_eq!(
        verify_mdl_document_signer_fields(&context)
            .err()
            .map(DocumentSignerFieldsError::reason),
        Some(expected)
    );
    Ok(())
}

#[test]
fn selected_signer_and_draft_additional_purpose_retain_actual_source_and_status_time()
-> Result<(), TestError> {
    for der in [
        GOOD,
        include_bytes!("../../../vectors/document-signer-fields/draft-purpose.der"),
        include_bytes!("../../../vectors/document-signer-fields/alternate-key.der"),
        include_bytes!("../../../vectors/document-signer-fields/expired-current.der"),
    ] {
        let status = support::Status::new(None);
        let context = context(
            &[der.to_vec()],
            ROOT,
            IssuerCertificateScope::MobileDrivingLicence,
            true,
            &status,
        )?;
        let fields = verify_mdl_document_signer_fields(&context)?;
        assert!(core::ptr::eq(fields.context(), &context));
        assert_eq!(fields.certificate().der, der);
        let actual = context
            .decision()
            .chain()
            .ok_or(TestError::InvalidFixture)?
            .certs
            .first()
            .ok_or(TestError::InvalidFixture)?;
        assert!(core::ptr::eq(fields.certificate(), actual));
        assert_eq!(context.evaluated_at(), NOW);
        assert_eq!(status.calls.get(), 1);
        assert_eq!(status.seen_time.get(), NOW);
        assert_eq!(format!("{fields:?}"), "MdlDocumentSignerFields(REDACTED)");
    }
    Ok(())
}

#[test]
fn signer_lifetime_has_its_own_exact_457_day_boundary() -> Result<(), TestError> {
    let context = selected(include_bytes!(
        "../../../vectors/document-signer-fields/max-duration.der"
    ))?;
    verify_mdl_document_signer_fields(&context)?;
    rejected(
        include_bytes!("../../../vectors/document-signer-fields/long-duration.der"),
        Reason::ValidityRejected,
    )
}

#[test]
fn supported_profile_rejects_usage_criticality_subject_and_identifier_defects()
-> Result<(), TestError> {
    for (der, reason) in [
        (
            include_bytes!("../../../vectors/document-signer-fields/no-cn.der").as_slice(),
            Reason::SubjectRejected,
        ),
        (
            include_bytes!("../../../vectors/document-signer-fields/extra-usage.der"),
            Reason::KeyUsageRejected,
        ),
        (
            include_bytes!("../../../vectors/document-signer-fields/noncritical-ku.der"),
            Reason::ExtensionRejected,
        ),
        (
            include_bytes!("../../../vectors/document-signer-fields/noncritical-eku.der"),
            Reason::ExtensionRejected,
        ),
        (
            include_bytes!("../../../vectors/document-signer-fields/critical-extra.der"),
            Reason::ExtensionRejected,
        ),
        (
            include_bytes!("../../../vectors/document-signer-fields/no-ski.der"),
            Reason::ExtensionRejected,
        ),
        (
            include_bytes!("../../../vectors/document-signer-fields/wrong-ski.der"),
            Reason::KeyIdentifierRejected,
        ),
        (
            include_bytes!("../../../vectors/document-signer-fields/no-crl.der"),
            Reason::ExtensionRejected,
        ),
        (
            include_bytes!("../../../vectors/document-signer-fields/non-uri-crl.der"),
            Reason::RevocationPointerRejected,
        ),
    ] {
        rejected(der, reason)?;
    }
    Ok(())
}

#[test]
fn required_contact_extension_presence_is_separate_from_its_unassessed_contents()
-> Result<(), TestError> {
    rejected(
        include_bytes!("../../../vectors/document-signer-fields/no-ian.der"),
        Reason::IssuerContactExtensionMissing,
    )?;
    // This bounded receipt has no contact-content success flag. A present DNS
    // alternative exercises that deliberate boundary; full profile policy must
    // later require the normative mailbox/URI through lossless shared views.
    let context = selected(include_bytes!(
        "../../../vectors/document-signer-fields/dns-ian.der"
    ))?;
    verify_mdl_document_signer_fields(&context)?;
    Ok(())
}

#[test]
fn caller_cannot_apply_mdl_field_receipt_to_generic_or_weakened_serial_context()
-> Result<(), TestError> {
    for (scope, positive, reason) in [
        (
            IssuerCertificateScope::GenericMdoc,
            true,
            Reason::ScopeRejected,
        ),
        (
            IssuerCertificateScope::MobileDrivingLicence,
            false,
            Reason::ConfigurationRejected,
        ),
    ] {
        let context = context(
            &[GOOD.to_vec()],
            ROOT,
            scope,
            positive,
            &support::Status::new(None),
        )?;
        assert_eq!(
            verify_mdl_document_signer_fields(&context)
                .err()
                .map(DocumentSignerFieldsError::reason),
            Some(reason)
        );
    }
    Ok(())
}

#[test]
fn indirect_general_pkix_path_is_explicitly_unsupported_in_this_iaca_lane() -> Result<(), TestError>
{
    let root = include_bytes!("../../../vectors/document-signer-fields/indirect-root.der");
    let leaf = include_bytes!("../../../vectors/document-signer-fields/indirect-signer.der");
    let intermediate = include_bytes!("../../../vectors/document-signer-fields/intermediate.der");
    let status = support::Status::new(None);
    let context = context(
        &[leaf.to_vec(), intermediate.to_vec()],
        root,
        IssuerCertificateScope::MobileDrivingLicence,
        true,
        &status,
    )?;
    assert_eq!(
        context
            .decision()
            .chain()
            .ok_or(TestError::InvalidFixture)?
            .certs
            .len(),
        3
    );
    assert_eq!(status.calls.get(), 2);
    assert_eq!(
        verify_mdl_document_signer_fields(&context)
            .err()
            .map(DocumentSignerFieldsError::reason),
        Some(Reason::UnsupportedIacaPath)
    );
    Ok(())
}

#[test]
fn valid_rsa_certificate_signature_is_not_an_allowed_table_b3_signature() -> Result<(), TestError> {
    let root = include_bytes!("../../../vectors/document-signer-fields/rsa-root.der");
    let leaf = include_bytes!("../../../vectors/document-signer-fields/rsa-signed.der");
    let context = context(
        &[leaf.to_vec()],
        root,
        IssuerCertificateScope::MobileDrivingLicence,
        true,
        &support::Status::new(None),
    )?;
    assert_eq!(
        verify_mdl_document_signer_fields(&context)
            .err()
            .map(DocumentSignerFieldsError::reason),
        Some(Reason::SignatureRejected)
    );
    Ok(())
}

#[test]
fn wrong_authority_key_purpose_or_shared_criticality_never_produces_a_field_context()
-> Result<(), TestError> {
    for der in [
        include_bytes!("../../../vectors/document-signer-fields/wrong-aki.der").as_slice(),
        include_bytes!("../../../vectors/document-signer-fields/wrong-purpose.der"),
        // Preserve SSI's earlier unknown-critical rejection. A projected field
        // check must never weaken the shared path policy to examine more fields.
        include_bytes!("../../../vectors/document-signer-fields/critical-ian.der"),
    ] {
        assert!(
            matches!(selected(der), Err(TestError::Path(error)) if error.reason() == IssuerTrustErrorReason::PathRejected)
        );
    }
    Ok(())
}

#[test]
fn revoked_or_indeterminate_status_never_produces_a_field_context() -> Result<(), TestError> {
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
        let checker = support::Status::new(Some(status));
        assert!(
            matches!(context(&[GOOD.to_vec()], ROOT, IssuerCertificateScope::MobileDrivingLicence, true, &checker),
            Err(TestError::Path(error)) if error.reason() == expected)
        );
        assert_eq!(checker.seen_time.get(), NOW);
    }
    Ok(())
}
