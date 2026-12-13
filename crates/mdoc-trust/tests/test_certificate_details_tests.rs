// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Original subject tags, contact choices and all distribution-point fields.
mod support;
use mdoc_trust::{
    CertificateDetailsError, CertificateDetailsErrorReason as Reason, DocumentSignerFieldsError,
    DocumentSignerFieldsErrorReason, IssuerCertificateScope, IssuerTrustError,
    MdlDocumentSignerDetails, ReaderCaServiceContext, ReaderCaServiceErrorReason,
    ReaderCaServiceProvider, ReaderCertificateDetails, ReaderCredentialError,
    ReaderIssuingAuthorityKind, ReaderOcspRequirement, ResolvedReaderCredential,
    SsiCertificateSignatures, SsiIssuerTrustContext, resolve_ssi_issuer_path,
    resolve_ssi_reader_credential, verify_mdl_document_signer_details,
    verify_mdl_document_signer_fields, verify_reader_certificate_details,
};
use ssi_x509::{ExtendedKeyUsagePurpose, ObjectIdentifier};
use std::sync::atomic::{AtomicUsize, Ordering};
use thiserror::Error;

const ROOT: &[u8] = include_bytes!("../../../vectors/certificate-details/root.der");
const NOW: u64 = 1_700_000_200;
static_assertions::assert_impl_all!(MdlDocumentSignerDetails<'static>: zeroize::ZeroizeOnDrop, Send, Sync);
static_assertions::assert_impl_all!(ReaderCertificateDetails<'static>: zeroize::ZeroizeOnDrop, Send, Sync);
static_assertions::assert_not_impl_any!(MdlDocumentSignerDetails<'static>: Clone, Copy, core::fmt::Display);
static_assertions::assert_not_impl_any!(ReaderCertificateDetails<'static>: Clone, Copy, core::fmt::Display);

#[derive(Debug, Error)]
enum TestError {
    #[error("synthetic configuration failed")]
    Fixture(#[from] support::TestError),
    #[error("synthetic issuer context failed")]
    Trust(#[from] IssuerTrustError),
    #[error("synthetic reader context failed")]
    Reader(#[from] ReaderCredentialError),
    #[error("synthetic signer fields failed")]
    Signer(#[from] DocumentSignerFieldsError),
    #[error("synthetic original fields failed")]
    Details(#[from] CertificateDetailsError),
    #[error("synthetic fixture unavailable")]
    Missing,
}
fn signer(bytes: &[u8]) -> Result<SsiIssuerTrustContext, TestError> {
    signer_with_root(bytes, ROOT)
}
fn signer_with_root(bytes: &[u8], root: &[u8]) -> Result<SsiIssuerTrustContext, TestError> {
    let mut configuration = support::configuration(root, NOW)?;
    configuration.policy.require_positive_leaf_serial = true;
    let resolved = resolve_ssi_issuer_path(
        &[bytes.to_vec()],
        configuration,
        NOW,
        NOW,
        IssuerCertificateScope::MobileDrivingLicence,
        &SsiCertificateSignatures,
        &support::Status::new(None),
    )?;
    let (_key, context) = resolved.into_key_and_context()?;
    Ok(context)
}
fn reader(bytes: &[u8]) -> Result<ResolvedReaderCredential, TestError> {
    reader_with_root(bytes, ROOT)
}
fn reader_with_root(bytes: &[u8], root: &[u8]) -> Result<ResolvedReaderCredential, TestError> {
    let mut configuration = support::configuration(root, NOW)?;
    configuration.policy.required_leaf_eku_any_of = vec![ExtendedKeyUsagePurpose::Other(
        ObjectIdentifier::parse("1.0.18013.5.1.6").ok_or(TestError::Missing)?,
    )];
    configuration.policy.require_positive_leaf_serial = true;
    Ok(resolve_ssi_reader_credential(
        &[bytes.to_vec()],
        configuration,
        NOW,
        &SsiCertificateSignatures,
        &support::Status::new(None),
    )?)
}
fn signer_result(bytes: &[u8]) -> Result<(), TestError> {
    let context = signer(bytes)?;
    let fields = verify_mdl_document_signer_fields(&context)?;
    let details = verify_mdl_document_signer_details(&fields)?;
    assert!(core::ptr::eq(details.fields(), &fields));
    assert_eq!(details.projections().der(), bytes);
    assert_eq!(
        details.projections().der().as_ptr(),
        fields.certificate().der.as_ptr()
    );
    assert_eq!(format!("{details:?}"), "MdlDocumentSignerDetails(REDACTED)");
    Ok(())
}
#[test]
fn signed_subjects_contacts_and_multiple_distribution_points_keep_original_der()
-> Result<(), TestError> {
    for bytes in [
        include_bytes!("../../../vectors/certificate-details/signer-good.der").as_slice(),
        include_bytes!("../../../vectors/certificate-details/signer-printable-cn.der").as_slice(),
        include_bytes!("../../../vectors/certificate-details/signer-printable-serial.der")
            .as_slice(),
        include_bytes!("../../../vectors/certificate-details/signer-email-ian.der").as_slice(),
        include_bytes!("../../../vectors/certificate-details/signer-mixed-ian.der").as_slice(),
        include_bytes!("../../../vectors/certificate-details/signer-two-crl-points.der").as_slice(),
    ] {
        signer_result(bytes)?;
    }
    Ok(())
}
#[test]
fn equal_decoded_subject_values_cannot_hide_disallowed_original_tags() -> Result<(), TestError> {
    for bytes in [
        include_bytes!("../../../vectors/certificate-details/signer-utf8-country.der").as_slice(),
        include_bytes!("../../../vectors/certificate-details/signer-utf8-serial.der").as_slice(),
        include_bytes!("../../../vectors/certificate-details/signer-bmp-organization.der")
            .as_slice(),
    ] {
        let context = signer(bytes)?;
        let fields = verify_mdl_document_signer_fields(&context)?;
        assert_eq!(
            verify_mdl_document_signer_details(&fields)
                .err()
                .map(|error| error.reason()),
            Some(Reason::SubjectEncoding)
        );
    }
    Ok(())
}
#[test]
fn a_present_zero_reason_mask_and_same_issuer_field_are_forbidden() -> Result<(), TestError> {
    for bytes in [
        include_bytes!("../../../vectors/certificate-details/signer-reasons-zero.der").as_slice(),
        include_bytes!("../../../vectors/certificate-details/signer-reasons-one.der").as_slice(),
        include_bytes!("../../../vectors/certificate-details/signer-crl-issuer.der").as_slice(),
    ] {
        let context = signer(bytes)?;
        let fields = verify_mdl_document_signer_fields(&context)?;
        assert_eq!(
            verify_mdl_document_signer_details(&fields)
                .err()
                .map(|error| error.reason()),
            Some(Reason::CrlForbiddenFields)
        );
    }
    Ok(())
}
#[test]
fn distribution_point_forms_and_contact_types_have_distinct_failures() -> Result<(), TestError> {
    for (bytes, reason) in [
        (
            include_bytes!("../../../vectors/certificate-details/signer-relative-crl.der")
                .as_slice(),
            Reason::UnsupportedCrlName,
        ),
        (
            include_bytes!("../../../vectors/certificate-details/signer-mixed-crl.der").as_slice(),
            Reason::UnsupportedCrlName,
        ),
        (
            include_bytes!("../../../vectors/certificate-details/signer-dns-ian.der").as_slice(),
            Reason::IssuerContactRejected,
        ),
        (
            include_bytes!("../../../vectors/certificate-details/signer-empty-uri-ian.der")
                .as_slice(),
            Reason::IssuerContactRejected,
        ),
    ] {
        let context = signer(bytes)?;
        let fields = verify_mdl_document_signer_fields(&context)?;
        assert_eq!(
            verify_mdl_document_signer_details(&fields)
                .err()
                .map(|error| error.reason()),
            Some(reason)
        );
    }
    Ok(())
}

#[test]
fn existing_signer_gate_rejects_missing_contact_empty_uri_and_unsupported_cn()
-> Result<(), TestError> {
    for (bytes, expected) in [
        (
            include_bytes!("../../../vectors/certificate-details/signer-empty-crl-uri.der")
                .as_slice(),
            DocumentSignerFieldsErrorReason::RevocationPointerRejected,
        ),
        (
            include_bytes!("../../../vectors/certificate-details/signer-no-ian.der").as_slice(),
            DocumentSignerFieldsErrorReason::IssuerContactExtensionMissing,
        ),
        (
            include_bytes!("../../../vectors/certificate-details/signer-bmp-cn.der").as_slice(),
            DocumentSignerFieldsErrorReason::SubjectRejected,
        ),
        (
            include_bytes!("../../../vectors/certificate-details/signer-empty-cn.der").as_slice(),
            DocumentSignerFieldsErrorReason::SubjectRejected,
        ),
    ] {
        let context = signer(bytes)?;
        assert_eq!(
            verify_mdl_document_signer_fields(&context)
                .err()
                .map(|error| error.reason()),
            Some(expected)
        );
    }
    Ok(())
}

struct LegacyProvider;
impl ReaderCaServiceProvider for LegacyProvider {
    fn ocsp_requirement(
        &self,
        _: ReaderCaServiceContext<'_>,
    ) -> Result<ReaderOcspRequirement<'_>, ReaderCaServiceErrorReason> {
        Ok(ReaderOcspRequirement::NotOffered)
    }
}

#[test]
fn providers_without_authority_classification_fail_closed() -> Result<(), TestError> {
    let credential = reader(include_bytes!(
        "../../../vectors/certificate-details/reader-good.der"
    ))?;
    assert_eq!(
        verify_reader_certificate_details(&credential, &LegacyProvider)
            .err()
            .map(|error| error.reason()),
        Some(Reason::IssuingPolicy(
            ReaderCaServiceErrorReason::Unsupported
        ))
    );
    Ok(())
}
struct Provider<'a> {
    root: &'a [u8],
    leaf: &'a [u8],
    kind: Result<ReaderIssuingAuthorityKind, ReaderCaServiceErrorReason>,
    calls: AtomicUsize,
}
impl ReaderCaServiceProvider for Provider<'_> {
    fn ocsp_requirement(
        &self,
        _: ReaderCaServiceContext<'_>,
    ) -> Result<ReaderOcspRequirement<'_>, ReaderCaServiceErrorReason> {
        Ok(ReaderOcspRequirement::NotOffered)
    }
    fn issuing_authority_kind(
        &self,
        context: ReaderCaServiceContext<'_>,
    ) -> Result<ReaderIssuingAuthorityKind, ReaderCaServiceErrorReason> {
        if context.reader_certificate().der != self.leaf
            || context.issuing_ca().der != self.root
            || context.evaluated_at() != NOW
        {
            return Err(ReaderCaServiceErrorReason::Rejected);
        }
        self.calls
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |value| {
                value.checked_add(1)
            })
            .map_err(|_| ReaderCaServiceErrorReason::Unavailable)?;
        self.kind
    }
}
#[test]
fn reader_contact_requirement_comes_from_actual_ca_policy_not_its_absence() -> Result<(), TestError>
{
    let bytes = include_bytes!("../../../vectors/certificate-details/reader-no-ian.der");
    let credential = reader(bytes)?;
    for (kind, expected) in [
        (
            Ok(ReaderIssuingAuthorityKind::Iaca),
            Some(Reason::IssuerContactMissing),
        ),
        (Ok(ReaderIssuingAuthorityKind::OtherReaderCa), None),
        (
            Ok(ReaderIssuingAuthorityKind::Unknown),
            Some(Reason::IssuingAuthorityUnassessed),
        ),
        (
            Err(ReaderCaServiceErrorReason::Unavailable),
            Some(Reason::IssuingPolicy(
                ReaderCaServiceErrorReason::Unavailable,
            )),
        ),
    ] {
        let provider = Provider {
            root: ROOT,
            leaf: bytes,
            kind,
            calls: AtomicUsize::new(0),
        };
        let result = verify_reader_certificate_details(&credential, &provider);
        assert_eq!(result.as_ref().err().map(|error| error.reason()), expected);
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
        if let Ok(details) = result {
            assert!(core::ptr::eq(details.credential(), &credential));
        }
    }
    Ok(())
}
#[test]
fn reader_issuer_contact_can_differ_from_the_selected_ca_subject_alternative_name()
-> Result<(), TestError> {
    let root = include_bytes!("../../../vectors/certificate-details/reader-ca-distinct-san.der");
    let leaf = include_bytes!("../../../vectors/certificate-details/reader-good.der");
    let root_fields =
        ssi_x509::projections::project_certificate(root).map_err(|_| TestError::Missing)?;
    let root_names = root_fields
        .subject_alternative_names()
        .ok_or(TestError::Missing)?;
    let credential = reader_with_root(leaf, root)?;
    let provider = Provider {
        root,
        leaf,
        kind: Ok(ReaderIssuingAuthorityKind::Iaca),
        calls: AtomicUsize::new(0),
    };
    // Table B.6 requires contact information for an IACA-issued reader certificate.
    // The authenticated issuer's own subject alternative names serve a separate purpose.
    let details = verify_reader_certificate_details(&credential, &provider)?;
    assert_eq!(details.projections().der(), leaf);
    let issuer_names = details
        .projections()
        .issuer_alternative_names()
        .ok_or(TestError::Missing)?;
    let ([root_name], [issuer_name]) = (root_names.names(), issuer_names.names()) else {
        return Err(TestError::Missing);
    };
    use ssi_x509::projections::GeneralNameValue::UniformResourceIdentifier;
    let (UniformResourceIdentifier(root_uri), UniformResourceIdentifier(issuer_uri)) =
        (root_name.value(), issuer_name.value())
    else {
        return Err(TestError::Missing);
    };
    assert_ne!(root_uri.as_str(), issuer_uri.as_str());
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    Ok(())
}
#[test]
fn reader_supported_unicode_cn_stays_protected_and_unnormalized() -> Result<(), TestError> {
    let bytes = include_bytes!("../../../vectors/certificate-details/reader-bmp-cn.der");
    let credential = reader(bytes)?;
    let provider = Provider {
        root: ROOT,
        leaf: bytes,
        kind: Ok(ReaderIssuingAuthorityKind::Iaca),
        calls: AtomicUsize::new(0),
    };
    let details = verify_reader_certificate_details(&credential, &provider)?;
    assert_eq!(details.projections().der(), bytes);
    let name = details
        .projections()
        .subject()
        .rdns()
        .iter()
        .flat_map(|rdn| rdn.attributes())
        .find(|attribute| attribute.oid().content() == [0x55, 4, 3])
        .ok_or(TestError::Missing)?;
    assert_eq!(name.value().encoding().tag_number, 30);
    assert_eq!(name.decoded().text(), Some("Synthetic Ω"));
    assert!(!format!("{:?}", details.projections()).contains("Synthetic"));
    assert_eq!(format!("{details:?}"), "ReaderCertificateDetails(REDACTED)");
    Ok(())
}
#[test]
fn reader_rejects_every_forbidden_distribution_point_and_wrong_context() -> Result<(), TestError> {
    for (bytes, expected) in [
        (
            include_bytes!("../../../vectors/certificate-details/reader-reasons-zero.der")
                .as_slice(),
            Reason::CrlForbiddenFields,
        ),
        (
            include_bytes!("../../../vectors/certificate-details/reader-crl-issuer.der").as_slice(),
            Reason::CrlForbiddenFields,
        ),
        (
            include_bytes!("../../../vectors/certificate-details/reader-dns-ian.der").as_slice(),
            Reason::IssuerContactRejected,
        ),
    ] {
        let credential = reader(bytes)?;
        let provider = Provider {
            root: ROOT,
            leaf: bytes,
            kind: Ok(ReaderIssuingAuthorityKind::Iaca),
            calls: AtomicUsize::new(0),
        };
        assert_eq!(
            verify_reader_certificate_details(&credential, &provider)
                .err()
                .map(|error| error.reason()),
            Some(expected)
        );
        let other = Provider {
            root: ROOT,
            leaf: b"other",
            kind: Ok(ReaderIssuingAuthorityKind::OtherReaderCa),
            calls: AtomicUsize::new(0),
        };
        assert_eq!(
            verify_reader_certificate_details(&credential, &other)
                .err()
                .map(|error| error.reason()),
            Some(Reason::IssuingPolicy(ReaderCaServiceErrorReason::Rejected))
        );
    }
    Ok(())
}

#[test]
fn signed_contact_text_requires_shared_syntax_for_every_entry() -> Result<(), TestError> {
    use ssi_x509::GeneralNameSyntaxErrorReason as Syntax;
    for (bytes, syntax) in [
        (
            include_bytes!("../../../vectors/certificate-details/signer-relative-contact.der")
                .as_slice(),
            Syntax::InvalidUri,
        ),
        (
            include_bytes!("../../../vectors/certificate-details/signer-bad-mailbox.der")
                .as_slice(),
            Syntax::InvalidMailbox,
        ),
        (
            include_bytes!("../../../vectors/certificate-details/signer-mixed-contact.der")
                .as_slice(),
            Syntax::InvalidMailbox,
        ),
        (
            include_bytes!(
                "../../../vectors/certificate-details/signer-mixed-relative-contact.der"
            )
            .as_slice(),
            Syntax::InvalidUri,
        ),
    ] {
        let context = signer(bytes)?;
        let fields = verify_mdl_document_signer_fields(&context)?;
        assert_eq!(
            verify_mdl_document_signer_details(&fields)
                .err()
                .map(CertificateDetailsError::reason),
            Some(Reason::IssuerContactSyntax(syntax))
        );
    }
    Ok(())
}

#[test]
fn accepted_contact_spelling_borrows_original_received_octets() -> Result<(), TestError> {
    use ssi_x509::projections::GeneralNameValue;
    for (der, expected) in [
        (
            include_bytes!("../../../vectors/certificate-details/signer-syntax-uri.der").as_slice(),
            "HTTPS://Issuer.Example.Invalid/%61?q=1#part",
        ),
        (
            include_bytes!("../../../vectors/certificate-details/signer-syntax-mailbox.der")
                .as_slice(),
            "\"Reader Team\"@example.invalid",
        ),
    ] {
        let context = signer(der)?;
        let fields = verify_mdl_document_signer_fields(&context)?;
        let receipt = verify_mdl_document_signer_details(&fields)?;
        let contact = receipt
            .projections()
            .issuer_alternative_names()
            .and_then(|names| names.names().first())
            .ok_or(TestError::Missing)?;
        let text = match contact.value() {
            GeneralNameValue::Rfc822Name(text)
            | GeneralNameValue::UniformResourceIdentifier(text) => text.as_str(),
            _ => return Err(TestError::Missing),
        };
        assert_eq!(text, expected);
        assert_eq!(text.as_ptr(), contact.encoded().content().as_ptr());
        assert_eq!(
            receipt.projections().der().as_ptr(),
            fields.certificate().der.as_ptr()
        );
    }
    Ok(())
}

#[test]
fn signed_crl_text_cannot_hide_an_invalid_location_after_a_valid_one() -> Result<(), TestError> {
    for bytes in [
        include_bytes!("../../../vectors/certificate-details/reader-mixed-crl-uri.der").as_slice(),
        include_bytes!("../../../vectors/certificate-details/reader-later-crl-uri.der").as_slice(),
    ] {
        let credential = reader(bytes)?;
        let provider = Provider {
            root: ROOT,
            leaf: bytes,
            kind: Ok(ReaderIssuingAuthorityKind::Iaca),
            calls: AtomicUsize::new(0),
        };
        assert_eq!(
            verify_reader_certificate_details(&credential, &provider)
                .err()
                .map(CertificateDetailsError::reason),
            Some(Reason::CrlUriSyntax(
                ssi_x509::GeneralNameSyntaxErrorReason::InvalidUri
            ))
        );
    }
    Ok(())
}

#[test]
fn issuer_uri_authority_requires_a_certificate_host_policy() -> Result<(), TestError> {
    let context = signer(include_bytes!(
        "../../../vectors/certificate-details/signer-authority-contact.der"
    ))?;
    let fields = verify_mdl_document_signer_fields(&context)?;
    assert_eq!(
        verify_mdl_document_signer_details(&fields)
            .err()
            .map(CertificateDetailsError::reason),
        Some(Reason::IssuerContactSyntax(
            ssi_x509::GeneralNameSyntaxErrorReason::InvalidUriAuthority
        ))
    );
    Ok(())
}

#[derive(Clone, Copy)]
enum SyntaxRole {
    Signer,
    Reader,
}
fn syntax_fixture(role: SyntaxRole, name: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, TestError> {
    let prefix = match role {
        SyntaxRole::Signer => "signer",
        SyntaxRole::Reader => "reader",
    };
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
        "../../vectors/certificate-details/{prefix}-{name}.der"
    ));
    std::fs::read(path)
        .map(zeroize::Zeroizing::new)
        .map_err(|_| TestError::Missing)
}
fn syntax_reason(role: SyntaxRole, bytes: &[u8]) -> Result<Option<Reason>, TestError> {
    match role {
        SyntaxRole::Signer => {
            let context = signer(bytes)?;
            let fields = verify_mdl_document_signer_fields(&context)?;
            Ok(verify_mdl_document_signer_details(&fields)
                .err()
                .map(CertificateDetailsError::reason))
        }
        SyntaxRole::Reader => {
            let credential = reader(bytes)?;
            let provider = Provider {
                root: ROOT,
                leaf: bytes,
                kind: Ok(ReaderIssuingAuthorityKind::Iaca),
                calls: AtomicUsize::new(0),
            };
            Ok(verify_reader_certificate_details(&credential, &provider)
                .err()
                .map(CertificateDetailsError::reason))
        }
    }
}
#[test]
fn all_supported_contact_and_crl_syntax_cases_bind_the_actual_signer_or_reader()
-> Result<(), TestError> {
    use ssi_x509::GeneralNameSyntaxErrorReason as Syntax;
    for role in [SyntaxRole::Signer, SyntaxRole::Reader] {
        for name in [
            "syntax-uri",
            "syntax-urn",
            "syntax-mailbox",
            "syntax-ipv4-mailbox",
            "syntax-ipv6-mailbox",
            "syntax-max-mailbox",
            "syntax-crl-uri",
        ] {
            let bytes = syntax_fixture(role, name)?;
            assert_eq!(syntax_reason(role, &bytes)?, None, "{name}");
        }
        for (name, reason) in [
            (
                "relative-contact",
                Reason::IssuerContactSyntax(Syntax::InvalidUri),
            ),
            (
                "escaped-contact",
                Reason::IssuerContactSyntax(Syntax::InvalidUri),
            ),
            (
                "space-contact",
                Reason::IssuerContactSyntax(Syntax::InvalidUri),
            ),
            (
                "bad-mailbox",
                Reason::IssuerContactSyntax(Syntax::InvalidMailbox),
            ),
            (
                "dot-mailbox",
                Reason::IssuerContactSyntax(Syntax::InvalidMailbox),
            ),
            (
                "domain-mailbox",
                Reason::IssuerContactSyntax(Syntax::InvalidMailbox),
            ),
            (
                "display-mailbox",
                Reason::IssuerContactSyntax(Syntax::InvalidMailbox),
            ),
            (
                "long-mailbox",
                Reason::IssuerContactSyntax(Syntax::InvalidMailbox),
            ),
            (
                "unsupported-mailbox",
                Reason::IssuerContactSyntax(Syntax::UnsupportedAddressLiteral),
            ),
            (
                "mixed-contact",
                Reason::IssuerContactSyntax(Syntax::InvalidMailbox),
            ),
            (
                "mixed-relative-contact",
                Reason::IssuerContactSyntax(Syntax::InvalidUri),
            ),
            (
                "relative-first-contact",
                Reason::IssuerContactSyntax(Syntax::InvalidUri),
            ),
            ("mixed-empty-contact", Reason::IssuerContactRejected),
            ("relative-crl-uri", Reason::CrlUriSyntax(Syntax::InvalidUri)),
            ("escaped-crl-uri", Reason::CrlUriSyntax(Syntax::InvalidUri)),
            ("mixed-crl-uri", Reason::CrlUriSyntax(Syntax::InvalidUri)),
            ("later-crl-uri", Reason::CrlUriSyntax(Syntax::InvalidUri)),
        ] {
            let bytes = syntax_fixture(role, name)?;
            assert_eq!(syntax_reason(role, &bytes)?, Some(reason), "{name}");
        }
    }
    Ok(())
}
#[test]
fn selected_iaca_contact_and_crl_syntax_use_the_same_shared_boundary() -> Result<(), TestError> {
    use mdoc_trust::{IacaProfileErrorReason, verify_mdl_iaca_certificate};
    use ssi_x509::GeneralNameSyntaxErrorReason as Syntax;
    let leaf = include_bytes!("../../../vectors/certificate-details/signer-good.der");
    for (root, expected) in [
        (
            include_bytes!("../../../vectors/certificate-details/iaca-syntax.der").as_slice(),
            None,
        ),
        (
            include_bytes!("../../../vectors/certificate-details/iaca-relative-contact.der")
                .as_slice(),
            Some(Reason::IssuerContactSyntax(Syntax::InvalidUri)),
        ),
        (
            include_bytes!("../../../vectors/certificate-details/iaca-bad-mailbox.der").as_slice(),
            Some(Reason::IssuerContactSyntax(Syntax::InvalidMailbox)),
        ),
        (
            include_bytes!("../../../vectors/certificate-details/iaca-relative-crl.der").as_slice(),
            Some(Reason::CrlUriSyntax(Syntax::InvalidUri)),
        ),
    ] {
        let context = signer_with_root(leaf, root)?;
        assert_eq!(
            verify_mdl_iaca_certificate(&context, mdoc_core::IsoEncodingProfile::Iso2021)
                .err()
                .map(|error| error.reason()),
            expected.map(IacaProfileErrorReason::Details)
        );
    }
    Ok(())
}
