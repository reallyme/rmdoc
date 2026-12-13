// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Actual reader/CA binding and conditional OCSP fields over signed certificates.
mod support;

use mdoc_trust::{
    MAX_READER_OCSP_URI_BYTES, ReaderCaServiceContext, ReaderCaServiceErrorReason,
    ReaderCaServiceProvider, ReaderCredentialError, ReaderCredentialErrorReason,
    ReaderOcspAssessment, ReaderOcspProfile, ReaderOcspRequirement, ReaderServicesError,
    ReaderServicesErrorReason as Reason, ResolvedReaderCredential, SsiCertificateSignatures,
    resolve_ssi_reader_credential, verify_reader_ocsp_profile,
};
use ssi_x509::{ExtendedKeyUsagePurpose, ObjectIdentifier, projections::GeneralNameValue};
use std::sync::atomic::{AtomicUsize, Ordering};
use thiserror::Error;
use zeroize::Zeroizing;

const ROOT: &[u8] = include_bytes!("../../../vectors/reader-credential/root.der");
const MISSING: &[u8] = include_bytes!("../../../vectors/reader-credential/good.der");
const GOOD: &[u8] = include_bytes!("../../../vectors/reader-services/ocsp.der");
const URI: &str = "https://ocsp.example.invalid/reader";
const NOW: u64 = 1_700_000_200;

static_assertions::assert_impl_all!(ReaderOcspProfile<'static>: Send, Sync, zeroize::ZeroizeOnDrop);
static_assertions::assert_not_impl_any!(ReaderOcspProfile<'static>: Clone, Copy, core::fmt::Display);

#[derive(Debug, Error)]
enum TestError {
    #[error("synthetic reader trust configuration failed")]
    Fixture(#[from] support::TestError),
    #[error("synthetic reader credential failed")]
    Credential(#[from] ReaderCredentialError),
    #[error("synthetic conditional certificate profile failed")]
    Services(#[from] ReaderServicesError),
    #[error("synthetic service policy invalid")]
    InvalidFixture,
}

#[derive(Clone, Copy)]
enum Policy {
    Offered,
    NotOffered,
    Unknown,
    Failure(ReaderCaServiceErrorReason),
}
struct Provider<'a> {
    leaf: &'a [u8],
    root: &'a [u8],
    endpoint: Zeroizing<String>,
    policy: Policy,
    calls: AtomicUsize,
}
impl<'a> Provider<'a> {
    fn new(leaf: &'a [u8], endpoint: &str, policy: Policy) -> Self {
        Self {
            leaf,
            root: ROOT,
            endpoint: Zeroizing::new(endpoint.to_owned()),
            policy,
            calls: AtomicUsize::new(0),
        }
    }
}
impl ReaderCaServiceProvider for Provider<'_> {
    fn ocsp_requirement(
        &self,
        context: ReaderCaServiceContext<'_>,
    ) -> Result<ReaderOcspRequirement<'_>, ReaderCaServiceErrorReason> {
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
        match self.policy {
            Policy::Offered => Ok(ReaderOcspRequirement::Offered {
                endpoint: &self.endpoint,
            }),
            Policy::NotOffered => Ok(ReaderOcspRequirement::NotOffered),
            Policy::Unknown => Ok(ReaderOcspRequirement::Unknown),
            Policy::Failure(reason) => Err(reason),
        }
    }
}
fn credential(der: &[u8]) -> Result<ResolvedReaderCredential, TestError> {
    credential_with_chain(&[der.to_vec()])
}
fn credential_with_chain(presented: &[Vec<u8>]) -> Result<ResolvedReaderCredential, TestError> {
    let mut configuration = support::configuration(ROOT, NOW)?;
    configuration.policy.required_leaf_eku_any_of = vec![ExtendedKeyUsagePurpose::Other(
        ObjectIdentifier::parse("1.0.18013.5.1.6").ok_or(TestError::InvalidFixture)?,
    )];
    configuration.policy.require_positive_leaf_serial = true;
    Ok(resolve_ssi_reader_credential(
        presented,
        configuration,
        NOW,
        &SsiCertificateSignatures,
        &support::Status::new(None),
    )?)
}

#[test]
fn policy_receives_immediate_issuing_ca_instead_of_configured_root() -> Result<(), TestError> {
    let leaf = include_bytes!("../../../vectors/reader-services/via-intermediate.der");
    let intermediate = include_bytes!("../../../vectors/reader-services/intermediate.der");
    let credential = credential_with_chain(&[leaf.to_vec(), intermediate.to_vec()])?;
    let mut provider = Provider::new(leaf, URI, Policy::Offered);
    provider.root = intermediate;
    assert_eq!(
        verify_reader_ocsp_profile(&credential, &provider)?.endpoint(),
        Some(URI)
    );
    assert_eq!(
        credential
            .decision()
            .chain()
            .ok_or(TestError::InvalidFixture)?
            .certs
            .len(),
        3
    );
    let root_policy = Provider::new(leaf, URI, Policy::Offered);
    assert_eq!(
        verify_reader_ocsp_profile(&credential, &root_policy)
            .err()
            .map(ReaderServicesError::reason),
        Some(Reason::Provider(ReaderCaServiceErrorReason::Rejected))
    );
    Ok(())
}
fn rejected(der: &[u8], provider: &Provider<'_>, reason: Reason) -> Result<(), TestError> {
    let credential = credential(der)?;
    assert_eq!(
        verify_reader_ocsp_profile(&credential, provider)
            .err()
            .map(ReaderServicesError::reason),
        Some(reason)
    );
    Ok(())
}

#[test]
fn approved_endpoint_uses_actual_selected_leaf_ca_time_and_original_uri() -> Result<(), TestError> {
    let credential = credential(GOOD)?;
    let provider = Provider::new(GOOD, URI, Policy::Offered);
    let profile = verify_reader_ocsp_profile(&credential, &provider)?;
    assert_eq!(
        profile.assessment(),
        ReaderOcspAssessment::RequiredEndpointMatched
    );
    assert!(core::ptr::eq(profile.credential(), &credential));
    let leaf = credential
        .decision()
        .chain()
        .ok_or(TestError::InvalidFixture)?
        .certs
        .first()
        .ok_or(TestError::InvalidFixture)?;
    let original = &leaf
        .profile
        .authority_information_access
        .first()
        .ok_or(TestError::InvalidFixture)?
        .uri;
    let matched = profile.endpoint().ok_or(TestError::InvalidFixture)?;
    assert_eq!(matched, URI);
    assert_eq!(matched.as_ptr(), original.as_ptr());
    assert_eq!(profile.projections().der().as_ptr(), leaf.der.as_ptr());
    assert_eq!(profile.projections().der(), leaf.der.as_slice());
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    assert_eq!(format!("{profile:?}"), "ReaderOcspProfile(REDACTED)");
    assert_eq!(
        format!("{:?}", ReaderOcspRequirement::Offered { endpoint: URI }),
        "ReaderOcspRequirement(REDACTED)"
    );
    Ok(())
}

#[test]
fn all_aia_descriptors_are_considered_with_exact_method_and_endpoint() -> Result<(), TestError> {
    let multiple = include_bytes!("../../../vectors/reader-services/multiple-services.der");
    let credential = credential(multiple)?;
    let provider = Provider::new(multiple, URI, Policy::Offered);
    assert_eq!(
        verify_reader_ocsp_profile(&credential, &provider)?.endpoint(),
        Some(URI)
    );
    for der in [
        MISSING,
        include_bytes!("../../../vectors/reader-services/ca-issuers-only.der"),
        include_bytes!("../../../vectors/reader-services/wrong-ocsp.der"),
    ] {
        rejected(
            der,
            &Provider::new(der, URI, Policy::Offered),
            Reason::RequiredEndpointMissing,
        )?;
    }
    Ok(())
}

#[test]
fn absence_does_not_establish_that_the_condition_is_inapplicable() -> Result<(), TestError> {
    for der in [MISSING, GOOD] {
        rejected(
            der,
            &Provider::new(der, URI, Policy::Unknown),
            Reason::Unassessed,
        )?;
    }
    for reason in [
        ReaderCaServiceErrorReason::Unavailable,
        ReaderCaServiceErrorReason::Unsupported,
        ReaderCaServiceErrorReason::Rejected,
    ] {
        rejected(
            MISSING,
            &Provider::new(MISSING, URI, Policy::Failure(reason)),
            Reason::Provider(reason),
        )?;
    }
    Ok(())
}

#[test]
fn explicit_no_service_permits_other_aia_but_rejects_contradictory_ocsp() -> Result<(), TestError> {
    for der in [
        MISSING,
        include_bytes!("../../../vectors/reader-services/ca-issuers-only.der"),
    ] {
        let credential = credential(der)?;
        let provider = Provider::new(der, URI, Policy::NotOffered);
        let profile = verify_reader_ocsp_profile(&credential, &provider)?;
        assert_eq!(profile.assessment(), ReaderOcspAssessment::NotOffered);
        assert_eq!(profile.endpoint(), None);
    }
    rejected(
        GOOD,
        &Provider::new(GOOD, URI, Policy::NotOffered),
        Reason::ContradictoryPolicy,
    )
}

#[test]
fn approved_uri_is_not_case_folded_normalized_or_taken_from_another_ca() -> Result<(), TestError> {
    for endpoint in [
        "https://OCSP.example.invalid/reader",
        "https://ocsp.example.invalid/%72eader",
        "https://ocsp.example.invalid/reader/",
    ] {
        rejected(
            GOOD,
            &Provider::new(GOOD, endpoint, Policy::Offered),
            Reason::RequiredEndpointMissing,
        )?;
    }
    let mut provider = Provider::new(GOOD, URI, Policy::Offered);
    provider.root = include_bytes!("../../../vectors/reader-credential/foreign-root.der");
    rejected(
        GOOD,
        &provider,
        Reason::Provider(ReaderCaServiceErrorReason::Rejected),
    )?;
    let provider = Provider::new(MISSING, URI, Policy::Offered);
    rejected(
        GOOD,
        &provider,
        Reason::Provider(ReaderCaServiceErrorReason::Rejected),
    )
}

#[test]
fn configured_endpoint_contract_has_exact_boundary_and_control_rejection() -> Result<(), TestError>
{
    let max = include_bytes!("../../../vectors/reader-services/max-endpoint.der");
    let prefix = "https://ocsp.example.invalid/";
    let suffix = MAX_READER_OCSP_URI_BYTES
        .checked_sub(prefix.len())
        .ok_or(TestError::InvalidFixture)?;
    let endpoint = Zeroizing::new(format!("{prefix}{}", "a".repeat(suffix)));
    let credential = credential(max)?;
    let provider = Provider::new(max, &endpoint, Policy::Offered);
    assert_eq!(
        verify_reader_ocsp_profile(&credential, &provider)?
            .endpoint()
            .map(str::len),
        Some(MAX_READER_OCSP_URI_BYTES)
    );
    for endpoint in [
        "".to_owned(),
        "https://ocsp.test/a b".to_owned(),
        "https://ocsp.test/é".to_owned(),
        "https://ocsp.test/a\n".to_owned(),
        "relative/ocsp".to_owned(),
        "https://ocsp.test/%ZZ".to_owned(),
        "https:///ocsp".to_owned(),
        "a".repeat(
            MAX_READER_OCSP_URI_BYTES
                .checked_add(1)
                .ok_or(TestError::InvalidFixture)?,
        ),
    ] {
        let endpoint = Zeroizing::new(endpoint);
        rejected(
            GOOD,
            &Provider::new(GOOD, &endpoint, Policy::Offered),
            Reason::ProviderContract,
        )?;
    }
    Ok(())
}

#[test]
fn critical_aia_is_rejected_by_existing_credential_policy_before_service_assessment()
-> Result<(), TestError> {
    let der = include_bytes!("../../../vectors/reader-services/critical-aia.der");
    assert!(matches!(credential(der), Err(TestError::Credential(error))
        if error.reason() == ReaderCredentialErrorReason::ExtensionRejected));
    Ok(())
}

#[test]
fn a_matching_uri_cannot_hide_another_invalid_ocsp_location() -> Result<(), TestError> {
    for der in [
        include_bytes!("../../../vectors/reader-services/mixed-non-uri-ocsp.der").as_slice(),
        include_bytes!("../../../vectors/reader-services/mixed-non-uri-ocsp-last.der").as_slice(),
        include_bytes!("../../../vectors/reader-services/mixed-empty-uri-ocsp.der").as_slice(),
        include_bytes!("../../../vectors/reader-services/non-uri-ocsp.der").as_slice(),
        include_bytes!("../../../vectors/reader-services/empty-uri-ocsp.der").as_slice(),
    ] {
        rejected(
            der,
            &Provider::new(der, URI, Policy::Offered),
            Reason::InvalidAccessLocation,
        )?;
    }
    Ok(())
}

#[test]
fn a_non_uri_ocsp_method_still_contradicts_not_offered_policy() -> Result<(), TestError> {
    for der in [
        include_bytes!("../../../vectors/reader-services/non-uri-ocsp.der").as_slice(),
        include_bytes!("../../../vectors/reader-services/empty-uri-ocsp.der").as_slice(),
        include_bytes!("../../../vectors/reader-services/mixed-non-uri-ocsp.der").as_slice(),
        include_bytes!("../../../vectors/reader-services/mixed-non-uri-ocsp-last.der").as_slice(),
        include_bytes!("../../../vectors/reader-services/mixed-empty-uri-ocsp.der").as_slice(),
    ] {
        rejected(
            der,
            &Provider::new(der, URI, Policy::NotOffered),
            Reason::ContradictoryPolicy,
        )?;
    }
    Ok(())
}

#[test]
fn unknown_methods_and_repeated_valid_descriptors_remain_in_source_order() -> Result<(), TestError>
{
    for (der, count) in [
        (
            include_bytes!("../../../vectors/reader-services/unknown-method-and-ocsp.der")
                .as_slice(),
            2,
        ),
        (
            include_bytes!("../../../vectors/reader-services/repeated-ocsp.der").as_slice(),
            2,
        ),
        (
            include_bytes!("../../../vectors/reader-services/directory-method-and-ocsp.der")
                .as_slice(),
            2,
        ),
    ] {
        let credential = credential(der)?;
        let provider = Provider::new(der, URI, Policy::Offered);
        let profile = verify_reader_ocsp_profile(&credential, &provider)?;
        let descriptions = profile
            .projections()
            .authority_information_access()
            .ok_or(TestError::InvalidFixture)?
            .access_descriptions();
        assert_eq!(descriptions.len(), count);
        let last = descriptions.last().ok_or(TestError::InvalidFixture)?;
        assert_eq!(
            last.access_method().content(),
            [0x2b, 6, 1, 5, 5, 7, 0x30, 1]
        );
        assert!(matches!(last.access_location().value(),
            GeneralNameValue::UniformResourceIdentifier(uri) if uri.as_str() == URI));
        let first = descriptions.first().ok_or(TestError::InvalidFixture)?;
        match first.access_location().value() {
            GeneralNameValue::DirectoryName(name) => {
                assert_eq!(first.access_method().content(), [0x2a, 3, 4]);
                let attribute = name
                    .rdns()
                    .first()
                    .ok_or(TestError::InvalidFixture)?
                    .attributes()
                    .first()
                    .ok_or(TestError::InvalidFixture)?;
                assert_eq!(attribute.value().encoding().tag_number, 30);
                assert_eq!(attribute.decoded().text(), Some("Synthetic AIA directory"));
            }
            GeneralNameValue::DnsName(name) => {
                assert_eq!(first.access_method().content(), [0x2a, 3, 4]);
                assert_eq!(name.as_str(), "other.example.invalid");
            }
            GeneralNameValue::UniformResourceIdentifier(uri) => {
                assert_eq!(
                    first.access_method().content(),
                    last.access_method().content()
                );
                assert_eq!(uri.as_str(), URI);
            }
            _ => return Err(TestError::InvalidFixture),
        }
        let diagnostic = format!("{:?}", profile.projections());
        assert!(!diagnostic.contains("Synthetic"));
        assert!(!diagnostic.contains("example.invalid"));
    }
    Ok(())
}

#[test]
fn unrelated_non_uri_access_method_is_preserved_without_ocsp_semantics() -> Result<(), TestError> {
    let der = include_bytes!("../../../vectors/reader-services/unknown-method-non-uri.der");
    let credential = credential(der)?;
    let provider = Provider::new(der, URI, Policy::NotOffered);
    let profile = verify_reader_ocsp_profile(&credential, &provider)?;
    let description = profile
        .projections()
        .authority_information_access()
        .ok_or(TestError::InvalidFixture)?
        .access_descriptions()
        .first()
        .ok_or(TestError::InvalidFixture)?;
    assert_eq!(profile.assessment(), ReaderOcspAssessment::NotOffered);
    assert_eq!(description.access_method().content(), [0x2a, 3, 4]);
    assert!(matches!(description.access_location().value(),
        GeneralNameValue::DnsName(name) if name.as_str() == "other.example.invalid"));
    rejected(
        der,
        &Provider::new(der, URI, Policy::Offered),
        Reason::RequiredEndpointMissing,
    )
}

#[test]
fn excess_descriptors_fail_before_deployment_service_policy() {
    let der = include_bytes!("../../../vectors/reader-services/too-many-descriptions.der");
    assert!(matches!(credential(der), Err(TestError::Credential(error))
        if error.reason() == ReaderCredentialErrorReason::SubjectRejected));
}

#[test]
fn maximum_shared_descriptor_count_remains_accepted() -> Result<(), TestError> {
    let der = include_bytes!("../../../vectors/reader-services/max-descriptions.der");
    let credential = credential(der)?;
    let provider = Provider::new(der, URI, Policy::Offered);
    let profile = verify_reader_ocsp_profile(&credential, &provider)?;
    let descriptions = profile
        .projections()
        .authority_information_access()
        .ok_or(TestError::InvalidFixture)?
        .access_descriptions();
    assert_eq!(descriptions.len(), 64);
    Ok(())
}

#[test]
fn every_advertised_ocsp_uri_requires_syntax_even_after_an_approved_match() -> Result<(), TestError>
{
    for der in [
        include_bytes!("../../../vectors/reader-services/relative-ocsp.der").as_slice(),
        include_bytes!("../../../vectors/reader-services/escaped-ocsp.der").as_slice(),
        include_bytes!("../../../vectors/reader-services/mixed-relative-ocsp.der").as_slice(),
        include_bytes!("../../../vectors/reader-services/relative-first-ocsp.der").as_slice(),
        include_bytes!("../../../vectors/reader-services/mixed-escaped-ocsp.der").as_slice(),
    ] {
        rejected(
            der,
            &Provider::new(der, URI, Policy::Offered),
            Reason::AccessLocationSyntax(ssi_x509::GeneralNameSyntaxErrorReason::InvalidUri),
        )?;
        rejected(
            der,
            &Provider::new(der, URI, Policy::NotOffered),
            Reason::ContradictoryPolicy,
        )?;
        rejected(
            der,
            &Provider::new(der, URI, Policy::Unknown),
            Reason::Unassessed,
        )?;
    }
    Ok(())
}

#[test]
fn certificate_authority_constraints_apply_to_every_original_ocsp_location() -> Result<(), TestError>
{
    for der in [
        include_bytes!("../../../vectors/reader-services/authority-ocsp.der").as_slice(),
        include_bytes!("../../../vectors/reader-services/mixed-authority-ocsp.der").as_slice(),
    ] {
        rejected(
            der,
            &Provider::new(der, URI, Policy::Offered),
            Reason::AccessLocationSyntax(
                ssi_x509::GeneralNameSyntaxErrorReason::InvalidUriAuthority,
            ),
        )?;
    }
    Ok(())
}
