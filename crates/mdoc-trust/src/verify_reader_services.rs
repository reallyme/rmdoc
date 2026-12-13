// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    ReaderCaServiceErrorReason, ReaderServicesError, ReaderServicesErrorReason as Reason,
    ResolvedReaderCredential,
};
use ssi_x509::{
    AuthorityAccessMethod, X509Certificate,
    projections::{CertificateProjections, GeneralNameValue, project_certificate},
    validate_certificate_general_name_uri,
};
use zeroize::ZeroizeOnDrop;

const OCSP_ACCESS_METHOD_OID: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 1];

/// Local configuration budget for a selected OCSP endpoint, not an ISO URI limit.
pub const MAX_READER_OCSP_URI_BYTES: usize = 2048;

/// Actual immutable credential and issuing-CA inputs for trusted service policy.
/// This view is constructed only from a resolved reader's selected SSI path.
pub struct ReaderCaServiceContext<'a> {
    leaf: &'a X509Certificate,
    issuer: &'a X509Certificate,
    evaluated_at: u64,
}
impl<'a> ReaderCaServiceContext<'a> {
    pub(crate) fn from_credential(
        credential: &'a ResolvedReaderCredential,
    ) -> Result<Self, ReaderServicesError> {
        let chain = credential
            .decision()
            .chain()
            .ok_or(Reason::CredentialContext)?;
        Ok(Self {
            leaf: chain.certs.first().ok_or(Reason::CredentialContext)?,
            issuer: chain.certs.get(1).ok_or(Reason::CredentialContext)?,
            evaluated_at: credential.evaluated_at(),
        })
    }

    /// Borrow the actual reader certificate, never a caller replacement.
    #[must_use]
    pub const fn reader_certificate(&self) -> &'a X509Certificate {
        self.leaf
    }
    /// Borrow its actual immediate issuing CA from the selected path.
    #[must_use]
    pub const fn issuing_ca(&self) -> &'a X509Certificate {
        self.issuer
    }
    /// Return the credential's trusted presentation/status evaluation snapshot.
    #[must_use]
    pub const fn evaluated_at(&self) -> u64 {
        self.evaluated_at
    }
}
impl core::fmt::Debug for ReaderCaServiceContext<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReaderCaServiceContext(REDACTED)")
    }
}

/// Explicit issuing-CA service-profile knowledge supplied by trusted deployment.
/// Operational outage is a provider/status failure, never `NotOffered`.
pub enum ReaderOcspRequirement<'a> {
    /// The issuing profile offers OCSP; this is a corresponding approved service
    /// URI. The provider validates URI syntax and selects the applicable service.
    Offered {
        /// Borrow the approved exact URI from protected deployment configuration.
        endpoint: &'a str,
    },
    /// Authoritative issuing-profile policy says no OCSP service is offered.
    /// Absence of certificate AIA alone cannot establish this classification.
    NotOffered,
    /// The trusted source cannot determine whether the condition applies.
    Unknown,
}
impl core::fmt::Debug for ReaderOcspRequirement<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReaderOcspRequirement(REDACTED)")
    }
}

/// Issuing-authority classification from authoritative deployment configuration.
/// This is conditional-field policy, not a complete IACA profile or trust receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReaderIssuingAuthorityKind {
    /// The actual issuing CA is configured as an ISO IACA.
    Iaca,
    /// The actual issuing CA belongs to another reader-CA issuing profile.
    OtherReaderCa,
    /// The trusted source cannot determine which condition applies.
    Unknown,
}

/// Trusted deployment policy for the actual immutable reader and issuing CA.
/// No service or issuing-role conclusion may be inferred from absent metadata.
/// The adapter establishes the issuing profile for the supplied actual leaf,
/// immediate issuing CA and evaluation snapshot. Certificate status checking
/// remains a separate required SSI service; this API never makes network calls.
pub trait ReaderCaServiceProvider: Send + Sync {
    /// Classify the actual issuing CA for Table B.6's conditional contact field.
    /// Existing providers fail closed until this additional contract is supported.
    /// # Errors
    /// Return a fixed unavailable, unsupported or rejected policy-source reason.
    fn issuing_authority_kind(
        &self,
        _context: ReaderCaServiceContext<'_>,
    ) -> Result<ReaderIssuingAuthorityKind, ReaderCaServiceErrorReason> {
        Err(ReaderCaServiceErrorReason::Unsupported)
    }

    /// Assess whether this issuing profile offers OCSP and select its approved URI.
    /// Provider-owned identifying data must have a protected destruction model.
    /// # Errors
    /// Return a fixed unavailable, unsupported or rejected policy-source reason.
    fn ocsp_requirement(
        &self,
        context: ReaderCaServiceContext<'_>,
    ) -> Result<ReaderOcspRequirement<'_>, ReaderCaServiceErrorReason>;
}

/// Result of the conditional OCSP field check, distinct from revocation status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReaderOcspAssessment {
    /// Actual certificate AIA includes the approved issuing-CA OCSP URI.
    RequiredEndpointMatched,
    /// Explicit policy says OCSP is not offered; no original OCSP method contradicts it.
    NotOffered,
}

/// Sealed conditional field receipt tied to the actual credential and policy owner.
/// This is not complete Annex B, good revocation status, or a signed reader request.
pub struct ReaderOcspProfile<'a> {
    credential: &'a ResolvedReaderCredential,
    _provider: &'a dyn ReaderCaServiceProvider,
    assessment: ReaderOcspAssessment,
    endpoint: Option<&'a str>,
    view: CertificateProjections<'a>,
}
impl ZeroizeOnDrop for ReaderOcspProfile<'_> {}
impl ReaderOcspProfile<'_> {
    /// Borrow the exact credential whose selected certificate supplied these fields.
    #[must_use]
    pub const fn credential(&self) -> &ResolvedReaderCredential {
        self.credential
    }
    /// Return the explicit conditional field assessment.
    #[must_use]
    pub const fn assessment(&self) -> ReaderOcspAssessment {
        self.assessment
    }
    /// Borrow every original descriptor, including unknown methods and non-URI names.
    /// Decoded identifying text remains protected by the shared projection owner.
    ///
    /// ```compile_fail
    /// use mdoc_trust::{
    ///     ReaderCaServiceProvider, ReaderServicesError, ResolvedReaderCredential,
    ///     verify_reader_ocsp_profile,
    /// };
    /// use ssi_x509::projections::CertificateProjections;
    /// fn invalid<'a>(
    ///     credential: &'a ResolvedReaderCredential,
    ///     provider: &'a dyn ReaderCaServiceProvider,
    /// ) -> Result<&'a CertificateProjections<'a>, ReaderServicesError> {
    ///     let receipt = verify_reader_ocsp_profile(credential, provider)?;
    ///     Ok(receipt.projections())
    /// }
    /// ```
    #[must_use]
    pub const fn projections(&self) -> &CertificateProjections<'_> {
        &self.view
    }
    /// Borrow the matched original certificate URI without copying or normalization.
    #[must_use]
    pub const fn endpoint(&self) -> Option<&str> {
        self.endpoint
    }
}
impl core::fmt::Debug for ReaderOcspProfile<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReaderOcspProfile(REDACTED)")
    }
}

/// Enforce the reader profile's conditional OCSP descriptor under explicit policy.
/// 2021 B.1.7 / DIS B.1.5 Table B.6 require a noncritical AIA with the
/// corresponding OCSP URI when the issuing CA offers that service. The sealed
/// credential has already enforced extension criticality and required SSI status.
/// No service condition is inferred from absence, and no URI/status engine is added.
/// Exact correspondence to an approved configured URI is deployment policy.
///
/// ```compile_fail
/// use mdoc_trust::{
///     ReaderCaServiceProvider, ReaderOcspProfile, ResolvedReaderCredential,
///     verify_reader_ocsp_profile,
/// };
/// fn invalid<'a>(
///     credential: ResolvedReaderCredential,
///     provider: &'a dyn ReaderCaServiceProvider,
/// ) -> Option<ReaderOcspProfile<'a>> {
///     verify_reader_ocsp_profile(&credential, provider).ok()
/// }
/// ```
/// # Errors
/// Return fixed provider, unassessed, configuration, missing or contradictory URI
/// reasons. None of these outcomes substitutes for SSI certificate status.
pub fn verify_reader_ocsp_profile<'a>(
    credential: &'a ResolvedReaderCredential,
    provider: &'a dyn ReaderCaServiceProvider,
) -> Result<ReaderOcspProfile<'a>, ReaderServicesError> {
    let context = ReaderCaServiceContext::from_credential(credential)?;
    let leaf = context.leaf;
    let requirement = provider.ocsp_requirement(context)?;
    let view = project_certificate(&leaf.der)?;
    let descriptors = view
        .authority_information_access()
        .map_or(&[][..], |access| access.access_descriptions());
    let (assessment, endpoint) = match requirement {
        ReaderOcspRequirement::Offered { endpoint } => {
            if endpoint.is_empty()
                || endpoint.len() > MAX_READER_OCSP_URI_BYTES
                || !endpoint.is_ascii()
                || endpoint.bytes().any(|byte| byte <= b' ' || byte == 0x7f)
            {
                return Err(Reason::ProviderContract.into());
            }
            validate_certificate_general_name_uri(endpoint)
                .map_err(|_| Reason::ProviderContract)?;
            let mut matched = false;
            // 2021 B.1.7 / DIS B.1.5 Table B.6 permits other access
            // methods, but every OCSP descriptor must use a URI. Keep scanning
            // after a match so a later invalid GeneralName cannot be hidden.
            for description in descriptors {
                if description.access_method().content() != OCSP_ACCESS_METHOD_OID {
                    continue;
                }
                let GeneralNameValue::UniformResourceIdentifier(uri) =
                    description.access_location().value()
                else {
                    return Err(Reason::InvalidAccessLocation.into());
                };
                if uri.as_str().is_empty() {
                    return Err(Reason::InvalidAccessLocation.into());
                }
                validate_certificate_general_name_uri(uri.as_str())
                    .map_err(|error| Reason::AccessLocationSyntax(error.reason()))?;
                matched |= uri.as_str() == endpoint;
            }
            if !matched {
                return Err(Reason::RequiredEndpointMissing.into());
            }
            // Validation uses the complete original descriptors. Borrow the
            // already protected decoded URI to preserve the endpoint API's
            // lifetime without copying identifying certificate content.
            let matching = leaf
                .profile
                .authority_information_access
                .iter()
                .find(|description| {
                    description.method == AuthorityAccessMethod::Ocsp && description.uri == endpoint
                })
                .ok_or(Reason::CredentialContext)?;
            (
                ReaderOcspAssessment::RequiredEndpointMatched,
                Some(matching.uri.as_str()),
            )
        }
        ReaderOcspRequirement::NotOffered => {
            // This is a local consistency rule: encoded OCSP advertising and
            // trusted issuing-profile knowledge must not contradict one another.
            if descriptors
                .iter()
                .any(|description| description.access_method().content() == OCSP_ACCESS_METHOD_OID)
            {
                return Err(Reason::ContradictoryPolicy.into());
            }
            (ReaderOcspAssessment::NotOffered, None)
        }
        ReaderOcspRequirement::Unknown => return Err(Reason::Unassessed.into()),
    };
    Ok(ReaderOcspProfile {
        credential,
        _provider: provider,
        assessment,
        endpoint,
        view,
    })
}
