// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    DeviceRequestPlan, DocumentElementAlternatives, DocumentRequestId, EncryptionParametersBytes,
    ReaderError, RequestExtensions, RequestInfoErrorReason as Reason, RequestPlanProfile,
};
use zeroize::ZeroizeOnDrop;

/// Local accepted-issuer filter count, not an ISO limit.
pub const MAX_REQUEST_ISSUER_IDENTIFIERS: usize = 32;
/// Local key-identifier byte budget, not a prescribed digest algorithm/length.
pub const MAX_REQUEST_ISSUER_IDENTIFIER_BYTES: usize = 1024;
const RESERVED_DOCUMENT_KEYS: &[&str] = &[
    "alternativeDataElements",
    "issuerIdentifiers",
    "uniqueDocSetRequired",
    "maximumResponseSize",
    "zkRequest",
    "docResponseEncryption",
];

/// Borrowed authority-key-identifier filter from DIS 10.2.4.
/// A filter is a request preference; it is not a validated issuer or trust anchor.
pub struct RequestedIssuerIdentifier<'a> {
    bytes: &'a [u8],
}
impl ZeroizeOnDrop for RequestedIssuerIdentifier<'_> {}
impl<'a> RequestedIssuerIdentifier<'a> {
    /// Apply the reader's nonempty local length bound without fixing a hash suite.
    /// # Errors
    /// Return a fixed length reason for empty or oversized filter material.
    pub fn new(bytes: &'a [u8]) -> Result<Self, ReaderError> {
        if bytes.is_empty() || bytes.len() > MAX_REQUEST_ISSUER_IDENTIFIER_BYTES {
            return Err(Reason::IssuerIdentifierLength.into());
        }
        Ok(Self { bytes })
    }
    /// Borrow exact keyIdentifier content bytes, without ASN.1 wrapper or hashing.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
}
impl core::fmt::Debug for RequestedIssuerIdentifier<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RequestedIssuerIdentifier(REDACTED)")
    }
}

/// Explicit optional request fields. No default enables retention or authentication.
/// All identifying data remains borrowed; the bool/byte-count hints are public
/// request policy. Encryption is selected through the dedicated constructor.
#[derive(Default)]
pub struct DocumentRequestOptions<'a> {
    /// Existing alternatives bound to this actual plan and request-array position.
    pub alternatives: Option<&'a DocumentElementAlternatives<'a>>,
    /// Accepted issuer AKI values; a present list must be nonempty and unique.
    pub issuer_identifiers: Option<&'a [RequestedIssuerIdentifier<'a>]>,
    /// None preserves the draft's undefined multiple-response expectation.
    pub unique_document_set_required: Option<bool>,
    /// Literal unencrypted DeviceResponse byte hint; zero is not silently changed.
    pub maximum_response_size: Option<u64>,
    /// Application Ext entries at this declared document-info extension point.
    pub extensions: Option<&'a RequestExtensions<'a>>,
}

/// Non-forgeable optional document metadata for one exact indexed request.
/// This carries generation/schema checks, not request satisfaction or verification.
pub struct DocumentRequestInfo<'a> {
    plan: &'a DeviceRequestPlan<'a>,
    document_id: DocumentRequestId,
    options: DocumentRequestOptions<'a>,
    encryption: Option<&'a EncryptionParametersBytes<'a>>,
}
impl ZeroizeOnDrop for DocumentRequestInfo<'_> {}
impl<'a> DocumentRequestInfo<'a> {
    /// Bind all selected metadata to the actual plan/index and wire profile.
    /// 2021 permits empty requestInfo; DIS 10.2.4 requires a nonempty map.
    /// # Errors
    /// Return fixed context, index, profile, reserved-key, duplicate or limit reasons.
    pub fn new(
        plan: &'a DeviceRequestPlan<'a>,
        document_id: DocumentRequestId,
        options: DocumentRequestOptions<'a>,
    ) -> Result<Self, ReaderError> {
        Self::build(plan, document_id, options, None)
    }

    /// Include the original draft encryption parameters for this exact document request.
    /// # Errors
    /// Returns fixed index, context, profile or metadata errors.
    pub fn with_response_encryption(
        plan: &'a DeviceRequestPlan<'a>,
        document_id: DocumentRequestId,
        options: DocumentRequestOptions<'a>,
        encryption: &'a EncryptionParametersBytes<'a>,
    ) -> Result<Self, ReaderError> {
        Self::build(plan, document_id, options, Some(encryption))
    }

    fn build(
        plan: &'a DeviceRequestPlan<'a>,
        document_id: DocumentRequestId,
        options: DocumentRequestOptions<'a>,
        encryption: Option<&'a EncryptionParametersBytes<'a>>,
    ) -> Result<Self, ReaderError> {
        plan.document(document_id)?;
        let known = encryption.is_some()
            || options.alternatives.is_some()
            || options.issuer_identifiers.is_some()
            || options.unique_document_set_required.is_some()
            || options.maximum_response_size.is_some();
        if plan.profile() == RequestPlanProfile::Iso2021 && known {
            return Err(Reason::DraftProfileRequired.into());
        }
        if let Some(alternatives) = options.alternatives
            && (!core::ptr::eq(alternatives.request_plan(), plan)
                || alternatives.document_id() != document_id)
        {
            return Err(Reason::ContextMismatch.into());
        }
        if let Some(issuers) = options.issuer_identifiers {
            if issuers.is_empty() {
                return Err(Reason::EmptyIssuerIdentifiers.into());
            }
            if issuers.len() > MAX_REQUEST_ISSUER_IDENTIFIERS {
                return Err(Reason::ResourceLimit.into());
            }
            for (index, issuer) in issuers.iter().enumerate() {
                if issuers
                    .iter()
                    .take(index)
                    .any(|previous| previous.bytes == issuer.bytes)
                {
                    return Err(Reason::DuplicateIssuerIdentifier.into());
                }
            }
        }
        if let Some(extensions) = options.extensions {
            extensions.check(plan.profile().encoding_profile(), RESERVED_DOCUMENT_KEYS)?;
        }
        let extension_present = options
            .extensions
            .is_some_and(|entries| !entries.entries().is_empty());
        if plan.profile() == RequestPlanProfile::Edition2Draft && !known && !extension_present {
            return Err(Reason::EmptyDocumentInfo.into());
        }
        Ok(Self {
            plan,
            document_id,
            options,
            encryption,
        })
    }
    /// Borrow the exact plan object; equal copied plans are not interchangeable.
    #[must_use]
    pub const fn request_plan(&self) -> &'a DeviceRequestPlan<'a> {
        self.plan
    }
    /// Return the bound original request-array position.
    #[must_use]
    pub const fn document_id(&self) -> DocumentRequestId {
        self.document_id
    }
    /// Borrow the original parameters emitted in this document request.
    #[must_use]
    pub const fn response_encryption(&self) -> Option<&'a EncryptionParametersBytes<'a>> {
        self.encryption
    }
    /// Borrow all explicit options after their profile/source validation.
    #[must_use]
    pub const fn options(&self) -> &DocumentRequestOptions<'a> {
        &self.options
    }
}
impl core::fmt::Debug for DocumentRequestInfo<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DocumentRequestInfo(REDACTED)")
    }
}
