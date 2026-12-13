// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    DeviceRequestPlan, DocumentRequestId, DocumentRequestInfo, ReaderError, RequestExtensions,
    RequestInfoErrorReason as Reason, RequestPlanProfile,
};
use zeroize::ZeroizeOnDrop;

/// Optional request metadata retaining every actual plan and input owner.
/// Arrays may be empty; explicit 2021 empty document-info maps remain distinguishable
/// from omitted maps. Device extensions require the draft and a nonempty enclosing
/// DeviceRequestInfo. No use-case or extension key is silently omitted.
///
/// ```compile_fail
/// use mdoc_core::{DeviceRequestPlan, DocumentRequestInfo, ReaderError, RequestInformation};
/// fn invalid<'a>(
///     plan: &'a DeviceRequestPlan<'a>,
///     info: DocumentRequestInfo<'a>,
/// ) -> Result<RequestInformation<'a>, ReaderError> {
///     let documents = [info];
///     RequestInformation::new(plan, &documents, None)
/// }
/// ```
pub struct RequestInformation<'a> {
    plan: &'a DeviceRequestPlan<'a>,
    documents: &'a [DocumentRequestInfo<'a>],
    device_extensions: Option<&'a RequestExtensions<'a>>,
}
impl ZeroizeOnDrop for RequestInformation<'_> {}
impl<'a> RequestInformation<'a> {
    /// Validate exact-array context and each optional extension map.
    /// # Errors
    /// Return fixed duplicate, context, profile or reserved-key reasons.
    pub fn new(
        plan: &'a DeviceRequestPlan<'a>,
        documents: &'a [DocumentRequestInfo<'a>],
        device_extensions: Option<&'a RequestExtensions<'a>>,
    ) -> Result<Self, ReaderError> {
        if documents.len() > plan.documents().len() {
            return Err(Reason::ResourceLimit.into());
        }
        for (index, document) in documents.iter().enumerate() {
            if !core::ptr::eq(document.request_plan(), plan) {
                return Err(Reason::ContextMismatch.into());
            }
            if documents
                .iter()
                .take(index)
                .any(|previous| previous.document_id() == document.document_id())
            {
                return Err(Reason::DuplicateDocument.into());
            }
        }
        if let Some(extensions) = device_extensions {
            if plan.profile() != RequestPlanProfile::Edition2Draft {
                return Err(Reason::DraftProfileRequired.into());
            }
            extensions.check(plan.profile().encoding_profile(), &["useCases"])?;
            if extensions.entries().is_empty() && plan.use_cases().is_none() {
                return Err(Reason::EmptyDeviceInfo.into());
            }
        }
        Ok(Self {
            plan,
            documents,
            device_extensions,
        })
    }
    /// Borrow the exact underlying selection plan.
    #[must_use]
    pub const fn request_plan(&self) -> &'a DeviceRequestPlan<'a> {
        self.plan
    }
    /// Borrow per-document information entries in original metadata order.
    #[must_use]
    pub const fn documents(&self) -> &'a [DocumentRequestInfo<'a>] {
        self.documents
    }
    /// Borrow optional device-level application extension entries.
    #[must_use]
    pub const fn device_extensions(&self) -> Option<&'a RequestExtensions<'a>> {
        self.device_extensions
    }
    /// Version implied by the actual selected wire fields, not an approximate plan.
    #[must_use]
    pub const fn wire_version(&self) -> &'static str {
        if self.device_extensions.is_some() {
            "1.1"
        } else {
            self.plan.wire_version()
        }
    }
    pub(crate) fn document(&self, id: DocumentRequestId) -> Option<&DocumentRequestInfo<'a>> {
        self.documents
            .iter()
            .find(|document| document.document_id() == id)
    }
}
impl core::fmt::Debug for RequestInformation<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RequestInformation(REDACTED)")
    }
}
