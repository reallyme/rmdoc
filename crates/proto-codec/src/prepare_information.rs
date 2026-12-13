// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::{
    DeviceRequestPlan, DocumentElementAlternatives, DocumentRequestId, DocumentRequestInfo,
    DocumentRequestOptions, ElementAlternativeRule, ElementAlternativeSet,
    EncryptionParametersBytes, IsoEncodingProfile, MAX_ENCRYPTION_PARAMETERS_BYTES,
    MAX_REQUEST_EXTENSIONS, MAX_REQUEST_ISSUER_IDENTIFIERS, MAX_REQUEST_PLAN_DOCUMENTS,
    RequestExtension, RequestExtensions, RequestInformation, RequestedIssuerIdentifier,
};

use crate::RequestError;
use crate::create_alternatives::{
    RuleInput, RuleReferences, bind_rules, borrow_alternative_sets, borrow_references, copy_rules,
};
use crate::create_selection::collect_bounded;
use crate::define_request_error::from_core;
use crate::v1::{EncodeRequest, Extensions, RequestErrorReason as Reason};

fn borrow_extensions(
    extensions: &Extensions,
    profile: IsoEncodingProfile,
) -> Result<Vec<RequestExtension<'_>>, RequestError> {
    collect_bounded(extensions.entries.iter(), MAX_REQUEST_EXTENSIONS, |entry| {
        RequestExtension::new(&entry.key, &entry.value_cbor, profile).map_err(from_core)
    })
}

struct DocumentInfoInput<'a> {
    index: DocumentRequestId,
    rules: Option<Vec<RuleInput>>,
    issuers: Option<Vec<RequestedIssuerIdentifier<'a>>>,
    extensions: Option<Vec<RequestExtension<'a>>>,
    unique_set: Option<bool>,
    maximum_size: Option<u64>,
    response_encryption: Option<EncryptionParametersBytes<'a>>,
}

fn copy_document_info(
    request: &EncodeRequest,
    profile: IsoEncodingProfile,
) -> Result<Vec<DocumentInfoInput<'_>>, RequestError> {
    let items = collect_bounded(
        request.documents.iter().enumerate(),
        MAX_REQUEST_PLAN_DOCUMENTS,
        |(index, document)| {
            let Some(info) = document.information.as_option() else {
                return Ok(None);
            };
            let index =
                DocumentRequestId::new(u64::try_from(index).map_err(|_| Reason::InputLimit)?);
            let rules = info.alternatives.as_option().map(copy_rules).transpose()?;
            let issuers = info
                .issuer_identifiers
                .as_option()
                .map(|issuers| {
                    collect_bounded(
                        issuers.identifiers.iter(),
                        MAX_REQUEST_ISSUER_IDENTIFIERS,
                        |id| RequestedIssuerIdentifier::new(id).map_err(from_core),
                    )
                })
                .transpose()?;
            let extensions = info
                .extensions
                .as_option()
                .map(|entries| borrow_extensions(entries, profile))
                .transpose()?;
            let response_encryption = info
                .response_encryption
                .as_option()
                .map(|encryption| {
                    if profile != IsoEncodingProfile::Edition2Draft {
                        return Err(Reason::IncompatibleProfile.into());
                    }
                    EncryptionParametersBytes::parse::<MAX_ENCRYPTION_PARAMETERS_BYTES>(
                        &encryption.tagged_encryption_parameters_cbor,
                    )
                    .map_err(from_core)
                })
                .transpose()?;
            Ok(Some(DocumentInfoInput {
                index,
                rules,
                issuers,
                extensions,
                unique_set: info.unique_document_set_required,
                maximum_size: info.maximum_response_size,
                response_encryption,
            }))
        },
    )?;
    // The index was assigned before filtering so sparse metadata binds to the
    // original document array, including repeated document types.
    let mut present = Vec::new();
    present
        .try_reserve_exact(items.len())
        .map_err(|_| Reason::AllocationFailed)?;
    present.extend(items.into_iter().flatten());
    Ok(present)
}

struct DocumentReferences<'a> {
    rules: Option<Vec<RuleReferences<'a>>>,
    extensions: Option<RequestExtensions<'a>>,
}

fn borrow_document_info<'a>(
    inputs: &'a [DocumentInfoInput<'a>],
    profile: IsoEncodingProfile,
) -> Result<Vec<DocumentReferences<'a>>, RequestError> {
    collect_bounded(inputs.iter(), MAX_REQUEST_PLAN_DOCUMENTS, |input| {
        let rules = input.rules.as_deref().map(borrow_references).transpose()?;
        let extensions = input
            .extensions
            .as_deref()
            .map(|entries| RequestExtensions::new(entries, profile).map_err(from_core))
            .transpose()?;
        Ok(DocumentReferences { rules, extensions })
    })
}

type DocumentSets<'a> = Option<Vec<Vec<ElementAlternativeSet<'a>>>>;
type DocumentRules<'a> = Option<Vec<ElementAlternativeRule<'a>>>;

fn bind_document_rules<'a>(
    plan: &'a DeviceRequestPlan<'a>,
    inputs: &'a [DocumentInfoInput<'a>],
    references: &'a [DocumentReferences<'a>],
    sets: &'a [DocumentSets<'a>],
) -> Result<Vec<DocumentRules<'a>>, RequestError> {
    collect_bounded(
        inputs.iter().zip(references).zip(sets),
        MAX_REQUEST_PLAN_DOCUMENTS,
        |((input, references), sets)| {
            let Some((rules, sets)) = references.rules.as_deref().zip(sets.as_deref()) else {
                return Ok(None);
            };
            let document = plan.document(input.index).map_err(from_core)?;
            bind_rules(document, rules, sets).map(Some)
        },
    )
}

pub(crate) fn with_information<'a, T>(
    request: &'a EncodeRequest,
    plan: &'a DeviceRequestPlan<'a>,
    profile: IsoEncodingProfile,
    encode: impl FnOnce(&RequestInformation<'_>) -> Result<T, RequestError>,
) -> Result<T, RequestError> {
    let inputs = copy_document_info(request, profile)?;
    let references = borrow_document_info(&inputs, profile)?;
    let sets = collect_bounded(references.iter(), MAX_REQUEST_PLAN_DOCUMENTS, |reference| {
        reference
            .rules
            .as_deref()
            .map(borrow_alternative_sets)
            .transpose()
    })?;
    let rules = bind_document_rules(plan, &inputs, &references, &sets)?;
    let alternatives = collect_bounded(
        inputs.iter().zip(&rules),
        MAX_REQUEST_PLAN_DOCUMENTS,
        |(input, rules)| {
            rules
                .as_deref()
                .map(|rules| {
                    DocumentElementAlternatives::new(plan, input.index, rules).map_err(from_core)
                })
                .transpose()
        },
    )?;
    let documents = collect_bounded(
        inputs.iter().zip(&references).zip(&alternatives),
        MAX_REQUEST_PLAN_DOCUMENTS,
        |((input, reference), alternative)| {
            let options = DocumentRequestOptions {
                alternatives: alternative.as_ref(),
                issuer_identifiers: input.issuers.as_deref(),
                unique_document_set_required: input.unique_set,
                maximum_response_size: input.maximum_size,
                extensions: reference.extensions.as_ref(),
            };
            match input.response_encryption.as_ref() {
                Some(encryption) => DocumentRequestInfo::with_response_encryption(
                    plan,
                    input.index,
                    options,
                    encryption,
                ),
                None => DocumentRequestInfo::new(plan, input.index, options),
            }
            .map_err(from_core)
        },
    )?;
    let device_entries = request
        .device_extensions
        .as_option()
        .map(|entries| borrow_extensions(entries, profile))
        .transpose()?;
    let device_extensions = device_entries
        .as_deref()
        .map(|entries| RequestExtensions::new(entries, profile).map_err(from_core))
        .transpose()?;
    let information =
        RequestInformation::new(plan, &documents, device_extensions.as_ref()).map_err(from_core)?;
    encode(&information)
}
