// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    certificate, create_profile, holder,
    support::{TestError, encoded},
};
use codec_cbor::general::{Frame, LengthPolicy, Limits, MapEntry, ValueRef, frame_exact};
use mdoc_core::{
    DocumentRequestId, EncodedDeviceRequest, EncodedProximityTranscript, UnverifiedDeviceResponse,
    match_document_disclosures,
};
use mdoc_mdl::{
    MdlDocument, MdlProfileReceipt, NoDrivingConstraintRules, ProfileKind, ProfilePurpose,
    UtcMdlPolicyClock, verify_mdl_profile,
};
use mdoc_verifier::{
    AuthenticatedRequestDocuments, RequestCoveragePolicy, UseCaseSelection,
    evaluate_opened_request_coverage, prepare_ssi_issuer_input,
    with_authenticated_request_documents,
};

#[allow(
    clippy::too_many_arguments,
    reason = "fixture retains independent original request/session, mapping, route, policy and clock owners"
)]
pub fn with_batch<T>(
    session: &EncodedProximityTranscript<'_>,
    request: &EncodedDeviceRequest<'_>,
    returned: &[&[(&str, ValueRef<'_>)]],
    mapping: &[(u64, usize)],
    choices: &[UseCaseSelection<'_>],
    coverage_policy: RequestCoveragePolicy,
    profile_now: u64,
    run: impl FnOnce(
        &AuthenticatedRequestDocuments<'_>,
        &[&MdlProfileReceipt<'_>],
    ) -> Result<T, TestError>,
) -> Result<T, TestError> {
    let wires = returned
        .iter()
        .map(|fields| {
            let expiry = ValueRef::Text("2030-01-01");
            let encoded_values = fields
                .iter()
                .map(|(_, value)| encoded(value))
                .collect::<Result<Vec<_>, _>>()?;
            let frames = encoded_values
                .iter()
                .map(|value| {
                    frame_exact(
                        value.as_bytes(),
                        Limits::default(),
                        LengthPolicy::DefiniteOnly,
                    )
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mut attributes = vec![(
                mdoc_mdl::ISO_MDL_NAMESPACE,
                "expiry_date",
                ValueRef::Tag(1004, &expiry),
            )];
            attributes.extend(fields.iter().zip(&frames).map(|((name, _), frame)| {
                (
                    mdoc_mdl::ISO_MDL_NAMESPACE,
                    *name,
                    ValueRef::Received(frame),
                )
            }));
            holder::signed_response(&attributes, session, 1)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let frames = wires
        .iter()
        .map(|wire| {
            let root = UnverifiedDeviceResponse::parse::<{ holder::MAX }>(
                wire.as_bytes(),
                session.context().engagement().encoding_profile(),
            )?;
            let document = root.document_at(0)?.ok_or(TestError::Missing)?;
            // The document span borrows the protected wire, not the temporary root.
            let offset = document
                .as_encoded()
                .as_ptr()
                .addr()
                .checked_sub(wire.as_bytes().as_ptr().addr())
                .ok_or(TestError::Missing)?;
            let end = offset
                .checked_add(document.as_encoded().len())
                .ok_or(TestError::Missing)?;
            let original = wire.as_bytes().get(offset..end).ok_or(TestError::Missing)?;
            Ok(frame_exact(
                original,
                Limits::default(),
                LengthPolicy::DefiniteOnly,
            )?)
        })
        .collect::<Result<Vec<Frame<'_>>, TestError>>()?;
    let values = frames.iter().map(ValueRef::Received).collect::<Vec<_>>();
    let bytes = encoded(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("version"), ValueRef::Text("1.0")),
        MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(0)),
        MapEntry::new(ValueRef::Text("documents"), ValueRef::Array(&values)),
    ]))?;
    let response = UnverifiedDeviceResponse::parse::<{ holder::MAX }>(
        bytes.as_bytes(),
        session.context().engagement().encoding_profile(),
    )?;
    let documents = (0..response.document_count())
        .map(|index| response.document_at(index)?.ok_or(TestError::Missing))
        .collect::<Result<Vec<_>, _>>()?;
    let mdls = documents
        .iter()
        .map(MdlDocument::parse)
        .collect::<Result<Vec<_>, _>>()?;
    let inputs = documents
        .iter()
        .map(prepare_ssi_issuer_input)
        .collect::<Result<Vec<_>, _>>()?;
    let policy = create_profile::policy(
        if session.context().engagement().encoding_profile()
            == mdoc_core::IsoEncodingProfile::Iso2021
        {
            ProfileKind::Iso2021
        } else {
            ProfileKind::Edition2Draft
        },
        ProfilePurpose::Identification,
    );
    let profiles = mdls
        .iter()
        .zip(&inputs)
        .map(|(mdl, input)| {
            verify_mdl_profile(
                mdl,
                input,
                &policy,
                holder::SUITES,
                &UtcMdlPolicyClock::new(profile_now),
                &holder::Issuers,
                &create_profile::Status::Good,
                &NoDrivingConstraintRules,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let matches = mapping
        .iter()
        .map(|(id, index)| {
            match_document_disclosures(
                request,
                DocumentRequestId::new(*id),
                documents.get(*index).ok_or(TestError::Missing)?,
            )
            .map_err(TestError::from)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let associations = matches.iter().collect::<Vec<_>>();
    let profiles = mapping
        .iter()
        .map(|(_, index)| profiles.get(*index).ok_or(TestError::Missing))
        .collect::<Result<Vec<_>, _>>()?;
    let coverage = evaluate_opened_request_coverage(
        request,
        &response,
        &[],
        &associations,
        choices,
        coverage_policy,
    )?;
    with_authenticated_request_documents(
        &coverage,
        session,
        &mdoc_crypto::ReallyMeCrypto,
        holder::authentication_policy(&certificate::Status::new(None), certificate::NOW),
        |proof| run(&proof, &profiles),
    )?
}
