// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(
    dead_code,
    reason = "shared exchange fixtures support separate delivery and source-binding binaries"
)]
use crate::{certificate, create_profile, holder, support::TestError};
use codec_cbor::general::{Limits, MapEntry, Profile, ValueRef, encode};
use mdoc_core::{
    EncodedDeviceRequest, EncodedProximityTranscript, IsoEncodingProfile,
    UnverifiedSessionEstablishment, match_document_disclosures,
};
use mdoc_crypto::{
    Aes256GcmProvider, Aes256Key, DigestAlgorithm, GcmNonce, HkdfInput, HkdfSha256Provider,
    ReallyMeCrypto, Sha2DigestProvider,
};
use mdoc_mdl::{
    BatchAcceptancePolicy, BatchAgeRequirement, BatchSizePolicy, MdlBatchAssessment, MdlDocument,
    NoDrivingConstraintRules, ProfileKind, ProfilePurpose, UtcMdlPolicyClock, assess_mdl_batch,
    verify_mdl_profile,
};
use mdoc_verifier::{
    RequestCoveragePolicy, ResponseReusePolicy, UnspecifiedMultiplicity,
    evaluate_opened_request_coverage, prepare_ssi_issuer_input,
    with_authenticated_request_documents,
};
use rmdoc_proto_codec::with_encoded_request;
use zeroize::Zeroizing;

pub const IKM: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
pub fn input() -> Result<HkdfInput, TestError> {
    Ok(HkdfInput::from_slice(&IKM)?)
}
fn key(transcript: &EncodedProximityTranscript<'_>, label: &[u8]) -> Result<Aes256Key, TestError> {
    let salt = ReallyMeCrypto.digest(DigestAlgorithm::Sha256, transcript.as_encoded())?;
    Ok(Aes256Key::from_derived(ReallyMeCrypto.derive_hkdf_sha256(
        &input()?,
        Some(salt.as_bytes()),
        label,
    )?))
}
pub fn message(
    transcript: &EncodedProximityTranscript<'_>,
    body: &[u8],
    status: Option<u64>,
) -> Result<Vec<u8>, TestError> {
    let nonce = GcmNonce::from_slice(&[0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1])?;
    let ciphertext = ReallyMeCrypto.encrypt(&key(transcript, b"SKDevice")?, &nonce, &[], body)?;
    let mut fields = vec![MapEntry::new(
        ValueRef::Text("data"),
        ValueRef::Bytes(ciphertext.as_slice()),
    )];
    if let Some(status) = status {
        fields.push(MapEntry::new(
            ValueRef::Text("status"),
            ValueRef::Unsigned(status),
        ));
    }
    Ok(encode(
        &ValueRef::Map(&fields),
        Profile::preferred(),
        Limits::default(),
    )?
    .as_bytes()
    .to_vec())
}
pub fn sent_plaintext(
    transcript: &EncodedProximityTranscript<'_>,
    sent: &[u8],
) -> Result<Zeroizing<Vec<u8>>, TestError> {
    let wire = UnverifiedSessionEstablishment::parse::<65536>(
        sent,
        transcript.context().engagement().encoding_profile(),
    )?;
    let nonce = GcmNonce::from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])?;
    let plaintext = ReallyMeCrypto.decrypt(
        &key(transcript, b"SKReader")?,
        &nonce,
        &[],
        wire.encrypted_request(),
    )?;
    Ok(Zeroizing::new(plaintext.as_slice().to_vec()))
}
#[path = "create_batch_command.rs"]
mod create_batch_command;
pub use create_batch_command::command;
pub fn with_request<R>(
    profile: IsoEncodingProfile,
    run: impl FnOnce(&EncodedDeviceRequest<'_>) -> Result<R, TestError>,
) -> Result<R, TestError> {
    with_encoded_request(&command(profile, 1), run).map_err(|_| TestError::Missing)?
}
pub fn signed(
    session: &EncodedProximityTranscript<'_>,
    scalar: u8,
) -> Result<codec_cbor::general::EncodedCbor, TestError> {
    let expiry = ValueRef::Text("2030-01-01");
    holder::signed_response(
        &[
            (
                mdoc_mdl::ISO_MDL_NAMESPACE,
                "age_over_21",
                ValueRef::Bool(true),
            ),
            (
                mdoc_mdl::ISO_MDL_NAMESPACE,
                "expiry_date",
                ValueRef::Tag(1004, &expiry),
            ),
        ],
        session,
        scalar,
    )
}
#[allow(
    clippy::too_many_arguments,
    reason = "fixtures preserve independent request, response, session, opening and policy owners"
)]
pub fn with_assessment<R>(
    request: &EncodedDeviceRequest<'_>,
    response: &mdoc_core::UnverifiedDeviceResponse<'_>,
    transcript: &EncodedProximityTranscript<'_>,
    opened: &[&mdoc_crypto::OpenedEncryptedDocuments<'_>],
    documents: &[mdoc_core::ResponseDocument<'_>],
    run: impl FnOnce(&MdlBatchAssessment<'_>) -> Result<R, TestError>,
) -> Result<R, TestError> {
    let mdls = documents
        .iter()
        .map(MdlDocument::parse)
        .collect::<Result<Vec<_>, _>>()?;
    let inputs = documents
        .iter()
        .map(prepare_ssi_issuer_input)
        .collect::<Result<Vec<_>, _>>()?;
    let kind = if request.plan().profile().encoding_profile() == IsoEncodingProfile::Iso2021 {
        ProfileKind::Iso2021
    } else {
        ProfileKind::Edition2Draft
    };
    let policy = create_profile::policy(kind, ProfilePurpose::Identification);
    let profiles = mdls
        .iter()
        .zip(&inputs)
        .map(|(mdl, input)| {
            verify_mdl_profile(
                mdl,
                input,
                &policy,
                holder::SUITES,
                &UtcMdlPolicyClock::new(certificate::NOW),
                &holder::Issuers,
                &create_profile::Status::Good,
                &NoDrivingConstraintRules,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let profiles = profiles.iter().collect::<Vec<_>>();
    let matches = documents
        .iter()
        .enumerate()
        .map(|(i, doc)| {
            Ok(match_document_disclosures(
                request,
                mdoc_core::DocumentRequestId::new(
                    u64::try_from(i).map_err(|_| TestError::Missing)?,
                ),
                doc,
            )?)
        })
        .collect::<Result<Vec<_>, TestError>>()?;
    let associations = matches.iter().collect::<Vec<_>>();
    let coverage = evaluate_opened_request_coverage(
        request,
        response,
        opened,
        &associations,
        &[],
        RequestCoveragePolicy {
            unspecified_multiplicity: UnspecifiedMultiplicity::SingleDocument,
            response_reuse: ResponseReusePolicy::Forbid,
        },
    )?;
    let batch_policy = BatchAcceptancePolicy::default()
        .with_age_requirement(BatchAgeRequirement::Positive)
        .with_size_policy(BatchSizePolicy::ReportOnly);
    with_authenticated_request_documents(
        &coverage,
        transcript,
        &ReallyMeCrypto,
        holder::authentication_policy(&certificate::Status::new(None), certificate::NOW),
        |authentication| {
            let assessed = assess_mdl_batch(&authentication, &profiles, &batch_policy)?;
            run(&assessed)
        },
    )?
}
