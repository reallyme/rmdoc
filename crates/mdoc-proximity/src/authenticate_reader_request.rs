// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    ProximityTransport, ReaderSession, SessionControl, SessionError,
    UnverifiedEncryptedSessionResponse, UnverifiedSessionResponse,
};
use cose::containers::{ContainerError, ContainerSigner};
use mdoc_core::{
    EncodedDeviceRequest, EncodedProximityTranscript, MAX_DEVICE_REQUEST_ENCODED_BYTES,
    MAX_READER_AUTHENTICATION_ENCODED_BYTES, MAX_READER_AUTHENTICATION_ENTRIES,
    ReaderAuthenticationErrorReason, ReaderAuthenticationTarget, ReaderError,
    SignedReaderAuthentication, assemble_reader_authenticated_request,
    encode_proximity_reader_authentication,
};
use mdoc_crypto::{Aes256GcmProvider, Aes256Key};
use mdoc_trust::ReaderCertificateProfile;
use thiserror::Error;
use zeroize::ZeroizeOnDrop;

/// An authorized non-exporting signer and the exact request scope it will authenticate.
pub struct ReaderRequestSigner<'a> {
    /// Select one document or the entire draft request.
    pub target: ReaderAuthenticationTarget,
    /// Current credential with original fields and conditional services assessed.
    pub profile: &'a ReaderCertificateProfile<'a>,
    /// Provider owning the private key. Signature output is verified under the selected leaf.
    pub signer: &'a dyn ContainerSigner,
}

/// Fixed errors from preparation of a signed reader request.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum ReaderRequestSigningError {
    /// The reader session cannot supply an active transcript.
    #[error("reader authentication session unavailable: {0}")]
    Session(SessionError),
    /// An input or resulting request failed the bounded wire model.
    #[error("reader authentication request: {0}")]
    Wire(#[from] ReaderError),
    /// The current engagement did not advertise whole-request authentication.
    #[error("mdoc device did not advertise readerAuthAll")]
    WholeRequestNotAdvertised,
    /// A reader credential has a different evaluation time than the trusted signing time.
    #[error("reader credential evaluation time mismatch")]
    CredentialTimeMismatch,
    /// The certificate field profile and actual transcript use different editions.
    #[error("reader certificate encoding profile mismatch")]
    CertificateProfileMismatch,
    /// The selected reader certificate path cannot supply a supported signing key.
    #[error("reader authentication credential mismatch")]
    CredentialMismatch,
    /// The COSE signing boundary rejected a request or signature.
    #[error("reader authentication signing: {0}")]
    Cose(#[from] ContainerError),
}

/// Signed request retaining the original session transcript used in every signature.
pub struct AuthenticatedReaderRequest<'a> {
    request: EncodedDeviceRequest<'a>,
    transcript: &'a EncodedProximityTranscript<'a>,
}

impl ZeroizeOnDrop for AuthenticatedReaderRequest<'_> {}

impl<'a> AuthenticatedReaderRequest<'a> {
    /// Borrow the exact assembled DeviceRequest for wire delivery and request binding.
    #[must_use]
    pub const fn request(&self) -> &EncodedDeviceRequest<'a> {
        &self.request
    }

    /// Borrow the session transcript used in reader authentication.
    #[must_use]
    pub const fn transcript(&self) -> &'a EncodedProximityTranscript<'a> {
        self.transcript
    }
}

impl<'session, T: ProximityTransport> ReaderSession<'session, T> {
    /// Sign the request under this live session's transcript. Credentials must
    /// have been validated at `signing_time`, supplied by the caller's trusted clock.
    /// # Errors
    /// Returns fixed session, wire, credential, or signing failures.
    pub fn authenticate_request<'a>(
        &self,
        request: &EncodedDeviceRequest<'a>,
        signers: &[ReaderRequestSigner<'_>],
        signing_time: u64,
    ) -> Result<AuthenticatedReaderRequest<'a>, ReaderRequestSigningError>
    where
        'session: 'a,
    {
        let transcript = self
            .active_transcript()
            .map_err(ReaderRequestSigningError::Session)?;
        if signers
            .iter()
            .any(|selection| selection.profile.credential().evaluated_at() != signing_time)
        {
            return Err(ReaderRequestSigningError::CredentialTimeMismatch);
        }
        let encoding_profile = transcript.view()?.transcript().encoding_profile();
        if signers
            .iter()
            .any(|selection| selection.profile.profile() != encoding_profile)
        {
            return Err(ReaderRequestSigningError::CertificateProfileMismatch);
        }
        let signed = sign_request(request, transcript, signers)?;
        Ok(AuthenticatedReaderRequest {
            request: signed,
            transcript,
        })
    }

    /// Exchange a signed request on a session using the exact authenticated transcript.
    /// # Errors
    /// Returns fixed context, session or response failures.
    pub fn request_authenticated_response(
        &mut self,
        provider: &impl Aes256GcmProvider<Key = Aes256Key>,
        request: &AuthenticatedReaderRequest<'_>,
        control: &mut dyn SessionControl,
    ) -> Result<UnverifiedSessionResponse<'session>, SessionError> {
        self.ensure_authentication_context(request)?;
        self.request_response(provider, request.request().as_encoded(), control)
    }

    /// Exchange a signed draft request, retaining and binding encrypted groups.
    /// # Errors
    /// Returns fixed context, session or response failures.
    pub fn request_authenticated_response_with_encryption<'a>(
        &mut self,
        provider: &impl Aes256GcmProvider<Key = Aes256Key>,
        request: &'a AuthenticatedReaderRequest<'a>,
        control: &mut dyn SessionControl,
    ) -> Result<UnverifiedEncryptedSessionResponse<'a>, SessionError>
    where
        'session: 'a,
    {
        self.ensure_authentication_context(request)?;
        self.request_response_with_encryption(provider, request.request(), control)
    }

    fn ensure_authentication_context(
        &self,
        request: &AuthenticatedReaderRequest<'_>,
    ) -> Result<(), SessionError> {
        if !core::ptr::eq(self.active_transcript()?, request.transcript()) {
            return Err(ReaderError::from(ReaderAuthenticationErrorReason::ContextMismatch).into());
        }
        Ok(())
    }
}

fn sign_request<'a>(
    request: &EncodedDeviceRequest<'a>,
    transcript: &EncodedProximityTranscript<'_>,
    signers: &[ReaderRequestSigner<'_>],
) -> Result<EncodedDeviceRequest<'a>, ReaderRequestSigningError> {
    if request.has_reader_authentication() {
        return Err(ReaderError::from(ReaderAuthenticationErrorReason::AlreadyAssembled).into());
    }
    if signers.is_empty() || signers.len() > MAX_READER_AUTHENTICATION_ENTRIES {
        return Err(ReaderError::from(ReaderAuthenticationErrorReason::InvalidSet).into());
    }
    let transcript_view = transcript.view()?;
    // DIS 10.2.6 recommends using ReaderAuthAll only when this
    // engagement advertises it. The caller can explicitly select per-document
    // authentication when the mdoc device has no whole-request capability.
    if request.plan().profile() == mdoc_core::RequestPlanProfile::Edition2Draft
        && signers
            .iter()
            .any(|selection| selection.target == ReaderAuthenticationTarget::AllDocuments)
        && !transcript
            .context()
            .engagement()
            .capabilities()
            .is_some_and(mdoc_core::DraftEngagementCapabilities::reader_auth_all_support)
    {
        return Err(ReaderRequestSigningError::WholeRequestNotAdvertised);
    }
    let mut payloads = reserve(signers.len())?;
    let mut signatures = reserve(signers.len())?;
    let mut attached = reserve(signers.len())?;
    for (index, selection) in signers.iter().enumerate() {
        if matches!(selection.target, ReaderAuthenticationTarget::Document(_))
            && signers
                .iter()
                .take(index)
                .any(|previous| previous.target == selection.target)
        {
            return Err(ReaderError::from(ReaderAuthenticationErrorReason::InvalidSet).into());
        }
        payloads.push(encode_proximity_reader_authentication::<
            MAX_READER_AUTHENTICATION_ENCODED_BYTES,
        >(
            request, transcript_view.transcript(), selection.target
        )?);
    }
    for (payload, selection) in payloads.iter().zip(signers) {
        signatures.push(crate::sign_reader_payload::sign(payload, selection)?);
    }
    attached.extend(
        payloads
            .iter()
            .zip(&signatures)
            .map(|(payload, signature)| {
                SignedReaderAuthentication::new(payload, signature.encoded())
            }),
    );
    Ok(assemble_reader_authenticated_request::<
        MAX_DEVICE_REQUEST_ENCODED_BYTES,
    >(request, &attached)?)
}

fn reserve<T>(count: usize) -> Result<Vec<T>, ReaderError> {
    let mut result = Vec::new();
    result
        .try_reserve_exact(count)
        .map_err(|_| ReaderError::new(mdoc_core::ErrorReason::AllocationFailed))?;
    Ok(result)
}

impl core::fmt::Debug for AuthenticatedReaderRequest<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AuthenticatedReaderRequest(REDACTED)")
    }
}
