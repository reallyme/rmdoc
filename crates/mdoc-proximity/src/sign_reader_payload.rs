// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ReaderRequestSigner, ReaderRequestSigningError};
use codec_cbor::general::{
    CborError, ErrorReason as CborReason, Limits, MapEntry, Profile, ValueRef, encode,
};
use cose::containers::{
    ContainerError, ContainerLimits, ContainerPolicy, ContainerSignRequest, ContainerSigner,
    CryptoVerificationKey, SignatureEncoding, SignatureSuite, SignedContainer, SigningContent,
    SigningInput, SigningMode, VerificationKey, sign_container,
};
use cose::iso18013::{Iso18013SignatureAlgorithm, Iso18013SignatureCurve};
use cose_proto::generated::proto::reallyme::cose::v1::{
    CoseContainerPolicy, CoseContainerProfile, CoseContainerPurpose, CoseEnvelopePolicy,
};
use mdoc_core::{
    EncodedReaderAuthentication, ErrorReason, IsoEncodingProfile, ReaderAuthenticationTarget,
    ReaderError, WireErrorReason,
};
use mdoc_trust::ReaderSignatureSuite;
use zeroize::Zeroizing;

const ALGORITHM_HEADER: u64 = 1;
const X5CHAIN_HEADER: u64 = 33;
const MAX_PRESENTED_CERTIFICATES: usize = 8;

pub(crate) fn sign(
    payload: &EncodedReaderAuthentication<'_>,
    selection: &ReaderRequestSigner<'_>,
) -> Result<SignedContainer, ReaderRequestSigningError> {
    use ReaderRequestSigningError::CredentialMismatch;
    let credential = selection.profile.credential();
    let chain = credential.decision().chain().ok_or(CredentialMismatch)?;
    let leaf = chain.leaf().ok_or(CredentialMismatch)?;
    let public = credential.public_key_bytes();
    // ISO registers the algorithm/curve pair explicitly. Never substitute an
    // inferred ESP registration or another hash for the selected certificate.
    let (algorithm, curve, negative_argument) = match credential.signature_suite() {
        ReaderSignatureSuite::Es256P256 => (
            Iso18013SignatureAlgorithm::Es256,
            Iso18013SignatureCurve::P256,
            6,
        ),
        ReaderSignatureSuite::Es384P384 => (
            Iso18013SignatureAlgorithm::Es384,
            Iso18013SignatureCurve::P384,
            34,
        ),
        ReaderSignatureSuite::Es512P521 => (
            Iso18013SignatureAlgorithm::Es512,
            Iso18013SignatureCurve::P521,
            35,
        ),
        _ => return Err(CredentialMismatch),
    };
    let suite = SignatureSuite::iso(algorithm, curve)?;
    let supplied = selection.signer.verification_key();
    if supplied.public_key() != public || supplied.suite() != suite {
        return Err(CredentialMismatch);
    }
    let mut public_key = Zeroizing::new(Vec::new());
    public_key
        .try_reserve_exact(public.len())
        .map_err(|_| ReaderError::new(ErrorReason::AllocationFailed))?;
    public_key.extend_from_slice(public);
    let bound = CertificateBoundSigner {
        verified_key: CryptoVerificationKey::new(suite, public_key, *supplied.context_id())?,
        signing_handle: selection.signer,
    };
    // 2021 9.1.4.4 and DIS 12.5.4 require the selected leaf in
    // unprotected x5chain. The provisioned trust anchor stays external.
    let mut certificates = [const { ValueRef::Null }; MAX_PRESENTED_CERTIFICATES];
    let mut included = 0usize;
    for certificate in core::iter::once(leaf).chain(chain.intermediates()) {
        *certificates.get_mut(included).ok_or(CredentialMismatch)? =
            ValueRef::Bytes(&certificate.der);
        included = included.checked_add(1).ok_or(CredentialMismatch)?;
    }
    let certificates = certificates.get(..included).ok_or(CredentialMismatch)?;
    let x5chain = match certificates {
        [_] => ValueRef::Bytes(&leaf.der),
        _ => ValueRef::Array(certificates),
    };
    let protected = encode(
        &ValueRef::Map(&[MapEntry::new(
            ValueRef::Unsigned(ALGORITHM_HEADER),
            ValueRef::Negative(negative_argument),
        )]),
        Profile::preferred(),
        Limits::default(),
    )
    .map_err(header_error)?;
    let unprotected = encode(
        &ValueRef::Map(&[MapEntry::new(ValueRef::Unsigned(X5CHAIN_HEADER), x5chain)]),
        Profile::preferred(),
        Limits::default(),
    )
    .map_err(header_error)?;
    let profile = match payload.transcript().encoding_profile() {
        IsoEncodingProfile::Iso2021 => CoseContainerProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft => CoseContainerProfile::IsoEdition2Dis,
    };
    let purpose = match payload.target() {
        ReaderAuthenticationTarget::Document(_) => CoseContainerPurpose::ReaderAuthentication,
        ReaderAuthenticationTarget::AllDocuments => CoseContainerPurpose::ReaderAuthenticationAll,
    };
    let wire = CoseContainerPolicy::default()
        .with_profile(profile)
        .with_purpose(purpose)
        .with_envelope(CoseEnvelopePolicy::Untagged);
    let policy = ContainerPolicy::try_from(&wire)?;
    Ok(sign_container(
        ContainerSignRequest {
            protected_headers: protected.as_bytes(),
            unprotected_headers: unprotected.as_bytes(),
            content: SigningContent::Detached(payload.as_encoded()),
            external_aad: &[],
            policy,
            allowed_suites: &[suite],
            limits: ContainerLimits::default(),
        },
        &bound,
    )?)
}

fn header_error(error: CborError) -> ReaderError {
    match error.reason() {
        CborReason::AllocationFailure => ErrorReason::AllocationFailed.into(),
        CborReason::ArithmeticOverflow => ErrorReason::LengthOverflow.into(),
        CborReason::OutputLimit | CborReason::ByteStringLimit | CborReason::WorkLimit => {
            WireErrorReason::ResourceLimit.into()
        }
        _ => WireErrorReason::ProviderContract.into(),
    }
}

struct CertificateBoundSigner<'a> {
    verified_key: CryptoVerificationKey,
    signing_handle: &'a dyn ContainerSigner,
}

impl ContainerSigner for CertificateBoundSigner<'_> {
    fn verification_key(&self) -> &dyn VerificationKey {
        &self.verified_key
    }

    fn input_mode(&self) -> SigningMode {
        self.signing_handle.input_mode()
    }

    fn signature_encoding(&self) -> SignatureEncoding {
        self.signing_handle.signature_encoding()
    }

    fn sign(&self, input: SigningInput<'_>) -> Result<Zeroizing<Vec<u8>>, ContainerError> {
        self.signing_handle.sign(input)
    }
}
