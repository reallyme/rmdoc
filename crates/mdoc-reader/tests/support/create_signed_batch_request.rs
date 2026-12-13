// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{certificate, support::TestError};
use cose::containers::{
    ContainerError, ContainerErrorReason, ContainerSigner, CryptoVerificationKey,
    SignatureEncoding, SignatureSuite, SigningInput, SigningMode, VerificationKey,
};
use mdoc_core::{DocumentRequestId, EncodedDeviceRequest, ReaderAuthenticationTarget};
use mdoc_proximity::{
    AuthenticatedReaderRequest, ProximityTransport, ReaderRequestSigner, ReaderSession,
};
use mdoc_trust::{
    ReaderCaServiceContext, ReaderCaServiceErrorReason, ReaderCaServiceProvider,
    ReaderIssuingAuthorityKind, ReaderOcspRequirement, SsiCertificateSignatures,
    resolve_ssi_reader_credential, verify_reader_certificate_profile,
};
use zeroize::Zeroizing;
struct Services;
impl ReaderCaServiceProvider for Services {
    fn issuing_authority_kind(
        &self,
        _: ReaderCaServiceContext<'_>,
    ) -> Result<ReaderIssuingAuthorityKind, ReaderCaServiceErrorReason> {
        Ok(ReaderIssuingAuthorityKind::OtherReaderCa)
    }
    fn ocsp_requirement(
        &self,
        _: ReaderCaServiceContext<'_>,
    ) -> Result<ReaderOcspRequirement<'_>, ReaderCaServiceErrorReason> {
        Ok(ReaderOcspRequirement::NotOffered)
    }
}
struct Signer(CryptoVerificationKey);
impl ContainerSigner for Signer {
    fn verification_key(&self) -> &dyn VerificationKey {
        &self.0
    }
    fn input_mode(&self) -> SigningMode {
        SigningMode::Message
    }
    fn signature_encoding(&self) -> SignatureEncoding {
        SignatureEncoding::EcdsaDer
    }
    fn sign(&self, input: SigningInput<'_>) -> Result<Zeroizing<Vec<u8>>, ContainerError> {
        let SigningInput::Message(message) = input else {
            return Err(ContainerErrorReason::SigningInput.into());
        };
        let mut scalar = Zeroizing::new([0u8; 32]);
        scalar[31] = 11;
        crypto_p256::sign_p256_sha256_message_low_s_der(scalar.as_slice(), message)
            .map(Zeroizing::new)
            .map_err(|_| ContainerErrorReason::Backend.into())
    }
}
#[allow(
    dead_code,
    reason = "the SDK context binary uses the signer scope directly"
)]
pub fn signed<'a, T: ProximityTransport>(
    session: &ReaderSession<'a, T>,
    request: &EncodedDeviceRequest<'a>,
) -> Result<AuthenticatedReaderRequest<'a>, TestError> {
    with_signers(request.plan().profile().encoding_profile(), |signers| {
        session
            .authenticate_request(request, signers, certificate::NOW)
            .map_err(|_| TestError::Missing)
    })
}

pub fn with_signers<R>(
    encoding: mdoc_core::IsoEncodingProfile,
    run: impl FnOnce(&[ReaderRequestSigner<'_>]) -> Result<R, TestError>,
) -> Result<R, TestError> {
    use cose::iso18013::{Iso18013SignatureAlgorithm, Iso18013SignatureCurve};
    let mut config = certificate::configuration(
        include_bytes!("../../../../vectors/reader-credential/root.der"),
        certificate::NOW,
    )
    .map_err(|_| TestError::Missing)?;
    config.policy.required_leaf_eku_any_of = vec![ssi_x509::ExtendedKeyUsagePurpose::Other(
        ssi_x509::ObjectIdentifier::parse("1.0.18013.5.1.6").ok_or(TestError::Missing)?,
    )];
    config.policy.require_positive_leaf_serial = true;
    let chain = Zeroizing::new(vec![
        include_bytes!("../../../../vectors/reader-credential/good.der").to_vec(),
    ]);
    let credential = resolve_ssi_reader_credential(
        &chain,
        config,
        certificate::NOW,
        &SsiCertificateSignatures,
        &certificate::Status::new(None),
    )
    .map_err(|_| TestError::Missing)?;
    let profile = verify_reader_certificate_profile(&credential, &Services, encoding)
        .map_err(|_| TestError::Missing)?;
    let suite = SignatureSuite::iso(
        Iso18013SignatureAlgorithm::Es256,
        Iso18013SignatureCurve::P256,
    )
    .map_err(|_| TestError::Missing)?;
    let signer = Signer(
        CryptoVerificationKey::new(
            suite,
            Zeroizing::new(
                include_bytes!("../../../../vectors/reader-credential/public-key.bin").to_vec(),
            ),
            [0; 32],
        )
        .map_err(|_| TestError::Missing)?,
    );
    run(&[ReaderRequestSigner {
        target: ReaderAuthenticationTarget::Document(DocumentRequestId::new(0)),
        profile: &profile,
        signer: &signer,
    }])
}
