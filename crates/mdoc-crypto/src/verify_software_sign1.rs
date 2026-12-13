// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    CryptoError, CryptoErrorReason, DetachedSign1Provider, DetachedSign1Purpose, DigestAlgorithm,
    ReallyMeCrypto, Sha2DigestProvider, Sign1ErrorReason as Reason, Sign1Evidence, Sign1Request,
    Sign1Suite,
};
use cose::api::contract::{CoseContainerProfile, CoseContainerPurpose, CoseEnvelopePolicy};
use cose::containers::{
    ContainerContent, ContainerErrorReason, ContainerLimits, ContainerPolicy,
    ContainerVerifyRequest, CryptoPeerKeyValidator, CryptoVerificationKey, InspectedPeerKey,
    OptionalKeyPolicy, PeerKeyUsage, SignatureSuite, VerificationSource, VerifiedContainer,
    inspect_peer_key, verify_container,
};
use cose::iso18013::{Iso18013SignatureAlgorithm, Iso18013SignatureCurve};
use mdoc_core::IsoEncodingProfile;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Shared protected signature result plus the actual original borrowed inputs.
pub struct VerifiedSign1<'a> {
    authenticated: VerifiedContainer,
    suite: Sign1Suite,
    input: Sign1Request<'a>,
}
impl ZeroizeOnDrop for VerifiedSign1<'_> {}
impl Sign1Evidence for VerifiedSign1<'_> {
    fn suite(&self) -> Sign1Suite {
        self.suite
    }
    fn encoded_message(&self) -> &[u8] {
        self.input.encoded
    }
    fn original_key_cbor(&self) -> &[u8] {
        self.input.key_cbor
    }
    fn detached_payload(&self) -> &[u8] {
        self.input.detached_payload
    }
    fn protected_header_bytes(&self) -> &[u8] {
        self.authenticated.protected_headers()
    }
    fn profile(&self) -> IsoEncodingProfile {
        self.input.profile
    }
    fn purpose(&self) -> DetachedSign1Purpose {
        self.input.purpose
    }
}
impl DetachedSign1Provider for ReallyMeCrypto {
    type Receipt<'a> = VerifiedSign1<'a>;
    fn verify_detached_sign1<'a>(
        &'a self,
        request: Sign1Request<'a>,
    ) -> Result<Self::Receipt<'a>, CryptoError> {
        if request.allowed_suites.is_empty() {
            return Err(Reason::SuiteNotAllowed.into());
        }
        if request.encoded.len() > request.limits.encoded
            || request.detached_payload.len() > request.limits.payload
            || request.key_cbor.len() > request.limits.key
        {
            return Err(Reason::InputLimit.into());
        }
        let (selected, suite, inspected) = select_key(request.key_cbor)?;
        if !request.allowed_suites.contains(&selected) {
            return Err(Reason::SuiteNotAllowed.into());
        }
        let key = inspected
            .validate(&CryptoPeerKeyValidator)
            .map_err(map_key_error)?;
        let material = key.public_view().public_material();
        let mut public = Zeroizing::new(Vec::new());
        public
            .try_reserve_exact(material.len())
            .map_err(|_| CryptoErrorReason::AllocationFailed)?;
        public.extend_from_slice(material);
        let digest = self.digest(DigestAlgorithm::Sha256, request.key_cbor)?;
        let context = Zeroizing::new(
            <[u8; 32]>::try_from(digest.as_bytes()).map_err(|_| Reason::ProviderContract)?,
        );
        let verifier = CryptoVerificationKey::new(suite, public, *context).map_err(map_error)?;
        let profile = match request.profile {
            IsoEncodingProfile::Iso2021 => CoseContainerProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft => CoseContainerProfile::IsoEdition2Dis,
        };
        let purpose = match request.purpose {
            DetachedSign1Purpose::DeviceAuthentication => {
                CoseContainerPurpose::DeviceAuthentication
            }
            DetachedSign1Purpose::ReaderAuthentication => {
                CoseContainerPurpose::ReaderAuthentication
            }
            DetachedSign1Purpose::ReaderAuthenticationAll => {
                CoseContainerPurpose::ReaderAuthenticationAll
            }
        };
        let wire = cose::api::contract::CoseContainerPolicy::default()
            .with_profile(profile)
            .with_purpose(purpose)
            .with_envelope(CoseEnvelopePolicy::Untagged);
        let policy = ContainerPolicy::try_from(&wire).map_err(map_error)?;
        let authenticated = verify_container(
            ContainerVerifyRequest {
                encoded: request.encoded,
                content: ContainerContent::Detached(request.detached_payload),
                external_aad: &[],
                policy,
                allowed_suites: &[suite],
                limits: ContainerLimits {
                    encoded_bytes: request.limits.encoded,
                    payload_bytes: request.limits.payload,
                    external_aad_bytes: 0,
                },
            },
            VerificationSource::Key(&verifier),
        )
        .map_err(map_error)?;
        if authenticated.suite() != suite
            || authenticated.payload() != request.detached_payload
            || authenticated.encoded() != request.encoded
        {
            return Err(Reason::ProviderContract.into());
        }
        Ok(VerifiedSign1 {
            authenticated,
            suite: selected,
            input: request,
        })
    }
}
fn select_key(
    encoded: &[u8],
) -> Result<(Sign1Suite, SignatureSuite, InspectedPeerKey), CryptoError> {
    // Use the actual MSO key to choose an exact pair. A curve mismatch from
    // inspection may try another supported pair without validating a point
    // or verifying a signature twice. COSE checks the protected registration
    // against the selected pair when authenticating the original envelope.
    use Iso18013SignatureAlgorithm::{EdDsa, Es256, Es384, Es512};
    use Iso18013SignatureCurve::{Ed25519, P256, P384, P521};
    for (selection, algorithm, curve) in [
        (Sign1Suite::Es256P256, Es256, P256),
        (Sign1Suite::Es384P384, Es384, P384),
        (Sign1Suite::Es512P521, Es512, P521),
        (Sign1Suite::EdDsaEd25519, EdDsa, Ed25519),
    ] {
        let suite = SignatureSuite::iso(algorithm, curve).map_err(map_error)?;
        match inspect_peer_key(
            encoded,
            PeerKeyUsage::Signature(suite),
            OptionalKeyPolicy::Cose,
        ) {
            Ok(key) => return Ok((selection, suite, key)),
            Err(error) if error.reason() == ContainerErrorReason::Key => continue,
            Err(error) => return Err(map_key_error(error)),
        }
    }
    Err(Reason::KeyRejected.into())
}

fn map_key_error(error: cose::CoseError) -> CryptoError {
    if error == cose::CoseError::ProviderUnavailable {
        Reason::ProviderUnavailable.into()
    } else if error == cose::CoseError::ResourceLimitExceeded {
        Reason::InputLimit.into()
    } else {
        Reason::KeyRejected.into()
    }
}

fn map_error(error: cose::CoseError) -> CryptoError {
    if error == cose::CoseError::ProviderUnavailable {
        Reason::ProviderUnavailable.into()
    } else if error == cose::CoseError::ResourceLimitExceeded {
        Reason::InputLimit.into()
    } else if error == cose::CoseError::InvalidSignature
        || error == cose::CoseError::AuthenticationFailed
    {
        Reason::AuthenticationFailed.into()
    } else {
        Reason::ContainerRejected.into()
    }
}

impl core::fmt::Debug for VerifiedSign1<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("VerifiedSign1(REDACTED)")
    }
}
