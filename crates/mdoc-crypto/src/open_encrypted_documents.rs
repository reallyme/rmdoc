// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    DocumentOpenError, DocumentOpenErrorReason as Reason, EntropySource, P256_SCALAR_BYTES,
};
use cose::containers::{
    AgreementEc2EncodingPolicy, AgreementKey, AgreementKeyPolicy, AgreementKeyProvider,
    CryptoAgreementKeyProvider, OptionalKeyPolicy, PeerCurve, PeerKeyUsage, PeerPointEncoding,
    inspect_peer_key,
};
use crypto_hpke::base_p256::{
    P256BaseError, P256BasePlaintext, P256BaseRandomError, P256BaseRng, P256RecipientKey, open,
};
use mdoc_core::{
    BoundEncryptedDocuments, ReaderError, ResponseDocument, UnverifiedEncryptedPlaintext,
};
use zeroize::ZeroizeOnDrop;

const RECIPIENT_CURVES: &[PeerCurve] = &[PeerCurve::P256];

/// Separate recipient key for DIS 12.6. The provider protects the
/// private scalar and exposes only the exact public COSE_Key used in DocRequestInfo.
pub struct DocumentResponseKey {
    recipient: P256RecipientKey,
    public: AgreementKey,
}

impl ZeroizeOnDrop for DocumentResponseKey {}

impl DocumentResponseKey {
    /// Generate a fresh RFC 9180 recipient using caller-injected entropy.
    /// # Errors
    /// Returns a fixed entropy, key-generation or public-key provider error.
    pub fn generate(entropy: &mut impl EntropySource) -> Result<Self, DocumentOpenError> {
        let recipient = P256RecipientKey::generate_with_rng(&mut RecipientEntropy(entropy))
            .map_err(|error| {
                if error == P256BaseError::PROVIDER_RANDOMNESS_UNAVAILABLE {
                    Reason::Entropy
                } else {
                    Reason::KeyGeneration
                }
            })?;
        let public = AgreementKey::from_public_key(
            PeerCurve::P256,
            recipient.public_key(),
            PeerPointEncoding::Ec2Coordinates,
            AgreementKeyPolicy {
                allowed_curves: RECIPIENT_CURVES,
                optional_parameters: OptionalKeyPolicy::Cose,
                ec2_encoding: AgreementEc2EncodingPolicy::FullCoordinatesOnly,
            },
            &CryptoAgreementKeyProvider,
        )
        .map_err(|_| Reason::Provider)?;
        Ok(Self { recipient, public })
    }

    /// Borrow the public COSE_Key for constructing exact EncryptionParametersBytes.
    #[must_use]
    pub fn public_key_cbor(&self) -> &[u8] {
        self.public.original_cose_key()
    }

    /// Confirm that advertised parameters select this actual protected recipient.
    /// Call before native activation; normalization uses the shared COSE provider.
    /// # Errors
    /// Return fixed key/provider or recipient-mismatch reasons.
    pub fn validate_parameters(
        &self,
        parameters: &mdoc_core::EncryptionParametersBytes<'_>,
    ) -> Result<(), DocumentOpenError> {
        let advertised = inspect_peer_key(
            parameters.recipient_key_cbor(),
            PeerKeyUsage::HpkeRecipient,
            OptionalKeyPolicy::Cose,
        )
        .map_err(|_| Reason::InvalidKey)?;
        if advertised.curve() != PeerCurve::P256 {
            return Err(Reason::InvalidKey.into());
        }
        let provider = CryptoAgreementKeyProvider;
        let advertised = provider
            .normalize_public_key(PeerCurve::P256, advertised.public_material())
            .map_err(|_| Reason::InvalidKey)?;
        if advertised.as_slice() != self.recipient.public_key() {
            return Err(Reason::RecipientMismatch.into());
        }

        Ok(())
    }

    /// Open one request-bound record with DIS 12.6.4 Base, P-256, HKDF-SHA256,
    /// AES-128-GCM and empty AAD. Only checked draft plaintext leaves this call.
    /// # Errors
    /// Returns fixed context, key, resource, authentication or plaintext failures.
    pub fn open<'a>(
        &self,
        binding: &'a BoundEncryptedDocuments<'a>,
    ) -> Result<OpenedEncryptedDocuments<'a>, DocumentOpenError> {
        self.validate_parameters(binding.parameters())?;
        let provider = CryptoAgreementKeyProvider;

        // DIS 12.6.1 requires a different key than session encryption. Compare
        // validated points so a different wire encoding does not bypass the check.
        if let Some(proximity) = binding.session() {
            let session = inspect_peer_key(
                proximity.reader_key().unverified_key_cbor(),
                PeerKeyUsage::Agreement,
                OptionalKeyPolicy::IsoPeer,
            )
            .map_err(|_| Reason::InvalidKey)?;
            if session.curve() == PeerCurve::P256 {
                let session = provider
                    .normalize_public_key(PeerCurve::P256, session.public_material())
                    .map_err(|_| Reason::InvalidKey)?;
                if session.as_slice() == self.recipient.public_key() {
                    return Err(Reason::SessionKeyReuse.into());
                }
            }
        }

        let group = binding.group();
        let plaintext = open(
            &self.recipient,
            group.encapsulated_key(),
            binding.info(),
            group.ciphertext(),
        )
        .map_err(map_open_error)?;
        let expected = binding
            .request()
            .plan()
            .document(group.request_id())?
            .document_type()
            .as_str();
        UnverifiedEncryptedPlaintext::parse(plaintext.as_slice(), expected)?;
        Ok(OpenedEncryptedDocuments {
            binding,
            plaintext,
            expected,
        })
    }
}

/// Protected HPKE plaintext and the exact request/response/transcript binding.
/// Base mode authenticates the ciphertext under the chosen context only.
/// The disclosed credentials still require issuer and device authentication.
pub struct OpenedEncryptedDocuments<'a> {
    binding: &'a BoundEncryptedDocuments<'a>,
    plaintext: P256BasePlaintext,
    expected: &'a str,
}

impl ZeroizeOnDrop for OpenedEncryptedDocuments<'_> {}

impl<'a> OpenedEncryptedDocuments<'a> {
    /// Borrow the exact wire context used for the opening.
    #[must_use]
    pub const fn binding(&self) -> &'a BoundEncryptedDocuments<'a> {
        self.binding
    }

    /// Borrow a validated unverified view without copying the protected bytes.
    /// # Errors
    /// Returns the fixed plaintext model error if revalidation fails.
    pub fn view(&self) -> Result<UnverifiedEncryptedPlaintext<'_>, ReaderError> {
        UnverifiedEncryptedPlaintext::parse(self.plaintext.as_slice(), self.expected)
    }

    /// Borrow an exact response document owned by this opening.
    /// # Errors
    /// Returns fixed plaintext model errors.
    pub fn document_at(&self, index: usize) -> Result<Option<ResponseDocument<'_>>, ReaderError> {
        self.view()?.document_at(self.binding, index)
    }

    /// Confirm that a document borrows the exact plaintext item and group for
    /// this opening. An independent buffer with identical bytes cannot substitute.
    /// # Errors
    /// Returns fixed plaintext model errors.
    pub fn contains_document(&self, document: &ResponseDocument<'_>) -> Result<bool, ReaderError> {
        if !document
            .encrypted_group()
            .is_some_and(|bound| core::ptr::eq(bound, self.binding))
        {
            return Ok(false);
        }
        Ok(self
            .view()?
            .document_cbor_at(document.position())?
            .is_some_and(|span| core::ptr::eq(span, document.as_encoded())))
    }
}

struct RecipientEntropy<'a, E>(&'a mut E);

impl<E: EntropySource> P256BaseRng for RecipientEntropy<'_, E> {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), P256BaseRandomError> {
        let output: &mut [u8; P256_SCALAR_BYTES] = output
            .try_into()
            .map_err(|_| P256BaseRandomError::BACKEND_INTERNAL)?;
        self.0
            .fill_candidate(output)
            .map_err(|_| P256BaseRandomError::PROVIDER_RANDOMNESS_UNAVAILABLE)
    }
}

fn map_open_error(error: P256BaseError) -> DocumentOpenError {
    match error {
        P256BaseError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED => Reason::InputLimit,
        P256BaseError::PRIMITIVE_MALFORMED_CIPHERTEXT => Reason::MalformedCiphertext,
        P256BaseError::PRIMITIVE_AUTHENTICATION_FAILED => Reason::AuthenticationFailed,
        _ => Reason::Provider,
    }
    .into()
}
