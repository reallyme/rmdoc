// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A holder verifies the exact signed request delivered by an encrypted reader session.

mod session_support;
mod support;
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod trust;

use codec_cbor::general::{
    EncodedCbor, Item, LengthPolicy, Limits, Profile, ValueRef, encode, frame_exact, validate_exact,
};
use cose::{
    containers::{
        ContainerError, ContainerErrorReason, ContainerSigner, CryptoVerificationKey,
        SignatureEncoding, SignatureSuite, SigningInput, SigningMode, VerificationKey,
        cose_signature_to_der,
    },
    iso18013::{Iso18013SignatureAlgorithm, Iso18013SignatureCurve},
};
use mdoc_core::{
    DeviceRequestPlan, DisclosureRequest, DocumentRequestId, DocumentType, ElementIdentifier,
    EncodedProximityTranscript, IsoEncodingProfile, Namespace, ProximityHandoverMethod,
    ReaderAuthenticationTarget, RequestPlanProfile, RequestedElement, RequestedNamespace,
    RetentionIntent, UnverifiedProximityTranscript, UnverifiedSessionEstablishment,
    encode_device_request,
};
use mdoc_crypto::{
    AES256_KEY_BYTES, Aes256GcmProvider, Aes256Key, DigestAlgorithm, GcmNonce, HkdfSha256Provider,
    ReallyMeCrypto, Sha2DigestProvider,
};
use mdoc_proximity::{ReaderRequestSigner, ReaderRequestSigningError, ReaderSession};
use mdoc_trust::{
    CertificateProfileError, ReaderCaServiceContext, ReaderCaServiceErrorReason,
    ReaderCaServiceProvider, ReaderCredentialError, ReaderIssuingAuthorityKind,
    ReaderOcspRequirement, SsiCertificateSignatures, resolve_ssi_reader_credential,
    verify_reader_certificate_profile,
};
use ssi_x509::{ExtendedKeyUsagePurpose, ObjectIdentifier};
use thiserror::Error;
use zeroize::Zeroizing;

const MAX: usize = 8192;
const ROOT: &[u8] = include_bytes!("../../../vectors/reader-credential/root.der");
const LEAF: &[u8] = include_bytes!("../../../vectors/reader-credential/good.der");
const PUBLIC_KEY: &[u8] = include_bytes!("../../../vectors/reader-credential/public-key.bin");

#[derive(Debug, Error)]
enum TestError {
    #[error("fixture wire member missing")]
    Missing,
    #[error("synthetic transport failed")]
    Fixture(#[from] support::TestError),
    #[error("actual session failed")]
    Session(#[from] mdoc_proximity::SessionError),
    #[error("reader signing failed")]
    Signing(#[from] ReaderRequestSigningError),
    #[error("wire model failed")]
    Wire(#[from] mdoc_core::ReaderError),
    #[error("CBOR model failed")]
    Cbor(#[from] codec_cbor::general::CborError),
    #[error("trust fixture failed")]
    Trust(#[from] trust::TestError),
    #[error("credential validation failed")]
    Credential(#[from] ReaderCredentialError),
    #[error("reader certificate profile failed")]
    Profile(#[from] CertificateProfileError),
    #[error("signature container failed")]
    Cose(#[from] ContainerError),
    #[error("reader cryptography failed")]
    Crypto(#[from] mdoc_crypto::CryptoError),
    #[error("holder verification failed")]
    Signature,
}

// These copyable selectors refer only to public synthetic certificates/keys.
#[derive(Clone, Copy)]
struct ReaderFixture {
    leaf: &'static [u8],
    public: &'static [u8],
    algorithm: Iso18013SignatureAlgorithm,
    curve: Iso18013SignatureCurve,
    secret_bytes: usize,
    protected: &'static [u8],
}
const READERS: [ReaderFixture; 3] = [
    ReaderFixture {
        leaf: LEAF,
        public: PUBLIC_KEY,
        algorithm: Iso18013SignatureAlgorithm::Es256,
        curve: Iso18013SignatureCurve::P256,
        secret_bytes: 32,
        protected: b"\xa1\x01\x26",
    },
    ReaderFixture {
        leaf: include_bytes!("../../../vectors/reader-credential/p384.der"),
        public: include_bytes!("../../../vectors/reader-credential/p384-public-key.bin"),
        algorithm: Iso18013SignatureAlgorithm::Es384,
        curve: Iso18013SignatureCurve::P384,
        secret_bytes: 48,
        protected: b"\xa1\x01\x38\x22",
    },
    ReaderFixture {
        leaf: include_bytes!("../../../vectors/reader-credential/p521.der"),
        public: include_bytes!("../../../vectors/reader-credential/p521-public-key.bin"),
        algorithm: Iso18013SignatureAlgorithm::Es512,
        curve: Iso18013SignatureCurve::P521,
        secret_bytes: 66,
        protected: b"\xa1\x01\x38\x23",
    },
];

struct Services {
    leaf: &'static [u8],
}
impl Services {
    fn check(&self, context: ReaderCaServiceContext<'_>) -> Result<(), ReaderCaServiceErrorReason> {
        if context.reader_certificate().der != self.leaf
            || context.issuing_ca().der != ROOT
            || context.evaluated_at() != trust::NOW
        {
            return Err(ReaderCaServiceErrorReason::Rejected);
        }
        Ok(())
    }
}
impl ReaderCaServiceProvider for Services {
    fn issuing_authority_kind(
        &self,
        context: ReaderCaServiceContext<'_>,
    ) -> Result<ReaderIssuingAuthorityKind, ReaderCaServiceErrorReason> {
        self.check(context)?;
        Ok(ReaderIssuingAuthorityKind::OtherReaderCa)
    }
    fn ocsp_requirement(
        &self,
        context: ReaderCaServiceContext<'_>,
    ) -> Result<ReaderOcspRequirement<'_>, ReaderCaServiceErrorReason> {
        self.check(context)?;
        Ok(ReaderOcspRequirement::NotOffered)
    }
}

struct Signer {
    key: CryptoVerificationKey,
    scalar: u8,
    fixture: ReaderFixture,
}

impl ContainerSigner for Signer {
    fn verification_key(&self) -> &dyn VerificationKey {
        &self.key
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
        let mut secret = Zeroizing::new(vec![0; self.fixture.secret_bytes]);
        *secret.last_mut().ok_or(ContainerErrorReason::Backend)? = self.scalar;
        let signature = match self.fixture.curve {
            Iso18013SignatureCurve::P256 => {
                crypto_p256::sign_p256_sha256_message_low_s_der(secret.as_slice(), message)
            }
            Iso18013SignatureCurve::P384 => {
                crypto_p384::sign_p384_der_prehash(secret.as_slice(), message)
            }
            Iso18013SignatureCurve::P521 => {
                crypto_p521::sign_p521_der_prehash(secret.as_slice(), message)
            }
            _ => return Err(ContainerErrorReason::Backend.into()),
        };
        signature
            .map(Zeroizing::new)
            .map_err(|_| ContainerErrorReason::Backend.into())
    }
}

fn encoded(value: &ValueRef<'_>) -> Result<EncodedCbor, TestError> {
    Ok(encode(value, Profile::preferred(), Limits::default())?)
}

fn field<'a>(item: &Item<'a>, expected: &str) -> Result<Item<'a>, TestError> {
    let mut fields = item.children()?;
    while let Some(label) = fields.next() {
        let value = fields.next().ok_or(TestError::Missing)??;
        if label?.frame().as_text()? == expected {
            return Ok(value);
        }
    }
    Err(TestError::Missing)
}

fn assert_holder_accepts(
    raw: &[u8],
    transcript: &EncodedProximityTranscript<'_>,
    base_items: &[u8],
    all: bool,
    fixture: ReaderFixture,
) -> Result<(), TestError> {
    let limits = Limits::default();
    let root = validate_exact(raw, Profile::preferred(), limits)?;
    assert_eq!(
        field(&root, "version")?.frame().as_text()?,
        if all { "1.1" } else { "1.0" }
    );
    let doc = field(&root, "docRequests")?
        .children()?
        .next()
        .ok_or(TestError::Missing)??;
    let items = field(&doc, "itemsRequest")?;
    assert_eq!(items.frame().received_bytes(), base_items);
    let carrier = if all {
        field(&root, "readerAuthAll")?
            .children()?
            .next()
            .ok_or(TestError::Missing)??
    } else {
        field(&doc, "readerAuth")?
    };
    let mut children = carrier.children()?;
    let protected = children
        .next()
        .ok_or(TestError::Missing)??
        .frame()
        .as_bytes()?;
    assert_eq!(protected, fixture.protected);
    let unprotected = children.next().ok_or(TestError::Missing)??;
    let mut headers = unprotected.children()?;
    let x5chain = headers.next().ok_or(TestError::Missing)??;
    assert_eq!(x5chain.frame().header().argument(), Some(33));
    assert_eq!(
        headers
            .next()
            .ok_or(TestError::Missing)??
            .frame()
            .as_bytes()?,
        fixture.leaf
    );
    assert!(headers.next().is_none());
    let detached = children.next().ok_or(TestError::Missing)??;
    assert_eq!(detached.frame().received_bytes(), b"\xf6");
    let signature = children
        .next()
        .ok_or(TestError::Missing)??
        .frame()
        .as_bytes()?;
    assert!(children.next().is_none());

    let transcript_view = transcript.view()?;
    let transcript_frame = frame_exact(
        transcript_view.transcript().as_encoded(),
        limits,
        LengthPolicy::DefiniteOnly,
    )?;
    let item_frame = items.frame();
    let payload = if all {
        encoded(&ValueRef::Array(&[
            ValueRef::Text("ReaderAuthenticationAll"),
            ValueRef::Received(&transcript_frame),
            ValueRef::Array(&[ValueRef::Received(item_frame)]),
            ValueRef::Null,
        ]))?
    } else {
        encoded(&ValueRef::Array(&[
            ValueRef::Text("ReaderAuthentication"),
            ValueRef::Received(&transcript_frame),
            ValueRef::Received(item_frame),
        ]))?
    };
    let tag = encoded(&ValueRef::Tag(24, &ValueRef::Bytes(payload.as_bytes())))?;
    let structure = encoded(&ValueRef::Array(&[
        ValueRef::Text("Signature1"),
        ValueRef::Bytes(protected),
        ValueRef::Bytes(&[]),
        ValueRef::Bytes(tag.as_bytes()),
    ]))?;
    let der = cose_signature_to_der(fixture.curve, signature)?;
    let result = match fixture.curve {
        Iso18013SignatureCurve::P256 => crypto_p256::verify_p256_sha256_message_der_interoperable(
            &der,
            structure.as_bytes(),
            fixture.public,
        ),
        Iso18013SignatureCurve::P384 => {
            crypto_p384::verify_p384_der_prehash(&der, structure.as_bytes(), fixture.public)
        }
        Iso18013SignatureCurve::P521 => {
            crypto_p521::verify_p521_der_prehash(&der, structure.as_bytes(), fixture.public)
        }
        _ => return Err(TestError::Signature),
    };
    result.map_err(|_| TestError::Signature)
}

fn exercise(
    transcript: &EncodedProximityTranscript<'_>,
    profile: IsoEncodingProfile,
    target: ReaderAuthenticationTarget,
    fixture: ReaderFixture,
) -> Result<(), TestError> {
    let mut config = trust::configuration(ROOT, trust::NOW)?;
    config.policy.required_leaf_eku_any_of = vec![ExtendedKeyUsagePurpose::Other(
        ObjectIdentifier::parse("1.0.18013.5.1.6").ok_or(TestError::Missing)?,
    )];
    config.policy.require_positive_leaf_serial = true;
    let status = trust::Status::new(None);
    let provisioning = Zeroizing::new(vec![fixture.leaf.to_vec()]);
    let credential = resolve_ssi_reader_credential(
        &provisioning,
        config,
        trust::NOW,
        &SsiCertificateSignatures,
        &status,
    )?;
    let services = Services { leaf: fixture.leaf };
    let checked_profile = verify_reader_certificate_profile(&credential, &services, profile)?;
    let suite = SignatureSuite::iso(fixture.algorithm, fixture.curve)?;
    let signer = |scalar| -> Result<Signer, ContainerError> {
        Ok(Signer {
            key: CryptoVerificationKey::new(
                suite,
                Zeroizing::new(fixture.public.to_vec()),
                [0; 32],
            )?,
            scalar,
            fixture,
        })
    };

    let doc_type = DocumentType::new("org.iso.18013.5.1.mDL")?;
    let namespace = Namespace::new("org.iso.18013.5.1")?;
    let attribute = ElementIdentifier::new("age_over_21")?;
    let elements = [RequestedElement::new(
        &attribute,
        RetentionIntent::TransactionOnly,
    )];
    let namespace = [RequestedNamespace::new(&namespace, &elements)?];
    let document = [DisclosureRequest::new(&doc_type, &namespace)?];
    let request_profile = match profile {
        IsoEncodingProfile::Iso2021 => RequestPlanProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft => RequestPlanProfile::Edition2Draft,
    };
    let plan = DeviceRequestPlan::new(request_profile, &document, None)?;
    let request = encode_device_request::<MAX>(&plan)?;

    let salt = ReallyMeCrypto.digest(DigestAlgorithm::Sha256, transcript.as_encoded())?;
    let device_key =
        Aes256Key::from_derived(ReallyMeCrypto.derive_hkdf_sha256::<AES256_KEY_BYTES>(
            &support::input()?,
            Some(salt.as_bytes()),
            b"SKDevice",
        )?);
    let device_nonce = GcmNonce::from_slice(b"\0\0\0\0\0\0\0\x01\0\0\0\x01")?;
    let body = include_bytes!("../../../fuzz/seeds/device_response/normal-empty");
    let ciphertext = ReallyMeCrypto.encrypt(&device_key, &device_nonce, &[], body)?;
    let (native, observed) =
        session_support::Native::new([session_support::data(ciphertext.as_slice(), Some(20))]);
    let mut control = session_support::Control::default();
    let mut session = ReaderSession::open(
        support::input()?,
        transcript,
        &ReallyMeCrypto,
        &ReallyMeCrypto,
        native,
        &mut control,
    )?;
    let wrong = [ReaderRequestSigner {
        target,
        profile: &checked_profile,
        signer: &signer(1)?,
    }];
    let foreign = *READERS
        .iter()
        .find(|other| other.curve != fixture.curve)
        .ok_or(TestError::Missing)?;
    let foreign_signer = Signer {
        key: CryptoVerificationKey::new(
            SignatureSuite::iso(foreign.algorithm, foreign.curve)?,
            Zeroizing::new(foreign.public.to_vec()),
            [0; 32],
        )?,
        scalar: 11,
        fixture: foreign,
    };
    let wrong_curve = [ReaderRequestSigner {
        target,
        profile: &checked_profile,
        signer: &foreign_signer,
    }];
    assert!(matches!(
        session.authenticate_request(&request, &wrong_curve, trust::NOW),
        Err(ReaderRequestSigningError::CredentialMismatch)
    ));
    let valid = [ReaderRequestSigner {
        target,
        profile: &checked_profile,
        signer: &signer(11)?,
    }];
    let other_edition = match profile {
        IsoEncodingProfile::Iso2021 => IsoEncodingProfile::Edition2Draft,
        IsoEncodingProfile::Edition2Draft => IsoEncodingProfile::Iso2021,
    };
    let other_profile = verify_reader_certificate_profile(&credential, &services, other_edition)?;
    let wrong_edition = [ReaderRequestSigner {
        target,
        profile: &other_profile,
        signer: &signer(11)?,
    }];
    assert!(matches!(
        session.authenticate_request(&request, &wrong_edition, trust::NOW),
        Err(ReaderRequestSigningError::CertificateProfileMismatch)
    ));
    // The provider advertises the correct public key but signs with another
    // private key. The certificate-bound verifier must reject the output.
    assert!(matches!(
        session.authenticate_request(&request, &wrong, trust::NOW),
        Err(ReaderRequestSigningError::Cose(_))
    ));
    assert!(matches!(
        session.authenticate_request(&request, &valid, trust::SIGNED),
        Err(ReaderRequestSigningError::CredentialTimeMismatch)
    ));
    assert!(observed.borrow().sent.is_empty());
    let signed = session.authenticate_request(&request, &valid, trust::NOW)?;
    let reply = session.request_authenticated_response(&ReallyMeCrypto, &signed, &mut control)?;
    assert_eq!(
        reply
            .device_response()?
            .ok_or(TestError::Missing)?
            .document_count(),
        0
    );

    let observed = observed.borrow();
    let wire = observed.sent.first().ok_or(TestError::Missing)?;
    let setup = UnverifiedSessionEstablishment::parse::<MAX>(wire, profile)?;
    let material = ReallyMeCrypto.derive_hkdf_sha256::<AES256_KEY_BYTES>(
        &support::input()?,
        Some(salt.as_bytes()),
        b"SKReader",
    )?;
    let reader_key = Aes256Key::from_derived(material);
    let nonce = GcmNonce::from_slice(b"\0\0\0\0\0\0\0\0\0\0\0\x01")?;
    let actual = ReallyMeCrypto.decrypt(&reader_key, &nonce, &[], setup.encrypted_request())?;
    assert_eq!(actual.as_slice(), signed.request().as_encoded());
    assert_holder_accepts(
        actual.as_slice(),
        transcript,
        request.items_request_bytes(DocumentRequestId::new(0))?,
        target == ReaderAuthenticationTarget::AllDocuments,
        fixture,
    )?;
    Ok(())
}

fn exercise_reader_suite(fixture: ReaderFixture) -> Result<(), TestError> {
    let profile = IsoEncodingProfile::Iso2021;
    let target = ReaderAuthenticationTarget::Document(DocumentRequestId::new(0));
    support::with_transcript(profile, |transcript| {
        Ok(exercise(transcript, profile, target, fixture))
    })??;

    let profile = IsoEncodingProfile::Edition2Draft;
    let target = ReaderAuthenticationTarget::AllDocuments;
    let base = include_bytes!("../../../fuzz/seeds/session_setup/public-raw");
    let base =
        UnverifiedProximityTranscript::parse::<MAX>(base, ProximityHandoverMethod::Qr, profile)?;
    let engagement = include_bytes!("../../../fuzz/seeds/device_engagement/draft-capabilities");
    let key = frame_exact(
        base.reader_key().as_encoded(),
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )?;
    let wire = encoded(&ValueRef::Array(&[
        ValueRef::Tag(24, &ValueRef::Bytes(engagement)),
        ValueRef::Received(&key),
        ValueRef::Null,
    ]))?;
    support::with_raw(
        profile,
        wire.as_bytes(),
        ProximityHandoverMethod::Qr,
        |transcript| Ok(exercise(transcript, profile, target, fixture)),
    )??;
    Ok(())
}

#[test]
fn es256_p256_reader_requests_reach_holder() -> Result<(), TestError> {
    exercise_reader_suite(READERS[0])
}
#[test]
fn es384_p384_reader_requests_reach_holder() -> Result<(), TestError> {
    exercise_reader_suite(READERS[1])
}
#[test]
fn es512_p521_reader_requests_reach_holder() -> Result<(), TestError> {
    exercise_reader_suite(READERS[2])
}
