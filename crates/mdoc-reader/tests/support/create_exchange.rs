// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::trust;
use codec_cbor::general::{
    EncodedCbor, LengthPolicy, Limits, MapEntry, Profile, ValueRef, encode, frame_exact,
};
use cose::containers::{
    AgreementEc2EncodingPolicy, AgreementKey, AgreementKeyPolicy, CryptoAgreementKeyProvider,
    OptionalKeyPolicy, PeerCurve,
};
use mdoc_core::{
    HandoverCapture, IsoEncodingProfile, ProximityEngagementContext, ProximityHandoverMethod,
    SensitiveBytes, SessionData, SessionStatus, SessionStatusKind, UnverifiedDeviceResponse,
    UnverifiedProximityTranscript, UnverifiedSessionEstablishment, encode_proximity_transcript,
    match_proximity_engagement,
};
use mdoc_crypto::{
    Aes256GcmProvider, Aes256Key, CryptoError, DigestAlgorithm, EntropySource, GcmNonce,
    HkdfSha256Provider, P256KeyAgreementProvider, ReallyMeCrypto, Sha2DigestProvider,
};
use mdoc_proximity::{
    ChannelClose, MAX_SESSION_MESSAGE_BYTES, NativeNfcCapabilities, NativeTransportFactory,
    NfcReaderPlan, ProximityTransport, ProximityTransportError, ReaderTransportPlan,
    SessionControl, SessionTransportEvent,
};
use ssi_mdoc::{
    BuildMdocDeviceResponseInput, CoseDeviceAuthSigner, CoseX5ChainIssuerAuthSigner, MdocElement,
    MdocEnvelopeError, MdocIssueConfig, ValidityInfo, issue::issue_mdoc, present_mdoc,
};
use std::{cell::RefCell, rc::Rc};
use thiserror::Error;
use zeroize::{ZeroizeOnDrop, Zeroizing};

pub const DOC_TYPE: &str = "org.iso.18013.5.1.mDL";
pub const NAMESPACE: &str = "org.iso.18013.5.1";
pub const ELEMENT: &str = "family_name";
pub const ISO: IsoEncodingProfile = IsoEncodingProfile::Iso2021;
const RAW: &[u8] = include_bytes!("../../../../fuzz/seeds/session_setup/public-raw");
const ENCODED_CBOR_TAG: u64 = 24;

#[derive(Debug, Error)]
pub enum TestError {
    #[error("synthetic engagement or session message could not be decoded")]
    Wire(#[from] mdoc_core::ReaderError),
    #[error("synthetic NFC acquisition could not be bound to its native carrier")]
    Acquisition(#[from] mdoc_proximity::AcquisitionPlanErrorReason),
    #[error("synthetic transport plan could not be prepared")]
    Plan(#[from] mdoc_proximity::TransportPlanError),
    #[error("synthetic transport capacity could not be configured")]
    Capacity(#[from] mdoc_proximity::NfcError),
    #[error("synthetic crypto operation failed")]
    Crypto(#[from] CryptoError),
    #[error("synthetic credential issue or presentation failed")]
    Issuance(#[from] MdocEnvelopeError),
    #[error("synthetic CBOR encoding failed")]
    Cbor(#[from] codec_cbor::general::CborError),
    #[error("SDK response encoding failed")]
    Encode(#[from] rmdoc_proto_codec::RequestError),
    #[error("SDK response decoding failed")]
    Decode(#[from] buffa::DecodeError),
    #[error("issuer trust provisioning failed")]
    Trust(#[from] mdoc_trust::IssuerTrustError),
    #[error("synthetic fixture did not have the expected value")]
    Fixture,
}

pub fn family_name_cbor() -> Result<EncodedCbor, TestError> {
    Ok(encode(
        &ValueRef::Text("Test"),
        Profile::preferred(),
        Limits::default(),
    )?)
}

fn expected_request() -> Result<EncodedCbor, TestError> {
    // The holder checks the exact wire representation of its expected selection.
    // Build the known answer through Codec independently of the reader request encoder.
    let elements = [MapEntry::new(
        ValueRef::Text(ELEMENT),
        ValueRef::Bool(false),
    )];
    let namespaces = [MapEntry::new(
        ValueRef::Text(NAMESPACE),
        ValueRef::Map(&elements),
    )];
    let items = encode(
        &ValueRef::Map(&[
            MapEntry::new(ValueRef::Text("docType"), ValueRef::Text(DOC_TYPE)),
            MapEntry::new(ValueRef::Text("nameSpaces"), ValueRef::Map(&namespaces)),
        ]),
        Profile::preferred(),
        Limits::default(),
    )?;
    let items_bytes = ValueRef::Bytes(items.as_bytes());
    let document = [MapEntry::new(
        ValueRef::Text("itemsRequest"),
        ValueRef::Tag(ENCODED_CBOR_TAG, &items_bytes),
    )];
    Ok(encode(
        &ValueRef::Map(&[
            MapEntry::new(ValueRef::Text("version"), ValueRef::Text("1.0")),
            MapEntry::new(
                ValueRef::Text("docRequests"),
                ValueRef::Array(&[ValueRef::Map(&document)]),
            ),
        ]),
        Profile::preferred(),
        Limits::default(),
    )?)
}

pub fn missing_issuer_auth() -> Result<EncodedCbor, TestError> {
    let response = UnverifiedDeviceResponse::parse::<1024>(
        include_bytes!("../../../../fuzz/seeds/device_response/signature-document"),
        ISO,
    )?;
    let document = response.document_at(0)?.ok_or(TestError::Fixture)?;
    let device = frame_exact(
        document.device_signed().as_encoded(),
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )?;
    // Preserve the structurally valid DeviceSigned choice and omit the mandatory
    // issuerAuth entry from an otherwise present issuerSigned map.
    let entries = [
        MapEntry::new(ValueRef::Text("docType"), ValueRef::Text(DOC_TYPE)),
        MapEntry::new(ValueRef::Text("issuerSigned"), ValueRef::Map(&[])),
        MapEntry::new(ValueRef::Text("deviceSigned"), ValueRef::Received(&device)),
    ];
    Ok(encode(
        &ValueRef::Map(&[
            MapEntry::new(ValueRef::Text("version"), ValueRef::Text("1.0")),
            MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(0)),
            MapEntry::new(
                ValueRef::Text("documents"),
                ValueRef::Array(&[ValueRef::Map(&entries)]),
            ),
        ]),
        Profile::preferred(),
        Limits::default(),
    )?)
}

pub fn with_plan<R>(
    profile: IsoEncodingProfile,
    run: impl FnOnce(&ReaderTransportPlan<'_>) -> Result<R, TestError>,
) -> Result<R, TestError> {
    let fixture =
        UnverifiedProximityTranscript::parse::<4096>(RAW, ProximityHandoverMethod::Qr, profile)?;
    let capture = HandoverCapture::qr();
    let handover = capture.encode::<32>()?;
    let handover = handover.view(profile)?;
    let context = match_proximity_engagement(fixture.engagement(), &capture, &handover)?;
    let methods = fixture
        .engagement()
        .retrieval_methods()
        .ok_or(TestError::Fixture)?;
    let method = methods
        .methods()?
        .next()
        .transpose()?
        .ok_or(TestError::Fixture)?;
    let nfc = NfcReaderPlan::from_qr(
        &context,
        &method,
        NativeNfcCapabilities::new(255, 256, false)?,
    )?;
    run(&ReaderTransportPlan::Nfc(&nfc))
}

pub struct Entropy(pub u8, pub u32);

impl EntropySource for Entropy {
    fn fill_candidate(&mut self, output: &mut [u8; 32]) -> Result<(), CryptoError> {
        self.1 += 1;
        output.fill(0);
        output[31] = self.0;
        Ok(())
    }
}

#[derive(Clone, Copy)]
#[allow(
    dead_code,
    reason = "each integration binary selects a subset of holder actions"
)]
pub enum HolderAction {
    Present,
    NoDocument,
    BatchNoDocument,
    BatchSignOtherTranscript,
    SignOtherTranscript,
    UncertainDelivery,
    MissingIssuerAuth {
        aggregate: bool,
    },
    Batch {
        count: u8,
        positive: bool,
        bad_last: bool,
    },
}

#[derive(Default)]
pub struct Events {
    pub preparations: u32,
    pub opens: u32,
    pub sends: u32,
    pub receives: u32,
    pub failures: Vec<TestError>,
    pub closes: Vec<ChannelClose>,
    pub drops: u32,
    pub reader_key: Zeroizing<Vec<u8>>,
    pub sent_request: Zeroizing<Vec<u8>>,
}

pub struct Factory<'a> {
    pub context: &'a ProximityEngagementContext<'a>,
    pub action: HolderAction,
    pub events: Rc<RefCell<Events>>,
}

pub struct Holder<'a> {
    context: &'a ProximityEngagementContext<'a>,
    action: HolderAction,
    events: Rc<RefCell<Events>>,
    pending: Option<SensitiveBytes<MAX_SESSION_MESSAGE_BYTES>>,
}

impl ZeroizeOnDrop for Factory<'_> {}
impl ZeroizeOnDrop for Holder<'_> {}

impl<'a> NativeTransportFactory for Factory<'a> {
    type Transport = Holder<'a>;

    fn prepare(
        &mut self,
        plan: &ReaderTransportPlan<'_>,
        _control: &mut dyn SessionControl,
    ) -> Result<Self::Transport, ProximityTransportError> {
        assert!(core::ptr::eq(self.context, plan.context()));
        self.events.borrow_mut().preparations += 1;
        Ok(Holder {
            context: self.context,
            action: self.action,
            events: Rc::clone(&self.events),
            pending: None,
        })
    }
}

impl ProximityTransport for Holder<'_> {
    fn open(&mut self, _control: &mut dyn SessionControl) -> Result<(), ProximityTransportError> {
        self.events.borrow_mut().opens += 1;
        Ok(())
    }

    fn send(
        &mut self,
        message: &[u8],
        _control: &mut dyn SessionControl,
    ) -> Result<(), ProximityTransportError> {
        let mut events = self.events.borrow_mut();
        events.sends += 1;
        if matches!(self.action, HolderAction::UncertainDelivery) {
            return Err(ProximityTransportError::DeliveryUnknown);
        }
        let result = if events.sends == 1 {
            let mut request = Zeroizing::new(Vec::new());
            let result = respond(
                self.context,
                message,
                self.action,
                &mut events.reader_key,
                &mut request,
            )
            .map(|response| self.pending = Some(response));
            events.sent_request = request;
            result
        } else {
            verify_termination(message)
        };
        result.map_err(|error| {
            events.failures.push(error);
            ProximityTransportError::InvalidMessage
        })
    }

    fn receive(
        &mut self,
        _control: &mut dyn SessionControl,
    ) -> Result<SessionTransportEvent, ProximityTransportError> {
        self.events.borrow_mut().receives += 1;
        self.pending
            .take()
            .map(SessionTransportEvent::Message)
            .ok_or(ProximityTransportError::InvalidMessage)
    }

    fn close(&mut self, disposition: ChannelClose) -> Result<(), ProximityTransportError> {
        self.pending.take();
        self.events.borrow_mut().closes.push(disposition);
        Ok(())
    }
}

impl Drop for Holder<'_> {
    fn drop(&mut self) {
        self.events.borrow_mut().drops += 1;
    }
}

fn respond(
    context: &ProximityEngagementContext<'_>,
    establishment: &[u8],
    action: HolderAction,
    recorded_key: &mut Vec<u8>,
    recorded_request: &mut Vec<u8>,
) -> Result<SensitiveBytes<MAX_SESSION_MESSAGE_BYTES>, TestError> {
    let wire = UnverifiedSessionEstablishment::parse::<MAX_SESSION_MESSAGE_BYTES>(
        establishment,
        context.engagement().encoding_profile(),
    )?;
    let agreement_key = AgreementKey::from_slice(
        wire.reader_key().unverified_key_cbor(),
        AgreementKeyPolicy {
            allowed_curves: &[PeerCurve::P256],
            optional_parameters: OptionalKeyPolicy::IsoPeer,
            ec2_encoding: AgreementEc2EncodingPolicy::FullCoordinatesOnly,
        },
        &CryptoAgreementKeyProvider,
    )
    .map_err(|_| TestError::Fixture)?;
    recorded_key.extend_from_slice(agreement_key.public_material());

    let transcript = encode_proximity_transcript::<4096>(context, wire.reader_key())?;
    let crypto = ReallyMeCrypto;
    let holder_key = crypto.generate_key_pair(&mut Entropy(1, 0))?;
    let reader_key = crypto.parse_public_key(agreement_key.public_material())?;
    let shared = crypto.derive_shared_secret(&holder_key, &reader_key)?;
    let salt = crypto.digest(DigestAlgorithm::Sha256, transcript.as_encoded())?;
    let request_key = Aes256Key::from_derived(crypto.derive_hkdf_sha256(
        &shared,
        Some(salt.as_bytes()),
        b"SKReader",
    )?);
    let request = crypto.decrypt(
        &request_key,
        &GcmNonce::from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])?,
        &[],
        wire.encrypted_request(),
    )?;
    recorded_request.extend_from_slice(request.as_slice());
    if !matches!(
        action,
        HolderAction::Batch { .. }
            | HolderAction::BatchNoDocument
            | HolderAction::BatchSignOtherTranscript
            | HolderAction::MissingIssuerAuth { aggregate: true }
    ) {
        assert_eq!(request.as_slice(), expected_request()?.as_bytes());
    }

    let actual = transcript.view()?;
    let signing_transcript = match action {
        HolderAction::SignOtherTranscript | HolderAction::BatchSignOtherTranscript => RAW,
        HolderAction::Present
        | HolderAction::NoDocument
        | HolderAction::UncertainDelivery
        | HolderAction::MissingIssuerAuth { .. }
        | HolderAction::Batch { .. }
        | HolderAction::BatchNoDocument => actual.transcript().as_encoded(),
    };
    let presented = Zeroizing::new(
        if matches!(
            action,
            HolderAction::NoDocument | HolderAction::BatchNoDocument
        ) {
            include_bytes!("../../../../fuzz/seeds/device_response/normal-empty").to_vec()
        } else if matches!(action, HolderAction::MissingIssuerAuth { .. }) {
            missing_issuer_auth()?.as_bytes().to_vec()
        } else if matches!(action, HolderAction::BatchSignOtherTranscript) {
            // Only the detached device signature uses the other transcript. The
            // response below is encrypted with the active session key.
            assert_ne!(signing_transcript, actual.transcript().as_encoded());
            present_batch(context, signing_transcript, 1, true, false)?
        } else if let HolderAction::Batch {
            count,
            positive,
            bad_last,
        } = action
        {
            present_batch(context, signing_transcript, count, positive, bad_last)?
        } else {
            present(context, signing_transcript)?
        },
    );
    let response_key = Aes256Key::from_derived(crypto.derive_hkdf_sha256(
        &shared,
        Some(salt.as_bytes()),
        b"SKDevice",
    )?);
    let ciphertext = crypto.encrypt(
        &response_key,
        &GcmNonce::from_slice(&[0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1])?,
        &[],
        &presented,
    )?;
    let fields = [MapEntry::new(
        ValueRef::Text("data"),
        ValueRef::Bytes(ciphertext.as_slice()),
    )];
    let message = encode(
        &ValueRef::Map(&fields),
        Profile::preferred(),
        Limits::default(),
    )?;
    Ok(SensitiveBytes::copy_from_slice(message.as_bytes())?)
}

fn present(
    context: &ProximityEngagementContext<'_>,
    transcript: &[u8],
) -> Result<Vec<u8>, TestError> {
    let mut issuer_key = Zeroizing::new([0; 32]);
    issuer_key[31] = 2;
    let mut device_key = Zeroizing::new([0; 32]);
    device_key[31] = 1;
    let issued = issue_mdoc(
        &MdocIssueConfig::new(
            DOC_TYPE,
            ValidityInfo {
                signed: trust::SIGNED,
                valid_from: trust::SIGNED,
                valid_until: trust::NOW + 120,
                expected_update: None,
            },
            context
                .engagement()
                .security()
                .unverified_device_key_cbor()
                .to_vec(),
        ),
        &[
            MdocElement {
                namespace: NAMESPACE.into(),
                element_identifier: ELEMENT.into(),
                element_value_cbor: family_name_cbor()?.as_bytes().to_vec(),
                random: Vec::new(),
            },
            MdocElement {
                namespace: NAMESPACE.into(),
                element_identifier: "given_name".into(),
                element_value_cbor: encode(
                    &ValueRef::Text("Hidden"),
                    Profile::preferred(),
                    Limits::default(),
                )?
                .as_bytes()
                .to_vec(),
                random: Vec::new(),
            },
        ],
        &CoseX5ChainIssuerAuthSigner {
            algorithm: cose::CoseSignatureAlgorithm::Es256,
            private_key: issuer_key.as_slice(),
            kid: None,
            x5chain_der: &[trust::LEAF.to_vec()],
        },
    )?;
    // Deliberately return an extra issuer attribute. Only the authentic requested
    // attribute can leave the SDK as a disclosure.
    Ok(present_mdoc(
        BuildMdocDeviceResponseInput {
            issuer_signed: issued.document,
            session_transcript_cbor: transcript.to_vec(),
            device_name_spaces_cbor: None,
            issuer_namespaces: None,
        },
        &CoseDeviceAuthSigner {
            alg: cose::Algorithm::P256,
            private_key: device_key.as_slice(),
            kid: None,
        },
    )?)
}

fn verify_termination(message: &[u8]) -> Result<(), TestError> {
    let termination = SessionData::parse::<32>(message, ISO)?;
    assert_eq!(
        termination.status().map(SessionStatus::kind),
        Some(SessionStatusKind::SessionTermination)
    );
    assert!(termination.encrypted_data().is_none());
    Ok(())
}

fn present_batch(
    context: &ProximityEngagementContext<'_>,
    transcript: &[u8],
    count: u8,
    positive: bool,
    bad_last: bool,
) -> Result<Vec<u8>, TestError> {
    let mut responses = Vec::new();
    for index in 0..count {
        let mut issuer_key = Zeroizing::new([0u8; 32]);
        issuer_key[31] = 2;
        let mut device_key = Zeroizing::new([0u8; 32]);
        device_key[31] = if bad_last && index == count - 1 { 2 } else { 1 };
        let age = if positive {
            "age_over_21"
        } else {
            "age_over_16"
        };
        let flag = encode(
            &ValueRef::Bool(positive),
            Profile::preferred(),
            Limits::default(),
        )?;
        let expiry = encode(
            &ValueRef::Tag(1004, &ValueRef::Text("2030-01-01")),
            Profile::preferred(),
            Limits::default(),
        )?;
        let issued = issue_mdoc(
            &MdocIssueConfig::new(
                DOC_TYPE,
                ValidityInfo {
                    signed: trust::SIGNED,
                    valid_from: trust::SIGNED,
                    valid_until: trust::NOW + 120,
                    expected_update: None,
                },
                context
                    .engagement()
                    .security()
                    .unverified_device_key_cbor()
                    .to_vec(),
            ),
            &[
                MdocElement {
                    namespace: NAMESPACE.into(),
                    element_identifier: age.into(),
                    element_value_cbor: flag.as_bytes().to_vec(),
                    random: Vec::new(),
                },
                MdocElement {
                    namespace: NAMESPACE.into(),
                    element_identifier: "expiry_date".into(),
                    element_value_cbor: expiry.as_bytes().to_vec(),
                    random: Vec::new(),
                },
                MdocElement {
                    namespace: NAMESPACE.into(),
                    element_identifier: "family_name".into(),
                    element_value_cbor: family_name_cbor()?.as_bytes().to_vec(),
                    random: Vec::new(),
                },
            ],
            &CoseX5ChainIssuerAuthSigner {
                algorithm: cose::CoseSignatureAlgorithm::Es256,
                private_key: issuer_key.as_slice(),
                kid: None,
                x5chain_der: &[trust::LEAF.to_vec()],
            },
        )?;
        responses.push(Zeroizing::new(present_mdoc(
            BuildMdocDeviceResponseInput {
                issuer_signed: issued.document,
                session_transcript_cbor: transcript.to_vec(),
                device_name_spaces_cbor: None,
                issuer_namespaces: None,
            },
            &CoseDeviceAuthSigner {
                alg: cose::Algorithm::P256,
                private_key: device_key.as_slice(),
                kid: None,
            },
        )?));
    }
    let views = responses
        .iter()
        .map(|response| {
            mdoc_core::UnverifiedDeviceResponse::parse::<65536>(
                response,
                context.engagement().encoding_profile(),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut frames = Vec::new();
    for parsed in &views {
        let document = parsed.document_at(0)?.ok_or(TestError::Fixture)?;
        frames.push(frame_exact(
            document.as_encoded(),
            Limits::default(),
            LengthPolicy::DefiniteOnly,
        )?);
    }
    let values = frames.iter().map(ValueRef::Received).collect::<Vec<_>>();
    let fields = [
        MapEntry::new(
            ValueRef::Text("version"),
            ValueRef::Text(if context.engagement().encoding_profile() == ISO {
                "1.0"
            } else {
                "1.1"
            }),
        ),
        MapEntry::new(ValueRef::Text("documents"), ValueRef::Array(&values)),
        MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(0)),
    ];
    Ok(encode(
        &ValueRef::Map(&fields),
        Profile::preferred(),
        Limits::default(),
    )?
    .as_bytes()
    .to_vec())
}
