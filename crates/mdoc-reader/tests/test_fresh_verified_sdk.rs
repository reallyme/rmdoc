// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify the native-facing SDK operation from acquisition to selected disclosures.

#[path = "support/create_exchange.rs"]
mod exchange;
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod trust;

use buffa::{DecodeOptions, Message};
use exchange::{
    DOC_TYPE, ELEMENT, Entropy, Events, Factory, HolderAction, ISO, NAMESPACE, TestError,
    family_name_cbor, missing_issuer_auth, with_plan,
};
use hex_literal::hex;
use mdoc_core::{
    ErrorReason, HandoverCapture, IsoEncodingProfile, ResponseField, ResponseWireErrorReason,
    UnverifiedDeviceResponse, WireErrorReason,
};
use mdoc_crypto::{ReallyMeCrypto, Sign1Limits, Sign1Suite};
use mdoc_proximity::{
    AcquisitionPlanErrorReason, ChannelClose, NativeBleCapabilities, NativeNfcCapabilities,
    NfcCarrierConfiguration, NfcHandoverTransport, QrMethodSelection, QrTransport,
    ReaderAcquisition, ReaderBleRole, ReaderTransportPlan, SessionControl, SessionInterruption,
};
use mdoc_reader::{
    FreshReaderOperation, IssuerVerification, ProvisionedProximityVerification,
    ProximityDocumentVerification,
};
use mdoc_trust::{
    IssuerCertificateScope, IssuerStatusSources, IssuerTrustErrorReason, IssuerTrustProvision,
    SsiCertificateSignatures,
};
use rmdoc_proto_codec::v1::{
    DeviceProof, DisclosureSource, DocumentAbsenceReason, DocumentSelection, ElementSelection,
    EncodeRequest, NamespaceSelection, RequestErrorReason, RequestProfile, RetentionIntent,
    VerificationErrorReason, VerifyResponse, verify_response::Outcome,
};
use ssi_revocation::{OcspPolicy, SoftFailMode, StatusCheckError};
use ssi_trust::TrustSourceEvidence;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};
use zeroize::Zeroizing;

const MULTI_REQUEST: &[u8] = include_bytes!("../../../vectors/sdk_request/draft-use-case.binpb");
const COMMON_REQUEST: &[u8] = include_bytes!("../../../vectors/sdk_request/common.binpb");
// NFC DeviceEngagement with the synthetic holder's P-256 key and no retrieval methods.
const NFC_ENGAGEMENT: &[u8] = &hex!(
    "a20063312e30018201d818584ba4010220012158206b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
     2258204fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
);

#[test]
fn fresh_encrypted_exchanges_authenticate_and_project_only_requested_values()
-> Result<(), TestError> {
    let command = command();
    let (first, first_events) = run_exchange(&command, 2, HolderAction::Present, None)?;
    let (second, second_events) = run_exchange(&command, 3, HolderAction::Present, None)?;
    for response in [first, second] {
        let Some(Outcome::Verified(document)) = response.outcome.as_ref() else {
            return Err(TestError::Fixture);
        };
        assert_eq!(
            document.device_proof.as_known(),
            Some(DeviceProof::Signature)
        );
        assert_eq!(document.undisclosed_element_count, 0);
        let [item] = &document.disclosures[..] else {
            return Err(TestError::Fixture);
        };
        assert_eq!(item.namespace.as_str(), NAMESPACE);
        assert_eq!(item.identifier.as_str(), ELEMENT);
        assert_eq!(item.source.as_known(), Some(DisclosureSource::Issuer));
        assert_eq!(item.value_cbor.as_slice(), family_name_cbor()?.as_bytes());
    }
    let first = first_events.borrow();
    let second = second_events.borrow();
    assert!(first.reader_key.len() == 65 && second.reader_key.len() == 65);
    assert_ne!(*first.reader_key, *second.reader_key);
    Ok(())
}

#[test]
fn static_and_negotiated_nfc_authenticate_the_active_transcript() -> Result<(), TestError> {
    let carrier = NfcCarrierConfiguration::from_native_record(
        b"iso.org:18013:nfc",
        b"nfc",
        b"nfc",
        &[1, 2, 1, 255, 3, 2, 1, 0],
    )?;
    let native = NativeNfcCapabilities::new(255, 256, false)?;
    // Radio and NDEF decoding are platform responsibilities. Bind the original
    // handover bytes after the platform supplies the native carrier association.
    let select = b"\xd1\x02\x01Hs\x15";
    let request = b"\xd1\x02\x01Hr\x15";
    let command = command();
    for (capture, expected_request) in [
        (HandoverCapture::nfc_static(select)?, None),
        (
            HandoverCapture::nfc_negotiated(select, request)?,
            Some(request.as_slice()),
        ),
    ] {
        ReaderAcquisition::Nfc {
            engagement: NFC_ENGAGEMENT,
            capture,
            transport: NfcHandoverTransport::Nfc {
                carrier: &carrier,
                native,
            },
        }
        .with_transport_plan(ISO, |selection| {
            assert_eq!(
                selection.context().handover().select_message(),
                Some(select.as_slice())
            );
            assert_eq!(
                selection.context().handover().request_message(),
                expected_request
            );
            let (verified, _) =
                run_selected_exchange(selection, &command, 2, HolderAction::Present, None)?;
            let Some(Outcome::Verified(document)) = verified.outcome.as_ref() else {
                return Err(TestError::Fixture);
            };
            let [disclosure] = &document.disclosures[..] else {
                return Err(TestError::Fixture);
            };
            assert_eq!(disclosure.identifier.as_str(), ELEMENT);
            assert_eq!(
                disclosure.value_cbor.as_slice(),
                family_name_cbor()?.as_bytes()
            );
            let (wrong_transcript, _) = run_selected_exchange(
                selection,
                &command,
                2,
                HolderAction::SignOtherTranscript,
                None,
            )?;
            assert_failure(
                wrong_transcript,
                VerificationErrorReason::AuthenticationFailed,
            );
            Ok::<(), TestError>(())
        })??;
    }
    Ok(())
}

#[test]
fn reserved_engagement_fields_preserve_authentication_and_duplicate_fields_fail()
-> Result<(), TestError> {
    let transport = QrTransport::Ble {
        role: ReaderBleRole::CentralClient,
        native: NativeBleCapabilities::new(true, false),
    };
    let mut engagement = Vec::from([0xa6]);
    engagement.extend_from_slice(NFC_ENGAGEMENT.get(1..).ok_or(TestError::Fixture)?);
    // Add a BLE GATT peripheral-server carrier and unassigned integer labels 5, 24, and 65535.
    engagement.extend_from_slice(&hex!(
        "0281830201a300f501f40a5000112233445546778899aabbccddeeff05637266751818a101f519fffff4"
    ));
    let command = command();
    let uri = b"mdoc:pgBjMS4wAYIB2BhYS6QBAiABIVggaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpYiWCBP40Li_hp_m47n60p8D54WK84zV2sxXs7LtkBoN79R9QKBgwIBowD1AfQKUAARIjNEVUZ3iJmqu8zd7v8FY3JmdRgYoQH1Gf__9A";
    ReaderAcquisition::Qr {
        uri,
        method: QrMethodSelection::FirstCompatible,
        transport,
    }
    .with_transport_plan(ISO, |selection| {
        assert_eq!(selection.context().engagement().as_encoded(), engagement);
        let (response, _) =
            run_selected_exchange(selection, &command, 2, HolderAction::Present, None)?;
        assert!(matches!(response.outcome, Some(Outcome::Verified(_))));
        Ok::<(), TestError>(())
    })??;

    // RFC 8949 §5.6 makes map-key uniqueness independent of the value's interpretation.
    let duplicate_uri = b"mdoc:pwBjMS4wAYIB2BhYS6QBAiABIVggaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpYiWCBP40Li_hp_m47n60p8D54WK84zV2sxXs7LtkBoN79R9QKBgwIBowD1AfQKUAARIjNEVUZ3iJmqu8zd7v8FY3JmdRgYoQH1Gf__9AVlZXh0cmE";
    let outcome = ReaderAcquisition::Qr {
        uri: duplicate_uri,
        method: QrMethodSelection::FirstCompatible,
        transport,
    }
    .with_transport_plan(ISO, |_| ());
    let Err(AcquisitionPlanErrorReason::Wire(error)) = outcome else {
        return Err(TestError::Fixture);
    };
    assert_eq!(
        error.reason(),
        ErrorReason::Wire(WireErrorReason::DuplicateKey)
    );
    Ok(())
}

#[test]
fn other_transcript_and_revoked_signer_never_produce_disclosures() -> Result<(), TestError> {
    let command = command();
    for (action, status) in [
        (HolderAction::SignOtherTranscript, None),
        (HolderAction::Present, Some(StatusCheckError::Revoked)),
        (HolderAction::Present, Some(StatusCheckError::Unavailable)),
    ] {
        let (response, _) = run_exchange(&command, 2, action, status)?;
        assert_failure(response, VerificationErrorReason::AuthenticationFailed);
    }
    Ok(())
}

#[test]
fn uncertain_delivery_aborts_without_retry_or_status_lookup() -> Result<(), TestError> {
    let (response, _) = run_exchange(&command(), 2, HolderAction::UncertainDelivery, None)?;
    assert_failure(response, VerificationErrorReason::SessionFailed);
    Ok(())
}

#[test]
fn missing_issuer_auth_is_a_document_failure_after_encrypted_delivery() -> Result<(), TestError> {
    let missing = missing_issuer_auth()?;
    let Err(error) = UnverifiedDeviceResponse::parse::<1024>(missing.as_bytes(), ISO) else {
        return Err(TestError::Fixture);
    };
    assert_eq!(
        error,
        ResponseWireErrorReason::MissingField(ResponseField::IssuerAuth).into()
    );
    let (response, _) = run_exchange(
        &command(),
        2,
        HolderAction::MissingIssuerAuth { aggregate: false },
        None,
    )?;
    assert_failure(response, VerificationErrorReason::InvalidDocument);
    Ok(())
}

#[test]
fn rejects_bad_commands_and_interruption_before_native_preparation() -> Result<(), TestError> {
    for (profile, command, interruption, expected) in [
        (
            ISO,
            b"\xff".as_slice(),
            None,
            Outcome::InvalidRequest(RequestErrorReason::MalformedProtobuf.into()),
        ),
        (
            ISO,
            MULTI_REQUEST,
            None,
            Outcome::Failure(VerificationErrorReason::UnsupportedRequest.into()),
        ),
        (
            IsoEncodingProfile::Edition2Draft,
            COMMON_REQUEST,
            None,
            Outcome::Failure(VerificationErrorReason::UnsupportedRequest.into()),
        ),
        (
            ISO,
            COMMON_REQUEST,
            Some(SessionInterruption::Cancelled),
            Outcome::Failure(VerificationErrorReason::SessionFailed.into()),
        ),
        (
            ISO,
            COMMON_REQUEST,
            Some(SessionInterruption::Deadline),
            Outcome::Failure(VerificationErrorReason::SessionFailed.into()),
        ),
    ] {
        with_plan(profile, |selection| {
            let events = Rc::new(RefCell::new(Events::default()));
            let mut factory = Factory {
                context: selection.context(),
                action: HolderAction::UncertainDelivery,
                events: Rc::clone(&events),
            };
            let mut entropy = Entropy(2, 0);
            let mut control = Control(interruption);
            let status = trust::Status::new(None);
            let response = FreshReaderOperation {
                selection,
                factory: &mut factory,
                crypto: &ReallyMeCrypto,
                entropy: &mut entropy,
                control: &mut control,
            }
            .verify_protobuf(command, policy(&status), trust::profiled)?;
            assert_eq!(decode(response.as_slice())?.outcome, Some(expected));
            assert_eq!(entropy.1, 0);
            assert_eq!(events.borrow().preparations, 0);
            assert_eq!(status.calls.get(), 0);
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn provisioned_clock_is_sampled_after_receipt_and_closure() -> Result<(), TestError> {
    let request = command();
    let (verified, observed_time) =
        run_provisioned(&request, HolderAction::Present, Ok(trust::NOW), None)?;
    assert!(matches!(verified.outcome, Some(Outcome::Verified(_))));
    assert_eq!(observed_time, trust::NOW);

    let expired_time = trust::NOW + 121;
    let (expired, _) = run_provisioned(&request, HolderAction::Present, Ok(expired_time), None)?;
    assert_failure(expired, VerificationErrorReason::AuthenticationFailed);

    let (revoked, observed_time) = run_provisioned(
        &request,
        HolderAction::Present,
        Ok(trust::NOW),
        Some(StatusCheckError::Revoked),
    )?;
    assert_eq!(observed_time, trust::NOW);
    assert_failure(revoked, VerificationErrorReason::AuthenticationFailed);

    let (unavailable, observed_time) = run_provisioned(
        &request,
        HolderAction::Present,
        Err(IssuerTrustErrorReason::ClockUnavailable),
        None,
    )?;
    assert_eq!(observed_time, 0);
    assert_failure(unavailable, VerificationErrorReason::AuthenticationFailed);
    Ok(())
}

#[test]
fn no_candidate_response_or_invalid_input_skips_the_presentation_clock() -> Result<(), TestError> {
    let (absent, observed_time) = run_provisioned(
        &command(),
        HolderAction::NoDocument,
        Err(IssuerTrustErrorReason::ClockUnavailable),
        None,
    )?;
    assert_eq!(
        absent.outcome,
        Some(Outcome::NoDocument(
            DocumentAbsenceReason::NotDisclosed.into()
        ))
    );
    assert_eq!(observed_time, 0);
    let (invalid, observed_time) = run_provisioned(
        b"\xff",
        HolderAction::Present,
        Err(IssuerTrustErrorReason::ClockUnavailable),
        None,
    )?;
    assert_eq!(
        invalid.outcome,
        Some(Outcome::InvalidRequest(
            RequestErrorReason::MalformedProtobuf.into()
        ))
    );
    assert_eq!(observed_time, 0);
    Ok(())
}

fn run_provisioned(
    command: &[u8],
    action: HolderAction,
    presentation: Result<u64, IssuerTrustErrorReason>,
    status_failure: Option<StatusCheckError>,
) -> Result<(VerifyResponse, u64), TestError> {
    with_plan(ISO, |selection| {
        let events = Rc::new(RefCell::new(Events::default()));
        let mut factory = Factory {
            context: selection.context(),
            action,
            events: Rc::clone(&events),
        };
        let status = trust::Status::new(status_failure);
        let issuer = IssuerTrustProvision::mdl_from_iaca_der(
            &[trust::PROFILE_ROOT],
            TrustSourceEvidence {
                source_id: [5; 32],
                snapshot_id: [6; 32],
            },
            IssuerStatusSources {
                ocsp: None,
                crl: Some(&status),
                ocsp_policy: OcspPolicy::default(),
                soft_fail: SoftFailMode::Strict,
            },
        )?;
        let calls = Cell::new(0u32);
        let response = FreshReaderOperation {
            selection,
            factory: &mut factory,
            crypto: &ReallyMeCrypto,
            entropy: &mut Entropy(2, 0),
            control: &mut Control(None),
        }
        .verify_provisioned_protobuf(
            command,
            ProvisionedProximityVerification {
                issuer,
                device_suites: &[Sign1Suite::Es256P256],
                device_limits: Sign1Limits::default(),
            },
            || {
                calls.set(calls.get() + 1);
                let trace = events.borrow();
                assert_eq!(trace.receives, 1);
                assert_eq!(trace.closes, [ChannelClose::Graceful]);
                assert_eq!(trace.drops, 1);
                presentation.map_err(Into::into)
            },
        )?;
        assert!(events.borrow().failures.is_empty());
        let outcome = decode(response.as_slice())?;
        let has_candidate =
            events.borrow().receives == 1 && matches!(action, HolderAction::Present);
        assert_eq!(calls.get(), u32::from(has_candidate));
        Ok((outcome, status.seen_time.get()))
    })
}

fn run_exchange(
    command: &[u8],
    seed: u8,
    action: HolderAction,
    status_failure: Option<StatusCheckError>,
) -> Result<(VerifyResponse, Rc<RefCell<Events>>), TestError> {
    with_plan(ISO, |selection| {
        run_selected_exchange(selection, command, seed, action, status_failure)
    })
}

fn run_selected_exchange(
    selection: &ReaderTransportPlan<'_>,
    command: &[u8],
    seed: u8,
    action: HolderAction,
    status_failure: Option<StatusCheckError>,
) -> Result<(VerifyResponse, Rc<RefCell<Events>>), TestError> {
    let events = Rc::new(RefCell::new(Events::default()));
    let mut factory = Factory {
        context: selection.context(),
        action,
        events: Rc::clone(&events),
    };
    let mut entropy = Entropy(seed, 0);
    let status = trust::Status::new(status_failure);
    let response = FreshReaderOperation {
        selection,
        factory: &mut factory,
        crypto: &ReallyMeCrypto,
        entropy: &mut entropy,
        control: &mut Control(None),
    }
    .verify_protobuf(command, policy(&status), trust::profiled)?;
    {
        let trace = events.borrow();
        assert!(trace.failures.is_empty(), "{:?}", trace.failures);
        assert_eq!(entropy.1, 1);
        assert_eq!(trace.preparations, 1);
        assert_eq!(trace.opens, 1);
        assert_eq!(trace.drops, 1);
        if matches!(action, HolderAction::UncertainDelivery) {
            assert_eq!(trace.sends, 1);
            assert_eq!(trace.receives, 0);
            assert_eq!(trace.closes, [ChannelClose::Abort]);
            assert_eq!(status.calls.get(), 0);
        } else if matches!(action, HolderAction::MissingIssuerAuth { .. }) {
            assert_eq!(trace.sends, 1);
            assert_eq!(trace.receives, 1);
            assert_eq!(trace.closes, [ChannelClose::Abort]);
            assert_eq!(status.calls.get(), 0);
        } else {
            assert_eq!(trace.sends, 2);
            assert_eq!(trace.receives, 1);
            assert_eq!(trace.closes, [ChannelClose::Graceful]);
            assert_eq!(status.calls.get(), 1);
            assert_eq!(status.seen_time.get(), trust::NOW);
        }
    }
    Ok((decode(response.as_slice())?, events))
}

fn assert_failure(response: VerifyResponse, expected: VerificationErrorReason) {
    assert_eq!(response.outcome, Some(Outcome::Failure(expected.into())));
}

fn decode(response: &[u8]) -> Result<VerifyResponse, TestError> {
    Ok(DecodeOptions::new()
        .reject_unknown_fields()
        .decode_from_slice(response)?)
}

fn policy(status: &trust::Status) -> ProximityDocumentVerification<'_> {
    ProximityDocumentVerification {
        issuer: IssuerVerification {
            now: trust::NOW,
            scope: IssuerCertificateScope::MobileDrivingLicence,
            certificate_signatures: &SsiCertificateSignatures,
            certificate_status: status,
        },
        device_suites: &[Sign1Suite::Es256P256],
        device_limits: Sign1Limits::default(),
    }
}

fn command() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        EncodeRequest {
            profile: RequestProfile::Iso2021.into(),
            documents: vec![DocumentSelection {
                document_type: DOC_TYPE.into(),
                namespaces: vec![NamespaceSelection {
                    namespace: NAMESPACE.into(),
                    elements: vec![ElementSelection {
                        identifier: ELEMENT.into(),
                        retention: RetentionIntent::TransactionOnly.into(),
                    }]
                    .into(),
                }]
                .into(),
                information: Default::default(),
            }]
            .into(),
            use_cases: Default::default(),
            device_extensions: Default::default(),
        }
        .encode_to_vec(),
    )
}

struct Control(Option<SessionInterruption>);

impl SessionControl for Control {
    fn check(&mut self) -> Result<(), SessionInterruption> {
        self.0.map_or(Ok(()), Err)
    }
}
