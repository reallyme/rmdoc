// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! An aggregate DeviceMac result requires the actual reader agreement owner.
#[path = "support/create_batch_exchange.rs"]
mod batch;
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod certificate;
#[path = "../../mdoc-mdl/tests/support/create_profile.rs"]
mod create_profile;
#[path = "../../mdoc-mdl/tests/support/create_session_age.rs"]
mod holder;
#[path = "support/create_batch_mac.rs"]
mod mac;
#[path = "../../mdoc-proximity/tests/session_support/mod.rs"]
mod session_support;
#[path = "../../mdoc-mdl/tests/support/mod.rs"]
mod support;
use mdoc_core::IsoEncodingProfile as Profile;
use mdoc_crypto::{
    CryptoError, EntropySource, P256AgreementKey, P256KeyAgreementProvider, ReallyMeCrypto,
    Sign1Limits,
};
use mdoc_mdl::{NoDrivingConstraintRules, ProfileKind, ProfilePurpose};
use mdoc_proximity::ReaderSession;
use mdoc_reader::{BatchVerificationProviders, verify_batch_request};
use mdoc_trust::SsiCertificateSignatures;
use rmdoc_proto_codec::{
    decode_batch_request_protobuf,
    v1::{BatchVerificationErrorReason, DeviceProof, verify_batch_response::Outcome},
};
use support::TestError;
struct Entropy(u8);
impl EntropySource for Entropy {
    fn fill_candidate(&mut self, output: &mut [u8; 32]) -> Result<(), CryptoError> {
        output.fill(0);
        output[31] = self.0;
        Ok(())
    }
}
#[test]
fn mac_requires_actual_live_reader_key_before_any_sdk_disclosures() -> Result<(), TestError> {
    for encoding in [Profile::Iso2021, Profile::Edition2Draft] {
        holder::with_session(encoding, |transcript| {
            let reader = ReallyMeCrypto.generate_key_pair(&mut Entropy(2))?;
            let other = ReallyMeCrypto.generate_key_pair(&mut Entropy(3))?;
            let device = ReallyMeCrypto.generate_key_pair(&mut Entropy(1))?;
            let peer =
                ReallyMeCrypto.parse_public_key(device.public_key().as_sec1_uncompressed())?;
            let public = cose::containers::AgreementKey::from_public_key(
                cose::containers::PeerCurve::P256,
                reader.public_key().as_sec1_uncompressed(),
                cose::containers::PeerPointEncoding::Ec2Coordinates,
                cose::containers::AgreementKeyPolicy {
                    allowed_curves: &[cose::containers::PeerCurve::P256],
                    optional_parameters: cose::containers::OptionalKeyPolicy::IsoPeer,
                    ec2_encoding: cose::containers::AgreementEc2EncodingPolicy::FullCoordinatesOnly,
                },
                &cose::containers::CryptoAgreementKeyProvider,
            )
            .map_err(|_| TestError::Missing)?;
            let key = codec_cbor::general::encode(
                &codec_cbor::general::ValueRef::Tag(
                    24,
                    &codec_cbor::general::ValueRef::Bytes(public.original_cose_key()),
                ),
                codec_cbor::general::Profile::preferred(),
                codec_cbor::general::Limits::default(),
            )?;
            let key =
                mdoc_core::UnverifiedReaderKeyBytes::parse::<65536>(key.as_bytes(), encoding)?;
            let actual =
                mdoc_core::encode_proximity_transcript::<65536>(transcript.context(), &key)?;
            let transcript = &actual;
            let signed = batch::signed(transcript, 1)?;
            for selected_key in [None, Some(&other), Some(&reader)] {
                let shared = ReallyMeCrypto.derive_shared_secret(&reader, &peer)?;
                let body = mac::replace(signed.as_bytes(), transcript, &shared)?;
                let encrypted = mac::envelope(body.as_bytes(), transcript, &shared)?;
                let (native, _) = session_support::Native::new([encrypted.to_vec()]);
                let mut control = session_support::Control::default();
                let mut session = ReaderSession::open(
                    shared,
                    transcript,
                    &ReallyMeCrypto,
                    &ReallyMeCrypto,
                    native,
                    &mut control,
                )
                .map_err(|_| TestError::Missing)?;
                let mut command = decode_batch_request_protobuf(include_bytes!(
                    "../../../vectors/sdk_batch/request-aggregate-positive.binpb"
                ))
                .map_err(|_| TestError::Missing)?;
                if encoding == Profile::Edition2Draft {
                    command
                        .selection
                        .as_option_mut()
                        .ok_or(TestError::Missing)?
                        .profile = rmdoc_proto_codec::v1::RequestProfile::Edition2Draft.into();
                }
                let kind = if encoding == Profile::Iso2021 {
                    ProfileKind::Iso2021
                } else {
                    ProfileKind::Edition2Draft
                };
                let policy = create_profile::policy(kind, ProfilePurpose::Identification);
                let policies = [&policy];
                let status = certificate::Status::new(None);
                let providers = BatchVerificationProviders {
                    issuers: &holder::Issuers,
                    certificate_signatures: &SsiCertificateSignatures,
                    certificate_status: &status,
                    profiles: &policies,
                    profile_trust: &holder::Issuers,
                    credential_status: &create_profile::Status::Good,
                    driving_rules: &NoDrivingConstraintRules,
                    calendar: None,
                    issuer_suites: holder::SUITES,
                    // An empty signature allowlist permits only the independently verified MAC.
                    device_suites: &[],
                    device_limits: Sign1Limits::default(),
                    recipients: &[],
                    reader_authentication: None,
                };
                let result = verify_batch_request(
                    &mut session,
                    &command,
                    &ReallyMeCrypto,
                    providers,
                    selected_key,
                    || Ok(certificate::NOW),
                    &mut control,
                );
                if selected_key.is_some_and(|key| core::ptr::eq(key, &reader)) {
                    let Some(Outcome::Assessed(result)) = result.outcome.as_ref() else {
                        return Err(TestError::Missing);
                    };
                    assert_eq!(
                        result.associations[0].device_proof.as_known(),
                        Some(DeviceProof::Mac)
                    );
                    assert_eq!(
                        result.associations[0].disclosures[0].value_cbor.as_slice(),
                        b"\xf5"
                    );
                } else {
                    assert_eq!(
                        result.outcome,
                        Some(Outcome::Failure(
                            BatchVerificationErrorReason::AuthenticationFailed.into()
                        ))
                    );
                }
            }
            Ok(())
        })?;
    }
    Ok(())
}
