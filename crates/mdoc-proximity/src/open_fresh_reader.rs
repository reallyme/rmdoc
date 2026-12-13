// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    NativeTransportFactory, ReaderSession, ReaderTransportPlan, SessionControl, SessionError,
};
use codec_cbor::general::{Limits, Profile, ValueRef, encode};
use cose::containers::{
    AgreementEc2EncodingPolicy, AgreementKey, AgreementKeyPolicy, CryptoAgreementKeyProvider,
    OptionalKeyPolicy, PeerCurve, PeerPointEncoding,
};
use mdoc_core::{
    EngagementCipherSuiteHint, MAX_PROXIMITY_TRANSCRIPT_ENCODED_BYTES, ReaderError,
    UnverifiedReaderKeyBytes, encode_proximity_transcript,
};
use mdoc_crypto::{
    CryptoError, EntropySource, HkdfSha256Provider, P256AgreementKey, P256AgreementPublicKey,
    P256KeyAgreementProvider, Sha2DigestProvider,
};
use thiserror::Error;

const MAX_READER_KEY_BYTES: usize = 1024;
const TAG_ENCODED_CBOR: u64 = 24;

/// Fixed failures from fresh reader key setup and native channel activation.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum FreshReaderError {
    /// This operation implements the P-256 engagement lane of suite 1.
    #[error("unsupported fresh reader agreement suite")]
    UnsupportedSuite,
    /// The received engagement key failed the selected COSE agreement policy.
    #[error("invalid engagement agreement key")]
    EngagementKey,
    /// The local agreement public key could not be encoded under the COSE policy.
    #[error("reader agreement public key encoding failed")]
    ReaderKey,
    /// A bounded core wire model failed.
    #[error("reader session setup wire failed: {0}")]
    Wire(#[from] ReaderError),
    /// A shared primitive failed.
    #[error("reader agreement failed: {0}")]
    Crypto(#[from] CryptoError),
    /// The transport or the trusted operation controller rejected activation.
    #[error("reader activation failed: {0}")]
    Session(#[from] SessionError),
}

/// Generate a fresh ephemeral key, bind its exact COSE bytes to the acquisition,
/// and activate an injected native transport. The callback borrows the session
/// and its actual reader key pair, which a DeviceMac verification may need.
/// Both are scoped to this call. The callback can finish the exchange explicitly
/// so it can include any channel cleanup error in its result.
/// # Errors
/// Returns fixed suite, key, wire, control, or channel-activation failures.
pub fn with_fresh_reader_session<P, F, R>(
    selection: &ReaderTransportPlan<'_>,
    factory: &mut F,
    provider: &P,
    entropy: &mut dyn EntropySource,
    control: &mut dyn SessionControl,
    run: impl for<'a> FnOnce(
        &mut ReaderSession<'a, F::Transport>,
        &P::KeyPair,
        &mut dyn SessionControl,
    ) -> R,
) -> Result<R, FreshReaderError>
where
    P: P256KeyAgreementProvider + Sha2DigestProvider + HkdfSha256Provider,
    F: NativeTransportFactory,
{
    control.check().map_err(SessionError::from)?;
    let context = selection.context();
    let engagement = context.engagement();
    if engagement.security().cipher_suite_hint() != EngagementCipherSuiteHint::Suite1 {
        return Err(FreshReaderError::UnsupportedSuite);
    }
    let key = AgreementKey::from_slice(
        engagement.security().unverified_device_key_cbor(),
        agreement_policy(AgreementEc2EncodingPolicy::FullOrCompressed),
        &CryptoAgreementKeyProvider,
    )
    .map_err(|_| FreshReaderError::EngagementKey)?;
    let peer = provider.parse_public_key(key.public_material())?;
    let reader = provider.generate_key_pair(entropy)?;
    let public = AgreementKey::from_public_key(
        PeerCurve::P256,
        reader.public_key().as_sec1_uncompressed(),
        PeerPointEncoding::Ec2Coordinates,
        agreement_policy(AgreementEc2EncodingPolicy::FullCoordinatesOnly),
        &CryptoAgreementKeyProvider,
    )
    .map_err(|_| FreshReaderError::ReaderKey)?;
    let payload = ValueRef::Bytes(public.original_cose_key());
    let limits = Limits::default()
        .with_output_bytes(MAX_READER_KEY_BYTES)
        .map_err(|_| FreshReaderError::ReaderKey)?;
    let tagged = encode(
        &ValueRef::Tag(TAG_ENCODED_CBOR, &payload),
        Profile::preferred(),
        limits,
    )
    .map_err(|_| FreshReaderError::ReaderKey)?;
    let reader_bytes = UnverifiedReaderKeyBytes::parse::<MAX_READER_KEY_BYTES>(
        tagged.as_bytes(),
        engagement.encoding_profile(),
    )?;
    let transcript = encode_proximity_transcript::<MAX_PROXIMITY_TRANSCRIPT_ENCODED_BYTES>(
        context,
        &reader_bytes,
    )?;
    let agreement = provider.derive_shared_secret(&reader, &peer)?;
    let mut session = ReaderSession::open_on(
        agreement,
        &transcript,
        provider,
        provider,
        selection,
        factory,
        control,
    )?;
    Ok(run(&mut session, &reader, control))
}

fn agreement_policy(encoding: AgreementEc2EncodingPolicy) -> AgreementKeyPolicy<'static> {
    AgreementKeyPolicy {
        allowed_curves: &[PeerCurve::P256],
        optional_parameters: OptionalKeyPolicy::IsoPeer,
        ec2_encoding: encoding,
    }
}
