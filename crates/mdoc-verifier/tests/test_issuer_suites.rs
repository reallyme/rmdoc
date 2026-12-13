// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Actual issuer paths, exact received MSOs and explicit supported COSE suites.
#![allow(
    dead_code,
    reason = "shared synthetic fixtures serve separate test binaries"
)]
#[path = "support/create_ssi_mso.rs"]
mod fixture;
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod trust;

use fixture::{Grant, IssuerSuite, Mode};
use mdoc_core::{
    IsoEncodingProfile, ProximityHandoverMethod, UnverifiedDeviceResponse,
    UnverifiedProximityTranscript,
};
use mdoc_crypto::{ReallyMeCrypto, Sign1Suite};
use mdoc_trust::{IssuerCertificateScope, SsiCertificateSignatures};
use mdoc_verifier::{
    VerificationErrorReason, authenticate_ssi_issuer_input, authenticate_ssi_issuer_with_trust,
    bind_ssi_authenticated_mso, prepare_ssi_issuer_input, verify_ssi_mso_content_bindings,
};

#[test]
fn supported_three_issuer_suites_preserve_original_mso_and_trust_context()
-> Result<(), fixture::TestError> {
    let transcript = UnverifiedProximityTranscript::parse::<4096>(
        include_bytes!("../../../fuzz/seeds/session_setup/public-raw"),
        ProximityHandoverMethod::Qr,
        IsoEncodingProfile::Iso2021,
    )?;
    for (suite, width) in [
        (IssuerSuite::P256, 65),
        (IssuerSuite::P384, 97),
        (IssuerSuite::P521, 133),
    ] {
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            for mode in [
                Mode::Common,
                Mode::WideTag,
                Mode::WideTag32,
                Mode::WideTag64,
                Mode::WideFloat32,
                Mode::WideFloat64,
                Mode::BadSignature,
                Mode::BadItemValue,
            ] {
                let fixture = fixture::fixture_with_issuer(
                    mode,
                    Grant::Absent,
                    None,
                    transcript.reader_key().unverified_key_cbor(),
                    suite,
                )?;
                let response =
                    UnverifiedDeviceResponse::parse::<65536>(fixture.response.as_bytes(), profile)?;
                let document = response
                    .document_at(0)?
                    .ok_or(fixture::TestError::Fixture)?;
                let input = prepare_ssi_issuer_input(&document)?;
                let status = trust::Status::new(None);
                let result = authenticate_ssi_issuer_with_trust(
                    &input,
                    trust::NOW,
                    IssuerCertificateScope::MobileDrivingLicence,
                    trust::profiled,
                    &SsiCertificateSignatures,
                    &status,
                );
                if !(mode == Mode::Common || mode.has_wide_mso_value())
                    || (mode.has_wide_mso_value() && profile == IsoEncodingProfile::Edition2Draft)
                {
                    assert_eq!(
                        result.err().map(|error| error.reason()),
                        Some(VerificationErrorReason::IssuerAuthenticationFailed)
                    );
                    continue;
                }
                let issuer = result?;
                assert!(core::ptr::eq(issuer.input(), &input));
                assert_eq!(issuer.context().evaluated_at(), trust::NOW);
                let chain = issuer
                    .context()
                    .decision()
                    .chain()
                    .ok_or(fixture::TestError::Fixture)?;
                let spki = ssi_x509::parse_subject_public_key_info_der(&chain.certs[0].spki_der)
                    .map_err(|_| fixture::TestError::Fixture)?;
                assert_eq!(spki.public_key.len(), width);
                let mso = bind_ssi_authenticated_mso(&issuer)?;
                assert_eq!(mso.as_encoded(), fixture.mso.as_slice());
                let view = mso.view()?;
                let content = verify_ssi_mso_content_bindings(&ReallyMeCrypto, &view)?;
                assert!(core::ptr::eq(content.authenticated_mso(), &view));
                assert_eq!(status.calls.get(), 1);
            }
        }
    }
    Ok(())
}

#[test]
fn explicit_issuer_policy_rejects_empty_duplicate_and_nonissuer_suites_before_resolution()
-> Result<(), fixture::TestError> {
    let fixture = fixture::fixture(Mode::Common, Grant::Absent, None)?;
    let response = UnverifiedDeviceResponse::parse::<65536>(
        fixture.response.as_bytes(),
        IsoEncodingProfile::Iso2021,
    )?;
    let document = response
        .document_at(0)?
        .ok_or(fixture::TestError::Fixture)?;
    let input = prepare_ssi_issuer_input(&document)?;
    for allowed in [
        &[][..],
        &[Sign1Suite::Es256P256, Sign1Suite::Es256P256],
        &[Sign1Suite::EdDsaEd25519],
    ] {
        let invoked = std::cell::Cell::new(false);
        let result = authenticate_ssi_issuer_input::<zeroize::Zeroizing<Vec<u8>>>(
            &input,
            trust::NOW,
            allowed,
            |_, _| {
                invoked.set(true);
                None
            },
        );
        assert_eq!(
            result.err().map(|error| error.reason()),
            Some(VerificationErrorReason::IssuerSignaturePolicyRejected)
        );
        assert!(!invoked.get());
    }
    let invoked = std::cell::Cell::new(false);
    let result = authenticate_ssi_issuer_input::<zeroize::Zeroizing<Vec<u8>>>(
        &input,
        trust::NOW,
        &[Sign1Suite::Es384P384],
        |_, _| {
            invoked.set(true);
            None
        },
    );
    assert_eq!(
        result.err().map(|error| error.reason()),
        Some(VerificationErrorReason::IssuerAuthenticationFailed)
    );
    assert!(!invoked.get());
    Ok(())
}
