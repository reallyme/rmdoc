// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unit-only access to otherwise unreachable counter exhaustion boundaries.
#![cfg(feature = "native")]
#[path = "support/mod.rs"]
mod support;
use super::ReaderSessionCipher;
use crate::{
    CipherCloseReason, ProximityError, ProximityErrorReason, ReaderCipherDirection,
    ReaderCipherState,
};
use mdoc_core::IsoEncodingProfile;
use mdoc_crypto::ReallyMeCrypto;
use support::{TestError, input, with_transcript};
const READER_FINAL: &[u8] =
    &hex_literal::hex!("d62bbe614935bd99901eb7b28fc27fa39c87a63fa82fad4761639a37");
const DEVICE_FINAL: &[u8] =
    &hex_literal::hex!("3dc11a85837cefc9a6a1cc36ab6a643aad1ef48bcbf2fcdd524f4ffb");
#[test]
fn last_request_counter_is_usable_once_without_advancing_response_counter() -> Result<(), TestError>
{
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        let mut cipher =
            ReaderSessionCipher::derive(input()?, transcript, &ReallyMeCrypto, &ReallyMeCrypto)?;
        cipher
            .material
            .as_mut()
            .ok_or(ProximityError::from(
                ProximityErrorReason::InvalidProviderOutput,
            ))?
            .request = Some(u32::MAX);
        assert_eq!(
            cipher
                .encrypt_request(&ReallyMeCrypto, b"reader-final")?
                .as_slice(),
            READER_FINAL
        );
        assert_eq!(cipher.state(), ReaderCipherState::RequestsExhausted);
        assert_eq!(
            cipher
                .decrypt_response(&ReallyMeCrypto, support::DEVICE1)?
                .as_slice(),
            b"device-response-1"
        );
        assert_eq!(cipher.state(), ReaderCipherState::RequestsExhausted);
        assert_eq!(
            cipher
                .encrypt_request(&ReallyMeCrypto, b"again")
                .err()
                .map(|error| error.reason()),
            Some(ProximityErrorReason::CounterExhausted(
                ReaderCipherDirection::Request
            ))
        );
        assert!(cipher.material.is_none());
        assert_eq!(
            cipher.state(),
            ReaderCipherState::Closed(CipherCloseReason::CounterExhausted)
        );
        Ok(())
    })
}
#[test]
fn last_response_counter_is_usable_once_without_advancing_request_counter() -> Result<(), TestError>
{
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        let mut cipher =
            ReaderSessionCipher::derive(input()?, transcript, &ReallyMeCrypto, &ReallyMeCrypto)?;
        cipher
            .material
            .as_mut()
            .ok_or(ProximityError::from(
                ProximityErrorReason::InvalidProviderOutput,
            ))?
            .response = Some(u32::MAX);
        assert_eq!(
            cipher
                .decrypt_response(&ReallyMeCrypto, DEVICE_FINAL)?
                .as_slice(),
            b"device-final"
        );
        assert_eq!(cipher.state(), ReaderCipherState::ResponsesExhausted);
        assert_eq!(
            cipher
                .encrypt_request(&ReallyMeCrypto, b"reader-request-1")?
                .as_slice(),
            support::READER1
        );
        assert_eq!(
            cipher
                .decrypt_response(&ReallyMeCrypto, DEVICE_FINAL)
                .err()
                .map(|error| error.reason()),
            Some(ProximityErrorReason::CounterExhausted(
                ReaderCipherDirection::Response
            ))
        );
        assert!(cipher.material.is_none());
        Ok(())
    })
}
#[test]
fn both_final_counters_close_and_destroy_material_after_success() -> Result<(), TestError> {
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        let mut cipher =
            ReaderSessionCipher::derive(input()?, transcript, &ReallyMeCrypto, &ReallyMeCrypto)?;
        let material = cipher.material.as_mut().ok_or(ProximityError::from(
            ProximityErrorReason::InvalidProviderOutput,
        ))?;
        material.request = Some(u32::MAX);
        material.response = Some(u32::MAX);
        cipher.encrypt_request(&ReallyMeCrypto, b"reader-final")?;
        cipher.decrypt_response(&ReallyMeCrypto, DEVICE_FINAL)?;
        assert!(cipher.material.is_none());
        assert_eq!(
            cipher.state(),
            ReaderCipherState::Closed(CipherCloseReason::CounterExhausted)
        );
        assert_eq!(
            cipher
                .encrypt_request(&ReallyMeCrypto, b"again")
                .err()
                .map(|error| error.reason()),
            Some(ProximityErrorReason::Closed)
        );
        Ok(())
    })
}
#[test]
fn zero_private_counter_is_rejected_as_a_contract_failure() -> Result<(), TestError> {
    with_transcript(IsoEncodingProfile::Iso2021, |transcript| {
        let mut cipher =
            ReaderSessionCipher::derive(input()?, transcript, &ReallyMeCrypto, &ReallyMeCrypto)?;
        cipher
            .material
            .as_mut()
            .ok_or(ProximityError::from(
                ProximityErrorReason::InvalidProviderOutput,
            ))?
            .request = Some(0);
        assert_eq!(
            cipher
                .encrypt_request(&ReallyMeCrypto, b"request")
                .err()
                .map(|error| error.reason()),
            Some(ProximityErrorReason::InvalidProviderOutput)
        );
        assert!(cipher.material.is_none());
        assert_eq!(
            cipher.state(),
            ReaderCipherState::Closed(CipherCloseReason::ProviderContract)
        );
        Ok(())
    })
}
