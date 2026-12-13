// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(
    dead_code,
    reason = "synthetic document-response fixtures serve multiple security test binaries"
)]
use crate::support::TestError;
use codec_cbor::general::{Limits, MapEntry, Profile, ValueRef, encode};
use mdoc_crypto::{Aes256GcmProvider, Aes256Key, GcmNonce, ReallyMeCrypto};
pub const NORMAL: &[u8] = include_bytes!("../../../../fuzz/seeds/device_response/normal-empty");
pub const NORMAL_CIPHER: &[u8] = &hex_literal::hex!(
    "c9ba6f603048e4db0e1bafb0a15d22bbdb7f69b7381460ee79cde536ae4b84532605a57b3b"
);
pub const NORMAL_CIPHER2: &[u8] = &hex_literal::hex!(
    "9518f50636be99de56c29463bd699b54f894ecfd875f7979b4de1387e20cd2481ceef07f2f"
);
pub fn ciphertext(body: &[u8], counter: u32) -> Result<mdoc_crypto::Ciphertext, TestError> {
    let key = Aes256Key::from_slice(&hex_literal::hex!(
        "1905474e93e35b7e80a94220dbdc4d6181c3e7fbde02ec94bd2d6698f7a73c82"
    ))?;
    let mut nonce = zeroize::Zeroizing::new([0; 12]);
    *nonce
        .get_mut(7)
        .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)? = 1;
    nonce
        .get_mut(8..)
        .ok_or(mdoc_crypto::CryptoErrorReason::InvalidProviderOutput)?
        .copy_from_slice(&counter.to_be_bytes());
    Ok(ReallyMeCrypto.encrypt(&key, &GcmNonce::from_slice(nonce.as_slice())?, &[], body)?)
}
pub fn message(body: &[u8], counter: u32, status: Option<u64>) -> Result<Vec<u8>, TestError> {
    let cipher = ciphertext(body, counter)?;
    let mut fields = vec![MapEntry::new(
        ValueRef::Text("data"),
        ValueRef::Bytes(cipher.as_slice()),
    )];
    if let Some(code) = status {
        fields.push(MapEntry::new(
            ValueRef::Text("status"),
            ValueRef::Unsigned(code),
        ));
    }
    Ok(encode(
        &ValueRef::Map(&fields),
        Profile::preferred(),
        Limits::default(),
    )?
    .as_bytes()
    .to_vec())
}
