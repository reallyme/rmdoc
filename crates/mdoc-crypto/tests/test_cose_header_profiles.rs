// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ISO header policy over independently constructed exact Sig_structure bytes.

#[path = "support/create_sign1.rs"]
mod fixture;
use codec_cbor::general::{
    EncodedCbor, FloatPolicy, LengthPolicy, Limits, MapOrdering, Profile, Serialization, ValueRef,
    encode,
};
use mdoc_core::{IsoEncodingProfile, ReaderError, validate_iso_value};
use mdoc_crypto::{
    CryptoError, CryptoErrorReason, DetachedSign1Provider, DetachedSign1Purpose, ReallyMeCrypto,
    Sign1ErrorReason, Sign1Evidence, Sign1Limits, Sign1Request, Sign1Suite,
};
use zeroize::Zeroizing;

const PAYLOAD: &[u8] = b"synthetic exact device authentication";
#[derive(Debug, thiserror::Error)]
enum TestError {
    #[error("synthetic CBOR failed")]
    Codec(#[from] codec_cbor::general::CborError),
    #[error("synthetic reader wire failed")]
    Reader(#[from] ReaderError),
    #[error("synthetic signature failed")]
    Primitive(#[from] crypto_core::CryptoError),
    #[error("reader COSE failed")]
    Crypto(#[from] CryptoError),
}

fn sign(protected: &[u8], unprotected: &[u8]) -> Result<EncodedCbor, TestError> {
    let structure = [
        ValueRef::Text("Signature1"),
        ValueRef::Bytes(protected),
        ValueRef::Bytes(&[]),
        ValueRef::Bytes(PAYLOAD),
    ];
    let signed = encode(
        &ValueRef::Array(&structure),
        Profile::preferred(),
        Limits::default(),
    )?;
    let mut scalar = Zeroizing::new([0; 32]);
    scalar[31] = 1;
    let signature = Zeroizing::new(crypto_p256::sign_p256_sha256_message_low_s_der(
        scalar.as_slice(),
        signed.as_bytes(),
    )?);
    let public = crypto_p256::compressed_public_key_from_private_key(&scalar)?;
    crypto_p256::verify_p256_sha256_message_der_interoperable(
        &signature,
        signed.as_bytes(),
        &public,
    )?;
    let raw = Zeroizing::new(crypto_p256::p256_ecdsa_der_to_jose_signature(&signature)?);
    let unprotected = validate_iso_value::<4096>(unprotected, IsoEncodingProfile::Iso2021)?;
    let envelope = [
        ValueRef::Bytes(protected),
        ValueRef::Received(unprotected.frame()),
        ValueRef::Null,
        ValueRef::Bytes(raw.as_slice()),
    ];
    let profile = Profile::new(
        Serialization::Received,
        LengthPolicy::DefiniteOnly,
        FloatPolicy::All,
        MapOrdering::Received,
    )?;
    Ok(encode(
        &ValueRef::Array(&envelope),
        profile,
        Limits::default(),
    )?)
}

fn request<'a>(
    encoded: &'a [u8],
    profile: IsoEncodingProfile,
    purpose: DetachedSign1Purpose,
) -> Sign1Request<'a> {
    Sign1Request {
        encoded,
        key_cbor: fixture::KEY,
        detached_payload: PAYLOAD,
        profile,
        purpose,
        allowed_suites: &[Sign1Suite::Es256P256],
        limits: Sign1Limits::default(),
    }
}

#[test]
fn noncritical_unknown_headers_are_accepted_and_original_protected_bytes_are_bound()
-> Result<(), TestError> {
    for (protected, unprotected) in [
        (
            b"\xa2\x01\x26\x19\x03\xe8\xf6".as_slice(),
            b"\xa0".as_slice(),
        ),
        (
            b"\xa1\x01\x26".as_slice(),
            b"\xa1\x19\x03\xe8\xf5".as_slice(),
        ),
    ] {
        let encoded = sign(protected, unprotected)?;
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            for purpose in [
                DetachedSign1Purpose::DeviceAuthentication,
                DetachedSign1Purpose::ReaderAuthentication,
            ] {
                let receipt = ReallyMeCrypto.verify_detached_sign1(request(
                    encoded.as_bytes(),
                    profile,
                    purpose,
                ))?;
                assert_eq!(receipt.protected_header_bytes(), protected);
                assert_eq!(
                    receipt.encoded_message().as_ptr(),
                    encoded.as_bytes().as_ptr()
                );
            }
        }
    }
    Ok(())
}

#[test]
fn understood_protected_critical_algorithm_is_processed() -> Result<(), TestError> {
    // RFC 9052 section 3.1 permits crit to identify a protected parameter
    // that is actually understood and processed. The exact alg is enforced.
    let protected = b"\xa2\x01\x26\x02\x81\x01";
    let encoded = sign(protected, b"\xa0")?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        for purpose in [
            DetachedSign1Purpose::DeviceAuthentication,
            DetachedSign1Purpose::ReaderAuthentication,
        ] {
            let evidence = ReallyMeCrypto.verify_detached_sign1(request(
                encoded.as_bytes(),
                profile,
                purpose,
            ))?;
            assert_eq!(evidence.protected_header_bytes(), protected);
        }
    }
    Ok(())
}

#[test]
fn noncritical_integer_labels_keep_the_full_cbor_domain() -> Result<(), TestError> {
    // RFC 9052 sections 1.5/3 use int/tstr labels, not a signed i64 subset.
    for label in [
        b"\x1b\xff\xff\xff\xff\xff\xff\xff\xff".as_slice(),
        b"\x3b\xff\xff\xff\xff\xff\xff\xff\xff".as_slice(),
    ] {
        for in_protected in [true, false] {
            let mut protected = vec![0xa1, 1, 0x26];
            let mut unprotected = vec![0xa0];
            let target = if in_protected {
                protected[0] = 0xa2;
                &mut protected
            } else {
                unprotected[0] = 0xa1;
                &mut unprotected
            };
            target.extend_from_slice(label);
            target.push(0xf6);
            let encoded = sign(&protected, &unprotected)?;
            for profile in [
                IsoEncodingProfile::Iso2021,
                IsoEncodingProfile::Edition2Draft,
            ] {
                let evidence = ReallyMeCrypto.verify_detached_sign1(request(
                    encoded.as_bytes(),
                    profile,
                    DetachedSign1Purpose::DeviceAuthentication,
                ))?;
                assert_eq!(evidence.protected_header_bytes(), protected);
            }
        }
    }
    Ok(())
}

#[test]
fn duplicate_missing_unprotected_algorithm_and_critical_headers_cannot_verify()
-> Result<(), TestError> {
    for (protected,unprotected) in [
        (b"\xa2\x01\x26\x02\x80".as_slice(),b"\xa0".as_slice()),
        (b"\xa2\x01\x26\x02\xf6".as_slice(),b"\xa0".as_slice()),
        (b"\xa2\x01\x26\x02\x81\x18\x2a".as_slice(),b"\xa0".as_slice()),
        (b"\xa1\x01\x26".as_slice(),b"\xa1\x02\x81\x01".as_slice()),
        (b"\xa2\x01\x26\x01\x26".as_slice(),b"\xa0".as_slice()),
        (b"\xa0".as_slice(),b"\xa1\x01\x26".as_slice()),
        (b"\xa1\x01\x26".as_slice(),b"\xa1\x01\x26".as_slice()),
        (b"\xa3\x01\x26\x02\x81\x19\x03\xe8\x19\x03\xe8\xf6".as_slice(),b"\xa0".as_slice()),
        (b"\xa1\x01\x26\x00".as_slice(),b"\xa0".as_slice()),
        (b"\xa1\x01\x26".as_slice(),b"\xa1\x18\x22\x82\x2f\x58\x20\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0".as_slice()),
    ] {
        let encoded = sign(protected,unprotected)?;
        for profile in [IsoEncodingProfile::Iso2021,IsoEncodingProfile::Edition2Draft] {
            for purpose in [DetachedSign1Purpose::DeviceAuthentication,DetachedSign1Purpose::ReaderAuthentication] {
                assert_eq!(ReallyMeCrypto.verify_detached_sign1(request(encoded.as_bytes(),profile,purpose))
                    .err().map(CryptoError::reason),
                    Some(CryptoErrorReason::Sign1(Sign1ErrorReason::ContainerRejected)));
            }
        }
    }
    Ok(())
}

#[test]
fn permitted_2021_header_tag_and_float_widths_keep_the_original_signature_valid()
-> Result<(), TestError> {
    // 2021 8.1 restricts argument widths for major types 0–5. RFC 9052 section 9
    // restricts the Sig_structure encoding, not the opaque protected bstr.
    // The DIS 8.3 adds preferred tag/float widths to the wire profile.
    for extension in [
        b"\xd9\x00\x18\x41\x00".as_slice(),
        b"\xfa\x3f\xc0\0\0".as_slice(),
        b"\xfb\x3f\xf8\0\0\0\0\0\0".as_slice(),
    ] {
        for protected_extension in [true, false] {
            let mut protected = vec![0xa1, 1, 0x26];
            let mut unprotected = vec![0xa0];
            let target = if protected_extension {
                protected[0] = 0xa2;
                &mut protected
            } else {
                unprotected[0] = 0xa1;
                &mut unprotected
            };
            target.extend_from_slice(b"\x19\x03\xe8");
            target.extend_from_slice(extension);
            let encoded = sign(&protected, &unprotected)?;
            for purpose in [
                DetachedSign1Purpose::DeviceAuthentication,
                DetachedSign1Purpose::ReaderAuthentication,
            ] {
                let receipt = ReallyMeCrypto.verify_detached_sign1(request(
                    encoded.as_bytes(),
                    IsoEncodingProfile::Iso2021,
                    purpose,
                ))?;
                assert_eq!(receipt.protected_header_bytes(), protected);
                assert_eq!(receipt.encoded_message(), encoded.as_bytes());
                assert_eq!(
                    ReallyMeCrypto
                        .verify_detached_sign1(request(
                            encoded.as_bytes(),
                            IsoEncodingProfile::Edition2Draft,
                            purpose
                        ))
                        .err()
                        .map(CryptoError::reason),
                    Some(CryptoErrorReason::Sign1(
                        Sign1ErrorReason::ContainerRejected
                    ))
                );
            }
        }
    }
    Ok(())
}
