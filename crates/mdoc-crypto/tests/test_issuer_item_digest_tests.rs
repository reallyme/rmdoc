// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact received issuer-item SHA-2 inputs, without MSO or issuer-trust claims.

use hex_literal::hex;
use mdoc_core::{IsoEncodingProfile, IssuerSignedItemBytes, ReaderError};
use mdoc_crypto::{
    CryptoError, CryptoErrorReason, DigestAlgorithm, DigestValue, ReallyMeCrypto,
    Sha2DigestProvider,
};
use thiserror::Error;

#[derive(Debug, Error)]
enum TestError {
    #[error("reader item failed")]
    Reader(#[from] ReaderError),
    #[error("reader digest failed")]
    Crypto(#[from] CryptoError),
}

const KNOWN_ITEM: &[u8] = &hex!(
    "d818584fa4686469676573744944006672616e646f6d500000000000000000000000000000000071656c656d656e744964656e7469666965726b6167655f6f7665725f32316c656c656d656e7456616c7565f5 "
);

#[test]
fn all_sha2_choices_verify_complete_received_wrapper_against_independent_answers()
-> Result<(), TestError> {
    let parsed = IssuerSignedItemBytes::parse::<1024>(KNOWN_ITEM, IsoEncodingProfile::Iso2021)?;
    for (algorithm, bytes) in [
        (DigestAlgorithm::Sha256, hex!("6a992eb67a54383ac47047163bdf91c1f0d814d21ac820e748b09850a904ef57").as_slice()),
        (DigestAlgorithm::Sha384, hex!("9ad391e85fa8c0634f7adeb366ccc1ac5434718810c2244a8393fcc2d10861b4d61fe53fb210a68d3d53214fb4163711").as_slice()),
        (DigestAlgorithm::Sha512, hex!("a211d57f105238237ded2c3ec684a52ff08373d50b22b8ff0cdce2e2c369e26d1280a67db5e2399feb453dfc9411c2c1ed6fe8d4c4849b79471693413c8fad65").as_slice()),
    ] {
        let expected = DigestValue::from_slice(algorithm, bytes)?;
        ReallyMeCrypto.verify_digest(algorithm, parsed.as_encoded(), &expected)?;
        assert_eq!(ReallyMeCrypto.verify_digest(algorithm, parsed.as_payload(), &expected).err().map(CryptoError::reason), Some(CryptoErrorReason::DigestMismatch));
        let mut changed = KNOWN_ITEM.to_vec();
        if let Some(last) = changed.last_mut() { *last = 0xf4; }
        let altered = IssuerSignedItemBytes::parse::<1024>(&changed, IsoEncodingProfile::Iso2021)?;
        assert_eq!(ReallyMeCrypto.verify_digest(algorithm, altered.as_encoded(), &expected).err().map(CryptoError::reason), Some(CryptoErrorReason::DigestMismatch));
    }
    Ok(())
}

#[test]
fn equivalent_wrapper_reencoding_cannot_replace_the_authenticated_input() -> Result<(), TestError> {
    let mut wider = vec![0xd9, 0, 24];
    wider.extend_from_slice(&KNOWN_ITEM[2..]);
    let received = IssuerSignedItemBytes::parse::<1024>(&wider, IsoEncodingProfile::Iso2021)?;
    let preferred = IssuerSignedItemBytes::parse::<1024>(KNOWN_ITEM, IsoEncodingProfile::Iso2021)?;
    assert_eq!(received.as_payload(), preferred.as_payload());
    let expected = ReallyMeCrypto.digest(DigestAlgorithm::Sha256, received.as_encoded())?;
    ReallyMeCrypto.verify_digest(DigestAlgorithm::Sha256, received.as_encoded(), &expected)?;
    assert_eq!(
        ReallyMeCrypto
            .verify_digest(DigestAlgorithm::Sha256, preferred.as_encoded(), &expected)
            .err()
            .map(CryptoError::reason),
        Some(CryptoErrorReason::DigestMismatch)
    );
    Ok(())
}
