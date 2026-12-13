// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact namespace-component consumption by the existing detached Mac0 provider.
//!
//! These isolated opaque-payload regressions do not construct the full ISO
//! DeviceAuthenticationBytes or establish device authentication or key authorization.

use hex_literal::hex;
use mdoc_core::{DeviceNameSpacesBytes, IsoEncodingProfile, ReaderError, SensitiveBytes};
use mdoc_crypto::{
    CryptoError, CryptoErrorReason, DetachedMac0Provider, Mac0ErrorReason, Mac0Evidence,
    Mac0Limits, Mac0Request, Mac256Key, MacAlgorithm, ReallyMeCrypto, VerifiedMac0,
};
use thiserror::Error;

const WIDE_EMPTY: &[u8] = b"\xd9\x00\x18\x41\xa0";
const FALSE_NULL: &[u8] = b"\xd8\x18\x4a\xa1\x61n\xa2\x61x\xf4\x61y\xf6";
// RFC 9052 section 6.3 MAC_structure with exact component bytes as the opaque
// detached payload, independently evaluated with standard-library HMAC-SHA256.
const WIDE_MAC: &[u8] = &hex!(
    "8443a10105a0f65820
     72c0d3e9b668d8e3a428de4498868327638b900be52004063dd9f4bd566c93b1"
);
const VALUE_MAC: &[u8] = &hex!(
    "8443a10105a0f65820
     8e641a020ed615b6d43ec05ad090efd9b73c0cbdea4c0207e9fe8b8d570e489f"
);

#[derive(Debug, Error)]
enum TestError {
    #[error("synthetic component reader operation failed")]
    Reader(#[from] ReaderError),
    #[error("synthetic component MAC operation failed")]
    Crypto(#[from] CryptoError),
}

fn verify<'a>(
    key: &Mac256Key,
    encoded: &'a [u8],
    payload: &'a [u8],
) -> Result<VerifiedMac0<'a>, CryptoError> {
    ReallyMeCrypto.verify_detached_mac0(
        key,
        Mac0Request {
            profile: mdoc_core::IsoEncodingProfile::Edition2Draft,
            encoded,
            detached_payload: payload,
            external_aad: &[],
            allowed_algorithms: &[MacAlgorithm::Hmac256_256],
            limits: Mac0Limits::default(),
        },
    )
}

#[test]
fn independent_mac_known_answers_bind_complete_original_components() -> Result<(), TestError> {
    let key = Mac256Key::from_slice(&[0x42; 32])?;
    for (input, mac) in [(WIDE_EMPTY, WIDE_MAC), (FALSE_NULL, VALUE_MAC)] {
        let owner = SensitiveBytes::<1024>::copy_from_slice(input)?;
        let view =
            DeviceNameSpacesBytes::parse::<1024>(owner.as_slice(), IsoEncodingProfile::Iso2021)?;
        let evidence = verify(&key, mac, view.as_encoded())?;
        assert_eq!(evidence.algorithm(), MacAlgorithm::Hmac256_256);
        assert_eq!(evidence.detached_payload(), input);
        assert_eq!(
            evidence.detached_payload().as_ptr(),
            owner.as_slice().as_ptr()
        );
    }
    Ok(())
}

#[test]
fn payload_only_normalized_wrapper_and_changed_field_substitutions_fail() -> Result<(), TestError> {
    let key = Mac256Key::from_slice(&[0x42; 32])?;
    let view = DeviceNameSpacesBytes::parse::<1024>(WIDE_EMPTY, IsoEncodingProfile::Iso2021)?;
    let normalized =
        DeviceNameSpacesBytes::parse::<1024>(b"\xd8\x18\x41\xa0", IsoEncodingProfile::Iso2021)?;
    assert_eq!(view.as_payload(), normalized.as_payload());
    for wrong in [view.as_payload(), normalized.as_encoded()] {
        assert_eq!(
            verify(&key, WIDE_MAC, wrong).err().map(CryptoError::reason),
            Some(CryptoErrorReason::Mac0(
                Mac0ErrorReason::AuthenticationFailed
            ))
        );
    }
    let changed = b"\xd8\x18\x4a\xa1\x61n\xa2\x61x\xf5\x61y\xf6";
    let changed = DeviceNameSpacesBytes::parse::<1024>(changed, IsoEncodingProfile::Iso2021)?;
    assert_eq!(
        verify(&key, VALUE_MAC, changed.as_encoded())
            .err()
            .map(CryptoError::reason),
        Some(CryptoErrorReason::Mac0(
            Mac0ErrorReason::AuthenticationFailed
        ))
    );
    Ok(())
}
