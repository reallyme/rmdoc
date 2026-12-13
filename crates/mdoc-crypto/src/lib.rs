// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protected material and injectable primitive operations for mdoc readers.
//!
//! Protocol code supplies derivation context, nonce uniqueness, and session
//! state. These operations do not establish document authenticity or trust.
//!
//! Standards citations in this crate use `2021 x.y` for ISO/IEC 18013-5:2021 and
//! `DIS x.y` for the ISO/IEC DIS 18013-5 second-edition draft profile.

#![forbid(unsafe_code)]
// Production code uses checked arithmetic and `TryFrom` conversions; tests may
// use plain arithmetic on fixed fixtures.
#![cfg_attr(
    not(test),
    deny(clippy::arithmetic_side_effects, clippy::as_conversions)
)]

mod agree_keys;
mod define_error;
mod define_mac0_error;
#[cfg(any(feature = "native", feature = "wasm"))]
mod protect_ciphertext;
mod protect_material;
mod provide_crypto;
mod provide_entropy;
#[cfg(any(feature = "native", feature = "wasm"))]
mod provide_software_agreement;
#[cfg(any(feature = "native", feature = "wasm"))]
mod provide_software_crypto;
#[cfg(any(feature = "native", feature = "wasm"))]
mod provide_software_digest;
#[cfg(any(feature = "native", feature = "wasm"))]
mod provide_software_entropy;
mod validate_limits;
mod verify_digest;
mod verify_mac0;
#[cfg(any(feature = "native", feature = "wasm"))]
mod verify_software_mac0;

pub use agree_keys::{
    P256AgreementKey, P256AgreementPublicKey, P256KeyAgreementProvider, P256KeyPair, P256PublicKey,
};
pub use define_error::{CryptoError, CryptoErrorReason};
pub use define_mac0_error::Mac0ErrorReason;
pub use protect_material::{Aes256Key, GcmNonce, HkdfInput, SecretBytes};
pub use provide_crypto::{Aes256GcmProvider, Ciphertext, HkdfSha256Provider, Plaintext};
pub use provide_entropy::EntropySource;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use provide_software_crypto::ReallyMeCrypto;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use provide_software_entropy::{OsEntropy, ReallyMeEntropy};
pub use validate_limits::{
    AES256_KEY_BYTES, GCM_NONCE_BYTES, GCM_TAG_BYTES, MAC256_KEY_BYTES, MAX_AAD_BYTES,
    MAX_CIPHERTEXT_BYTES, MAX_DIGEST_INPUT_BYTES, MAX_HKDF_CONTEXT_BYTES, MAX_HKDF_INPUT_BYTES,
    MAX_MAC0_AAD_BYTES, MAX_MAC0_BYTES, MAX_MAC0_PAYLOAD_BYTES, MAX_P256_KEYGEN_ATTEMPTS,
    MAX_PLAINTEXT_BYTES, MAX_SECRET_BYTES, P256_COMPRESSED_BYTES, P256_SCALAR_BYTES,
    P256_UNCOMPRESSED_BYTES, SHA256_DIGEST_BYTES, SHA384_DIGEST_BYTES, SHA512_DIGEST_BYTES,
};
pub use verify_digest::{DigestAlgorithm, DigestValue, Sha2DigestProvider};
pub use verify_mac0::{DetachedMac0Provider, Mac0Evidence, Mac0Limits, Mac0Request, MacAlgorithm};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use verify_software_mac0::{Mac256Key, VerifiedMac0};

mod define_sign1_error;
mod verify_sign1;
#[cfg(any(feature = "native", feature = "wasm"))]
mod verify_software_sign1;
pub use define_sign1_error::Sign1ErrorReason;
pub use verify_sign1::{
    DetachedSign1Provider, DetachedSign1Purpose, MAX_SIGN1_BYTES, MAX_SIGN1_KEY_BYTES,
    MAX_SIGN1_PAYLOAD_BYTES, Sign1Evidence, Sign1Limits, Sign1Request, Sign1Suite,
};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use verify_software_sign1::VerifiedSign1;

mod define_document_open_error;
#[cfg(any(feature = "native", feature = "wasm"))]
mod open_encrypted_documents;
pub use define_document_open_error::{DocumentOpenError, DocumentOpenErrorReason};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use open_encrypted_documents::{DocumentResponseKey, OpenedEncryptedDocuments};
