// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

/// AES-256 key length in bytes.
pub const AES256_KEY_BYTES: usize = 32;
/// Selected GCM nonce length: 96 bits (NIST SP 800-38D section 5.2.1.1).
pub const GCM_NONCE_BYTES: usize = 12;
/// Selected GCM authentication tag length: 128 bits (section 5.2.1.2).
pub const GCM_TAG_BYTES: usize = 16;
/// Maximum SHA-256 HKDF output: 255 times 32 bytes (RFC 5869 section 2.3).
pub const MAX_SECRET_BYTES: usize = 8160;
/// Local hardening limit for owned HKDF input material, not an ISO limit.
pub const MAX_HKDF_INPUT_BYTES: usize = 1024;
/// Local hardening limit for each borrowed HKDF salt or info input.
pub const MAX_HKDF_CONTEXT_BYTES: usize = 4096;
/// Local hardening limit for a plaintext operation, not an ISO limit.
pub const MAX_PLAINTEXT_BYTES: usize = 1_048_576;
/// Local ciphertext limit including one complete 16-byte authentication tag.
pub const MAX_CIPHERTEXT_BYTES: usize = 1_048_592;
/// Local hardening limit for borrowed additional authenticated data.
pub const MAX_AAD_BYTES: usize = 65_536;
/// P-256 scalar and ECDH shared x-coordinate length in bytes.
pub const P256_SCALAR_BYTES: usize = 32;
/// SEC1 compressed P-256 point length in bytes, including its prefix.
pub const P256_COMPRESSED_BYTES: usize = 33;
/// SEC1 uncompressed P-256 point length in bytes, including its prefix.
pub const P256_UNCOMPRESSED_BYTES: usize = 65;
/// Local work limit for rejecting invalid entropy candidates, not a standards limit.
pub const MAX_P256_KEYGEN_ATTEMPTS: usize = 128;
/// Selected direct HMAC 256/256 key length (RFC 9053 section 3.1).
pub const MAC256_KEY_BYTES: usize = 32;
/// Local encoded Mac0 byte limit, not an ISO encoding requirement.
pub const MAX_MAC0_BYTES: usize = 65_536;
/// Local detached payload limit for one Mac0 operation.
pub const MAX_MAC0_PAYLOAD_BYTES: usize = 1_048_576;
/// Local external AAD limit for one Mac0 operation.
pub const MAX_MAC0_AAD_BYTES: usize = 65_536;
/// SHA-256 output length in bytes (FIPS 180-4).
pub const SHA256_DIGEST_BYTES: usize = 32;
/// SHA-384 output length in bytes (FIPS 180-4).
pub const SHA384_DIGEST_BYTES: usize = 48;
/// SHA-512 output length in bytes (FIPS 180-4).
pub const SHA512_DIGEST_BYTES: usize = 64;
/// Local one-shot digest input/work limit, not an ISO or SHA-2 limit.
pub const MAX_DIGEST_INPUT_BYTES: usize = 1_048_576;
