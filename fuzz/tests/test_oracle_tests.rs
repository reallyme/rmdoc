// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Retained synthetic seed replay and foundation oracle boundary regressions.

use std::path::Path;

use hex_literal::hex;
use mdoc_fuzz::{
    InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES, MAX_OWNED_BYTES, exercise_base64url,
    exercise_bounded_bytes, exercise_device_key_info, exercise_device_namespaces,
    exercise_device_response, exercise_digest, exercise_element_alternatives, exercise_handover,
    exercise_issuer_integrity, exercise_issuer_items, exercise_issuer_namespaces,
    exercise_key_authorizations, exercise_mac0, exercise_mso, exercise_p256_points,
    exercise_request_plan, exercise_request_selection, exercise_response_errors,
    exercise_session_wire, exercise_tag24_bytes, exercise_value_digests, exercise_version_text,
};
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
enum TestError {
    #[error("fuzz oracle invariant failed")]
    Invariant(#[from] InvariantError),
    #[error("invalid synthetic test length")]
    InvalidLength,
    #[error("retained fuzz seed unavailable")]
    SeedUnavailable,
}

fn ranged_input(offset: u64, length: u64, payload: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::new());
    bytes.extend_from_slice(&offset.to_be_bytes());
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

#[test]
fn checked_ranges_cover_endpoints_overflow_and_empty_owners() -> Result<(), TestError> {
    for (offset, length) in [
        (0, 0),
        (0, 4),
        (4, 0),
        (5, 0),
        (1, 4),
        (u64::MAX, 1),
        (1, u64::MAX),
    ] {
        exercise_bounded_bytes(&ranged_input(offset, length, &[0x42; 4]))?;
        exercise_bounded_bytes(&ranged_input(offset, length, &[]))?;
    }
    Ok(())
}

#[test]
fn short_input_and_exact_over_limit_payloads_are_replayed() -> Result<(), TestError> {
    for length in [0, 1, 15, 16, MAX_OWNED_BYTES] {
        exercise_bounded_bytes(&vec![0; length])?;
    }
    exercise_bounded_bytes(&ranged_input(0, 256, &[0x55; MAX_OWNED_BYTES]))?;
    let excessive = MAX_OWNED_BYTES
        .checked_add(1)
        .ok_or(TestError::InvalidLength)?;
    exercise_bounded_bytes(&ranged_input(0, 0, &vec![0x55; excessive]))?;
    Ok(())
}

#[test]
fn encoding_oracle_handles_normative_and_hostile_text() -> Result<(), TestError> {
    for input in [
        b"".as_slice(),
        b"Zg",
        b"Zm9v",
        b"Zm9vYmFy",
        b"Zg==",
        b"Zh",
        b"Zm9",
        b"=",
        b"+w",
        b"_w",
        &[0xff],
        &[0; 16],
    ] {
        exercise_base64url(input)?;
    }
    exercise_base64url(&[0xff; MAX_OWNED_BYTES])?;
    exercise_base64url(&[b'A'; 344])?;
    Ok(())
}

#[test]
fn p256_oracle_handles_rfc5903_and_valid_zero_coordinate_points() -> Result<(), TestError> {
    // RFC 5903 section 8.1 responder point. Compression preserves odd y parity.
    let compressed = hex!("03 D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63");
    let uncompressed = hex!(
        "04
        D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63
        56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB"
    );
    exercise_p256_points(&compressed)?;
    exercise_p256_points(&uncompressed)?;
    let mut zero_x = [0; 33];
    zero_x[0] = 2;
    exercise_p256_points(&zero_x)?;
    Ok(())
}

#[test]
fn point_oracle_replays_invalid_shapes_and_coordinates() -> Result<(), TestError> {
    let mut origin = [0; 65];
    origin[0] = 4;
    for input in [
        vec![],
        vec![0],
        vec![4; 33],
        vec![6; 65],
        vec![2; 32],
        vec![2; 34],
        vec![0xff; 33],
        origin.to_vec(),
    ] {
        exercise_p256_points(&input)?;
    }
    Ok(())
}

#[test]
fn oracle_work_limits_are_explicit() -> Result<(), TestError> {
    let excessive = MAX_FUZZ_INPUT_BYTES
        .checked_add(1)
        .ok_or(TestError::InvalidLength)?;
    let bytes = Zeroizing::new(vec![0xff; excessive]);
    exercise_bounded_bytes(&bytes)?;
    exercise_base64url(&bytes)?;
    exercise_p256_points(&bytes)?;
    exercise_mac0(&bytes)?;
    exercise_digest(&bytes)?;
    exercise_version_text(&bytes)?;
    exercise_request_selection(&bytes)?;
    exercise_request_plan(&bytes)?;
    exercise_element_alternatives(&bytes)?;
    exercise_tag24_bytes(&bytes)?;
    exercise_issuer_items(&bytes)?;
    exercise_session_wire(&bytes)?;
    exercise_handover(&bytes)?;
    Ok(())
}

#[test]
fn retained_seeds_replay_without_private_sources() -> Result<(), TestError> {
    type Oracle = fn(&[u8]) -> Result<(), InvariantError>;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds");
    for (target, oracle) in [
        ("bounded_bytes", exercise_bounded_bytes as Oracle),
        ("base64url", exercise_base64url as Oracle),
        ("p256_points", exercise_p256_points as Oracle),
        ("mac0_verify", exercise_mac0 as Oracle),
        ("digest_bytes", exercise_digest as Oracle),
        ("version_text", exercise_version_text as Oracle),
        ("request_selection", exercise_request_selection as Oracle),
        ("request_plan", exercise_request_plan as Oracle),
        ("tag24_bytes", exercise_tag24_bytes as Oracle),
        ("issuer_items", exercise_issuer_items as Oracle),
        ("issuer_namespaces", exercise_issuer_namespaces as Oracle),
        ("device_namespaces", exercise_device_namespaces as Oracle),
        ("device_key_info", exercise_device_key_info as Oracle),
        ("mso", exercise_mso as Oracle),
        ("response_errors", exercise_response_errors as Oracle),
        ("device_response", exercise_device_response as Oracle),
        ("key_authorizations", exercise_key_authorizations as Oracle),
        ("value_digests", exercise_value_digests as Oracle),
        ("issuer_integrity", exercise_issuer_integrity as Oracle),
        ("session_wire", exercise_session_wire as Oracle),
        ("handover", exercise_handover as Oracle),
        (
            "element_alternatives",
            exercise_element_alternatives as Oracle,
        ),
    ] {
        let mut count = 0_u32;
        for entry in std::fs::read_dir(root.join(target)).map_err(|_| TestError::SeedUnavailable)? {
            let path = entry.map_err(|_| TestError::SeedUnavailable)?.path();
            let bytes =
                Zeroizing::new(std::fs::read(path).map_err(|_| TestError::SeedUnavailable)?);
            if bytes.len() > MAX_FUZZ_INPUT_BYTES {
                return Err(TestError::InvalidLength);
            }
            oracle(&bytes)?;
            count = count.checked_add(1).ok_or(TestError::InvalidLength)?;
        }
        assert!(count > 0);
    }
    Ok(())
}

#[test]
fn invariant_errors_are_fixed_stack_values() {
    assert_eq!(
        core::mem::size_of::<InvariantError>(),
        core::mem::size_of::<InvariantReason>()
    );
    for reason in [
        InvariantReason::InvalidSchema,
        InvariantReason::ByteLimit,
        InvariantReason::BytePreservation,
        InvariantReason::RejectionReason,
        InvariantReason::AllocationHandoff,
        InvariantReason::Cleanup,
        InvariantReason::CanonicalEncoding,
        InvariantReason::ValidatedPoint,
        InvariantReason::ProviderFailure,
        InvariantReason::VersionBoundary,
    ] {
        let error = InvariantError::from(reason);
        assert_eq!(error.reason(), reason);
        assert!(!error.to_string().contains("synthetic-sensitive-value"));
    }
}

#[test]
fn mac0_oracle_replays_known_answer_and_invalid_inputs() -> Result<(), TestError> {
    let valid = hex!(
        "8443a10105a0f65820
        c655d876ba915f413d2ef6ec215f6f6b9dd725a7712df44ba7acd9db17d1fc96"
    );
    exercise_mac0(&valid)?;
    let mut changed = valid;
    changed[40] ^= 1;
    exercise_mac0(&changed)?;
    exercise_mac0(&[])?;
    exercise_mac0(&[0xff])?;
    Ok(())
}

#[test]
fn digest_oracle_handles_each_algorithm_and_empty_binary_inputs() -> Result<(), TestError> {
    for selector in [0, 1, 2, 255] {
        let mut input = Zeroizing::new(vec![selector]);
        exercise_digest(&input)?;
        input.extend_from_slice(b"abc\0binary");
        exercise_digest(&input)?;
    }
    exercise_digest(&[])?;
    Ok(())
}

#[test]
fn version_oracle_replays_unknown_minors_and_numeric_major_bounds() -> Result<(), TestError> {
    for input in [
        b"1.999".as_slice(),
        b"01.00\0 1.0",
        b"2.0\x001.0",
        b"1.2.3",
        b"\xff",
    ] {
        exercise_version_text(input)?;
    }
    Ok(())
}

#[test]
fn request_oracle_replays_explicit_intent_duplicates_and_local_limits() -> Result<(), TestError> {
    for input in [
        &[1, 0, 1, 0][..],
        &[1, 0, 1, 1][..],
        &[0, 0, 1, 0][..],
        &[1, 0][..],
        &[1, 0, 1, 0, 1, 1][..],
        &[2, 1, 1, 0][..],
        &[33, 0, 1, 0][..],
        &[][..],
    ] {
        exercise_request_selection(input)?;
    }
    for count in [1, 4, 5] {
        let mut input = vec![count, 0];
        for code in 0..64 {
            input.extend_from_slice(&[code, 0]);
        }
        exercise_request_selection(&input)?;
    }
    Ok(())
}

#[test]
fn request_plan_oracle_replays_profiles_versions_and_wide_indices() -> Result<(), TestError> {
    for (count, flags, ids) in [
        (1, 0, vec![]),
        (2, 3, vec![1, 0]),
        (1, 2, vec![0]),
        (1, 3, vec![0, 0]),
        (1, 3, vec![1]),
        (1, 3, vec![u64::MAX]),
        (0, 0, vec![]),
        (17, 0, vec![]),
        (16, 31, (0..16).collect()),
    ] {
        let mut input = vec![count, flags];
        for id in ids {
            input.extend_from_slice(&id.to_be_bytes());
        }
        exercise_request_plan(&input)?;
    }
    Ok(())
}

#[test]
fn alternative_oracle_replays_source_retention_context_and_counts() -> Result<(), TestError> {
    for flags in 0..32 {
        for sets in [0, 1, 16, 17] {
            for rules in [0, 1, 2, 32, 33] {
                exercise_element_alternatives(&[flags, sets, rules, 0, 1])?;
                exercise_element_alternatives(&[flags, sets, rules, 0, 1, 0, 1])?;
            }
        }
    }
    Ok(())
}

#[test]
fn wrapper_oracle_replays_exact_wide_and_opaque_payloads() -> Result<(), TestError> {
    for input in [
        &[0xd8, 24, 0x41, 0][..],
        &[0xd9, 0, 24, 0x58, 1, 0xff][..],
        &[0xd8, 24, 0x40][..],
        &[0xd8, 24, 0x41, 0, 1][..],
        &[0xd8, 24, 0x5f, 0xff][..],
        &[0xdb, 0, 0, 0, 0, 0, 0, 0, 24][..],
        &[0xd8, 24, 0x5b, 255, 255, 255, 255, 255, 255, 255, 255][..],
    ] {
        exercise_tag24_bytes(input)?;
    }
    Ok(())
}

#[test]
fn issuer_oracle_replays_malformed_and_opaque_model_boundaries() -> Result<(), TestError> {
    for input in [
        &[][..],
        &[0xd8, 24, 0x40][..],
        &[0xd8, 24, 0x41, 0][..],
        &[0xd8, 24, 0x43, 0xa1, 0, 0][..],
        &[0xd8, 24, 0x41, 0xa0][..],
    ] {
        exercise_issuer_items(input)?;
    }
    Ok(())
}

#[test]
fn session_oracle_replays_opaque_data_and_error_presence_relationships() -> Result<(), TestError> {
    for input in [
        b"\xa0".as_slice(),
        b"\xa1\x66status\x0a".as_slice(),
        b"\xa2\x66status\x0a\x64data\x40".as_slice(),
        b"\xa1\x64data\x41\xff".as_slice(),
    ] {
        exercise_session_wire(input)?;
    }
    Ok(())
}

#[test]
fn handover_oracle_replays_modes_empty_policy_and_capture_contents() -> Result<(), TestError> {
    for input in [
        &[0xf6][..],
        &[0x82, 0x41, 1, 0xf6][..],
        &[0x82, 0x41, 1, 0x41, 2][..],
        &[0x82, 0x40, 0xf6][..],
        &[0x82, 0x58, 1, 1, 0xf6][..],
        &[0][..],
    ] {
        exercise_handover(input)?;
    }
    Ok(())
}

#[test]
fn issuer_namespace_oracle_replays_empty_and_embedded_schema_boundaries() -> Result<(), TestError> {
    for input in [
        &[][..],
        &[0xa0][..],
        &[0xa1, 0x61, b'n', 0x80][..],
        &[0xa1, 0x61, b'n', 0x81, 0][..],
        &[0xa1, 0x61, b'n', 0x81, 0xd8, 24, 0x41, 0][..],
    ] {
        exercise_issuer_namespaces(input)?;
    }
    Ok(())
}

#[test]
fn device_namespace_oracle_replays_empty_missing_and_nested_boundaries() -> Result<(), TestError> {
    for input in [
        &[][..],
        &[0xa0][..],
        &[0xf6][..],
        &[0xd8, 24, 0x41, 0xa0][..],
        &[0xd9, 0, 24, 0x41, 0xa0][..],
        &[0xd8, 24, 0x44, 0xa1, 0x61, b'n', 0xa0][..],
    ] {
        exercise_device_namespaces(input)?;
    }
    Ok(())
}

#[test]
fn key_authorization_oracle_replays_mixed_grants_and_explicit_absence() -> Result<(), TestError> {
    for input in [
        b"\xa0".as_slice(),
        b"\xa1\x6anameSpaces\x81\x61a".as_slice(),
        b"\xa2\x6anameSpaces\x81\x61a\x6cdataElements\xa1\x61b\x81\x61x".as_slice(),
        b"\xa1\x66future\xf5".as_slice(),
        b"\x00\x00\xd8\x18\x41\xa0".as_slice(),
        b"\x00\x00\xd8\x18\x47\xa1\x61a\xa1\x61x\xf6".as_slice(),
    ] {
        exercise_key_authorizations(input)?;
    }
    Ok(())
}

#[test]
fn digest_map_oracle_replays_nonempty_range_and_length_boundaries() -> Result<(), TestError> {
    for input in [
        b"\xa0".as_slice(),
        b"\xa1\x61n\xa0".as_slice(),
        b"\xa1\x61n\xa1\x00\x40".as_slice(),
        b"\xa1\x61n\xa1\x20\x40".as_slice(),
    ] {
        exercise_value_digests(input)?;
    }
    Ok(())
}

#[test]
fn issuer_integrity_oracle_checks_truncated_envelopes_and_absent_disclosures()
-> Result<(), TestError> {
    for input in [
        b"".as_slice(),
        b"\x00\x00",
        b"\x00\xff\xff",
        b"\x00\x00\x01\xa0",
        b"\x00\x00\x01\xf6",
    ] {
        exercise_issuer_integrity(input)?;
    }
    Ok(())
}

#[test]
fn unverified_key_info_oracle_checks_absence_and_opaque_metadata() -> Result<(), TestError> {
    for input in [
        b"".as_slice(),
        b"\xa0",
        b"\xa1\x69deviceKey\xa0",
        b"\xa1\x20\xf6",
        b"\xa1\x61x\xf4",
    ] {
        exercise_device_key_info(input)?;
    }
    Ok(())
}

#[test]
fn mso_oracle_replays_unverified_wire_and_malformed_wrapper_boundaries() -> Result<(), TestError> {
    for input in [
        b"".as_slice(),
        b"\xa0",
        b"\xd8\x18\x41\xa0",
        b"\xa1\x66signed\xc0\x60",
        b"\xa1\x6bstatus_list\xa2\x63idx\x00\x63uri\x65urn:x",
        b"\xa1\x6fidentifier_list\xa0",
        b"\xd8\x18\x5b\xff\xff\xff\xff\xff\xff\xff\xff",
    ] {
        exercise_mso(input)?;
    }
    Ok(())
}

#[test]
fn response_error_oracle_replays_full_integer_codes_and_schema_failures() -> Result<(), TestError> {
    for input in [
        b"".as_slice(),
        b"\x00",
        b"\x20",
        b"\x81\xa1\x61d\x00",
        b"\xa1\x61n\xa1\x61x\x00",
        b"\x81\xa0",
    ] {
        exercise_response_errors(input)?;
    }
    Ok(())
}
