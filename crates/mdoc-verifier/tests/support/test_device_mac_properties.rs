// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Opaque RFU bytes remain data; header source and full-consumption rules remain enforced.

use super::{Case, TestError, encoded, exercise, field};
use crate::{DeviceMacErrorReason, VerificationErrorReason};
use codec_cbor::general::{MapEntry, ValueRef};
use mdoc_core::{ErrorReason, IsoEncodingProfile, WireErrorReason};
use proptest::{collection, num, prop_assert, proptest, test_runner::Config};
use zeroize::Zeroizing;

fn exercise_opaque_fields(bytes: &[u8]) -> Result<(), TestError> {
    let header = encoded(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Unsigned(1), ValueRef::Unsigned(5)),
        field("org.example.metadata", ValueRef::Bytes(bytes)),
    ]))?;
    let mut trailing = Zeroizing::new(header.as_bytes().to_vec());
    trailing.push(0);
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        // RFC 9052 3: a noncritical extension can carry arbitrary bytes. Their
        // contents acquire no nested-CBOR meaning without a declared wrapper.
        exercise(Case::valid(header.as_bytes(), profile))?;
        exercise(Case {
            reported: Some(b"\xa1\x01\x05"),
            failure: Some(VerificationErrorReason::DeviceMac(
                DeviceMacErrorReason::ProviderContract,
            )),
            ..Case::valid(header.as_bytes(), profile)
        })?;
        exercise(Case::wire_error(
            &trailing,
            profile,
            ErrorReason::Wire(WireErrorReason::MalformedCbor),
        ))?;
    }
    Ok(())
}

proptest! {
    #![proptest_config(Config::with_cases(96))]
    #[test]
    fn opaque_extensions_preserve_profile_and_actual_header_binding(bytes in collection::vec(num::u8::ANY, 0..64)) {
        prop_assert!(exercise_opaque_fields(&bytes).is_ok());
    }
}
