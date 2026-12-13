// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{CborError, EncodedCbor, Limits, MapEntry, Profile, ValueRef, encode};
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, MsoDigestAlgorithm, ReaderError, ValueDigests,
    ValueDigestsErrorReason,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub(super) enum TestError {
    #[error("synthetic digest-map codec operation failed")]
    Codec(#[from] CborError),
    #[error("synthetic digest-map reader operation failed")]
    Reader(#[from] ReaderError),
}
impl From<ValueDigestsErrorReason> for TestError {
    fn from(reason: ValueDigestsErrorReason) -> Self {
        Self::Reader(reason.into())
    }
}
type DigestFixture<'a> = (u64, &'a [u8]);
type NamespaceFixture<'a> = (&'a str, &'a [DigestFixture<'a>]);

pub(super) fn map(groups: &[NamespaceFixture<'_>]) -> Result<EncodedCbor, TestError> {
    let inner: Vec<Vec<_>> = groups
        .iter()
        .map(|(_, entries)| {
            entries
                .iter()
                .map(|(id, bytes)| MapEntry::new(ValueRef::Unsigned(*id), ValueRef::Bytes(bytes)))
                .collect()
        })
        .collect();
    let fields: Vec<_> = groups
        .iter()
        .zip(&inner)
        .map(|((name, _), entries)| MapEntry::new(ValueRef::Text(name), ValueRef::Map(entries)))
        .collect();
    Ok(encode(
        &ValueRef::Map(&fields),
        Profile::preferred(),
        Limits::default(),
    )?)
}
pub(super) fn failure(
    input: &[u8],
    algorithm: MsoDigestAlgorithm,
    profile: IsoEncodingProfile,
) -> Option<ErrorReason> {
    ValueDigests::parse::<65536>(input, algorithm, profile)
        .err()
        .map(ReaderError::reason)
}
