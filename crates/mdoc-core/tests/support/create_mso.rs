// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{CborError, EncodedCbor, Limits, MapEntry, Profile, ValueRef, encode};
use mdoc_core::ReaderError;
use thiserror::Error;

#[derive(Debug, Error)]
pub(super) enum TestError {
    #[error("synthetic MSO codec operation failed")]
    Codec(#[from] CborError),
    #[error("synthetic MSO model operation failed")]
    Reader(#[from] ReaderError),
}
pub(super) fn wrap(body: &[u8]) -> Result<EncodedCbor, TestError> {
    let payload = ValueRef::Bytes(body);
    Ok(encode(
        &ValueRef::Tag(24, &payload),
        Profile::preferred(),
        Limits::default(),
    )?)
}
#[allow(
    dead_code,
    reason = "shared fixture helpers serve separate integration-test binaries"
)]
pub(super) fn mso(
    version: &str,
    algorithm: &str,
    digest: &[u8],
    doc: &str,
    omit: Option<&str>,
    extra: Option<MapEntry<'_>>,
) -> Result<EncodedCbor, TestError> {
    let date = ValueRef::Text("2026-01-01T00:00:00Z");
    let validity = [
        MapEntry::new(ValueRef::Text("signed"), ValueRef::Tag(0, &date)),
        MapEntry::new(ValueRef::Text("validFrom"), ValueRef::Tag(0, &date)),
        MapEntry::new(ValueRef::Text("validUntil"), ValueRef::Tag(0, &date)),
    ];
    let ids = [MapEntry::new(
        ValueRef::Unsigned(0),
        ValueRef::Bytes(digest),
    )];
    let digests = [MapEntry::new(ValueRef::Text("n"), ValueRef::Map(&ids))];
    let key = [MapEntry::new(
        ValueRef::Text("deviceKey"),
        ValueRef::Map(&[]),
    )];
    let mut fields = Vec::new();
    for (name, value) in [
        ("version", ValueRef::Text(version)),
        ("digestAlgorithm", ValueRef::Text(algorithm)),
        ("valueDigests", ValueRef::Map(&digests)),
        ("deviceKeyInfo", ValueRef::Map(&key)),
        ("docType", ValueRef::Text(doc)),
        ("validityInfo", ValueRef::Map(&validity)),
    ] {
        if omit != Some(name) {
            fields.push(MapEntry::new(ValueRef::Text(name), value));
        }
    }
    if let Some(extra) = extra {
        fields.push(extra);
    }
    let body = encode(
        &ValueRef::Map(&fields),
        Profile::preferred(),
        Limits::default(),
    )?;
    wrap(body.as_bytes())
}
