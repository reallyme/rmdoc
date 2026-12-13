// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{CborError, EncodedCbor, Limits, MapEntry, Profile, ValueRef, encode};
use mdoc_mdl::MdlError;
use thiserror::Error;
#[derive(Debug, Error)]
pub enum TestError {
    #[cfg(feature = "native")]
    #[error("synthetic issuer signing failed")]
    Issuer(#[from] ssi_mdoc::MdocEnvelopeError),
    #[cfg(feature = "native")]
    #[error("profile failed")]
    Profile(#[from] mdoc_mdl::ProfileError),
    #[cfg(feature = "native")]
    #[error("verification failed")]
    Verification(#[from] mdoc_verifier::VerificationError),
    #[cfg(feature = "native")]
    #[error("reader failed")]
    Reader(#[from] mdoc_core::ReaderError),
    #[cfg(feature = "native")]
    #[error("synthetic cryptography failed")]
    Crypto(#[from] mdoc_crypto::CryptoError),
    #[cfg(feature = "native")]
    #[error("synthetic COSE failed")]
    Cose(#[from] cose::CoseError),
    #[error("synthetic codec failed")]
    Codec(#[from] CborError),
    #[error("mDL parsing failed")]
    Mdl(#[from] MdlError),
    #[error("synthetic view absent")]
    #[allow(
        dead_code,
        reason = "shared helper reason serves separate integration binaries"
    )]
    Missing,
}
pub fn encoded(value: &ValueRef<'_>) -> Result<EncodedCbor, TestError> {
    Ok(encode(value, Profile::preferred(), Limits::default())?)
}
#[allow(
    dead_code,
    reason = "shared fixture helper serves separate integration binaries"
)]
pub fn date(text: &str, tag: u64) -> Result<EncodedCbor, TestError> {
    let text = ValueRef::Text(text);
    encoded(&ValueRef::Tag(tag, &text))
}
#[allow(
    dead_code,
    reason = "shared fixture helper serves separate integration binaries"
)]
pub fn privilege(category: &str) -> Result<EncodedCbor, TestError> {
    encoded(&ValueRef::Array(&[ValueRef::Map(&[MapEntry::new(
        ValueRef::Text("vehicle_category_code"),
        ValueRef::Text(category),
    )])]))
}

#[allow(
    dead_code,
    reason = "synthetic source choice is shared by document integration tests"
)]
#[derive(Clone, Copy)]
pub enum Source {
    Issuer,
    Device,
    Absent,
}
#[allow(
    dead_code,
    reason = "document helper is not used by standalone-value binaries"
)]
pub fn response(
    doc_type: &str,
    namespace: &str,
    name: &str,
    value: &ValueRef<'_>,
    source: Source,
) -> Result<EncodedCbor, TestError> {
    use codec_cbor::general::{LengthPolicy, frame_exact};
    let value = encoded(value)?;
    let frame = frame_exact(
        value.as_bytes(),
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )?;
    let item = encoded(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("digestID"), ValueRef::Unsigned(0)),
        MapEntry::new(ValueRef::Text("random"), ValueRef::Bytes(&[0; 16])),
        MapEntry::new(ValueRef::Text("elementIdentifier"), ValueRef::Text(name)),
        MapEntry::new(ValueRef::Text("elementValue"), ValueRef::Received(&frame)),
    ]))?;
    let item_payload = ValueRef::Bytes(item.as_bytes());
    let item = ValueRef::Tag(24, &item_payload);
    let items = [item];
    let issuer_ns = [MapEntry::new(
        ValueRef::Text(namespace),
        ValueRef::Array(&items),
    )];
    let mut issuer = vec![MapEntry::new(
        ValueRef::Text("issuerAuth"),
        ValueRef::Array(&[]),
    )];
    if matches!(source, Source::Issuer) {
        issuer.push(MapEntry::new(
            ValueRef::Text("nameSpaces"),
            ValueRef::Map(&issuer_ns),
        ));
    }
    let device_values = [MapEntry::new(
        ValueRef::Text(name),
        ValueRef::Received(&frame),
    )];
    let device_ns = [MapEntry::new(
        ValueRef::Text(namespace),
        ValueRef::Map(&device_values),
    )];
    let device_ns = encoded(&ValueRef::Map(if matches!(source, Source::Device) {
        &device_ns
    } else {
        &[]
    }))?;
    let device_ns = ValueRef::Bytes(device_ns.as_bytes());
    let auth = [MapEntry::new(
        ValueRef::Text("deviceSignature"),
        ValueRef::Array(&[]),
    )];
    let device = [
        MapEntry::new(ValueRef::Text("nameSpaces"), ValueRef::Tag(24, &device_ns)),
        MapEntry::new(ValueRef::Text("deviceAuth"), ValueRef::Map(&auth)),
    ];
    let doc = [
        MapEntry::new(ValueRef::Text("docType"), ValueRef::Text(doc_type)),
        MapEntry::new(ValueRef::Text("issuerSigned"), ValueRef::Map(&issuer)),
        MapEntry::new(ValueRef::Text("deviceSigned"), ValueRef::Map(&device)),
    ];
    let documents = [ValueRef::Map(&doc)];
    encoded(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("version"), ValueRef::Text("1.0")),
        MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(0)),
        MapEntry::new(ValueRef::Text("documents"), ValueRef::Array(&documents)),
    ]))
}

#[allow(
    dead_code,
    reason = "multi-field synthetic helper serves regional document tests"
)]
pub fn response_many(fields: &[(&str, &str, &ValueRef<'_>)]) -> Result<EncodedCbor, TestError> {
    use codec_cbor::general::{LengthPolicy, frame_exact};
    let mut items = Vec::new();
    for (position, (_, name, value)) in fields.iter().enumerate() {
        let value = encoded(value)?;
        let frame = frame_exact(
            value.as_bytes(),
            Limits::default(),
            LengthPolicy::DefiniteOnly,
        )?;
        let payload = encoded(&ValueRef::Map(&[
            MapEntry::new(
                ValueRef::Text("digestID"),
                ValueRef::Unsigned(u64::try_from(position).map_err(|_| TestError::Missing)?),
            ),
            MapEntry::new(ValueRef::Text("random"), ValueRef::Bytes(&[0; 16])),
            MapEntry::new(ValueRef::Text("elementIdentifier"), ValueRef::Text(name)),
            MapEntry::new(ValueRef::Text("elementValue"), ValueRef::Received(&frame)),
        ]))?;
        let bytes = ValueRef::Bytes(payload.as_bytes());
        items.push(encoded(&ValueRef::Tag(24, &bytes))?);
    }
    let frames = items
        .iter()
        .map(|item| {
            frame_exact(
                item.as_bytes(),
                Limits::default(),
                LengthPolicy::DefiniteOnly,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut names = Vec::new();
    for (namespace, _, _) in fields {
        if !names.contains(namespace) {
            names.push(*namespace);
        }
    }
    let values = names
        .iter()
        .map(|namespace| {
            fields
                .iter()
                .zip(&frames)
                .filter_map(|((candidate, _, _), frame)| {
                    if candidate == namespace {
                        Some(ValueRef::Received(frame))
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let namespaces = names
        .iter()
        .zip(&values)
        .map(|(name, values)| MapEntry::new(ValueRef::Text(name), ValueRef::Array(values)))
        .collect::<Vec<_>>();
    let issuer = [
        MapEntry::new(ValueRef::Text("issuerAuth"), ValueRef::Array(&[])),
        MapEntry::new(ValueRef::Text("nameSpaces"), ValueRef::Map(&namespaces)),
    ];
    let empty = ValueRef::Bytes(b"\xa0");
    let auth = [MapEntry::new(
        ValueRef::Text("deviceSignature"),
        ValueRef::Array(&[]),
    )];
    let device = [
        MapEntry::new(ValueRef::Text("nameSpaces"), ValueRef::Tag(24, &empty)),
        MapEntry::new(ValueRef::Text("deviceAuth"), ValueRef::Map(&auth)),
    ];
    let doc = [
        MapEntry::new(
            ValueRef::Text("docType"),
            ValueRef::Text(mdoc_mdl::MDL_DOCUMENT_TYPE),
        ),
        MapEntry::new(ValueRef::Text("issuerSigned"), ValueRef::Map(&issuer)),
        MapEntry::new(ValueRef::Text("deviceSigned"), ValueRef::Map(&device)),
    ];
    let documents = [ValueRef::Map(&doc)];
    encoded(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("version"), ValueRef::Text("1.0")),
        MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(0)),
        MapEntry::new(ValueRef::Text("documents"), ValueRef::Array(&documents)),
    ]))
}
