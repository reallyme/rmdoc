// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(
    dead_code,
    reason = "independent status-negative cases select subsets of these synthetic builders"
)]

use crate::{
    deployment::{self, TestError},
    support,
};
use codec_cbor::general::{EncodedCbor, MapEntry, ValueRef};
use rmdoc_proto::v1::{
    DeploymentStatusEndpoint, DeploymentStatusMechanism as Mechanism, DeploymentStatusSignature,
};
use zeroize::Zeroizing;

pub fn endpoint(uri: &str, mechanism: Mechanism) -> DeploymentStatusEndpoint {
    let mut value = DeploymentStatusEndpoint::default();
    value.uri = uri.to_owned().into();
    value.mechanism = mechanism.into();
    value.signature = DeploymentStatusSignature::Es256P256.into();
    value
        .allowed_extended_key_usage_oids
        .push("1.0.18013.5.1.2".to_owned().into());
    value
}
pub fn references(
    identifier: bool,
    index: bool,
    certificate: Option<&[u8]>,
) -> Result<EncodedCbor, TestError> {
    let mut identifier_fields = vec![
        MapEntry::new(ValueRef::Text("id"), ValueRef::Bytes(&[7])),
        MapEntry::new(
            ValueRef::Text("uri"),
            ValueRef::Text(deployment::SECOND_URI),
        ),
    ];
    let mut indexed_fields = vec![
        MapEntry::new(ValueRef::Text("idx"), ValueRef::Unsigned(1)),
        MapEntry::new(ValueRef::Text("uri"), ValueRef::Text(deployment::URI)),
    ];
    if let Some(cert) = certificate {
        identifier_fields.push(MapEntry::new(
            ValueRef::Text("certificate"),
            ValueRef::Bytes(cert),
        ));
        indexed_fields.push(MapEntry::new(
            ValueRef::Text("certificate"),
            ValueRef::Bytes(cert),
        ));
    }
    let mut rows = Vec::new();
    if identifier {
        rows.push(MapEntry::new(
            ValueRef::Text("identifier_list"),
            ValueRef::Map(&identifier_fields),
        ));
    }
    if index {
        rows.push(MapEntry::new(
            ValueRef::Text("status_list"),
            ValueRef::Map(&indexed_fields),
        ));
    }
    Ok(support::encoded(&ValueRef::Map(&rows))?)
}
pub fn token(
    identifier: bool,
    revoked: bool,
    uri: &str,
    issued: u64,
    expires: u64,
    protected: bool,
) -> Result<Zeroizing<Vec<u8>>, TestError> {
    token_for(
        identifier,
        revoked,
        uri,
        issued,
        expires,
        protected,
        (mdoc_crypto::Sign1Suite::Es256P256, deployment::LEAF),
    )
}
#[allow(
    clippy::too_many_arguments,
    reason = "independent negative CWT cases vary wire, time and signer dimensions"
)]
pub fn token_for(
    identifier: bool,
    revoked: bool,
    uri: &str,
    issued: u64,
    expires: u64,
    protected: bool,
    issuer: (mdoc_crypto::Sign1Suite, &[u8]),
) -> Result<Zeroizing<Vec<u8>>, TestError> {
    let identifier_rows = if revoked {
        vec![MapEntry::new(ValueRef::Bytes(&[7]), ValueRef::Map(&[]))]
    } else {
        Vec::new()
    };
    // Independent zlib fixtures encode one packed byte:0x00 (active) or 0x02
    // (index 1 revoked). Both are exact RFC 1950 streams with Adler-32 checksums.
    let packed = if revoked {
        &hex_literal::hex!("789c63020000030003")[..]
    } else {
        &hex_literal::hex!("789c63000000010001")[..]
    };
    let identifiers = [MapEntry::new(
        ValueRef::Text("identifiers"),
        ValueRef::Map(&identifier_rows),
    )];
    let indexed = [
        MapEntry::new(ValueRef::Text("bits"), ValueRef::Unsigned(1)),
        MapEntry::new(ValueRef::Text("lst"), ValueRef::Bytes(packed)),
    ];
    let claim = if identifier {
        ValueRef::Map(&identifiers)
    } else {
        ValueRef::Map(&indexed)
    };
    let claims = [
        MapEntry::new(ValueRef::Unsigned(2), ValueRef::Text(uri)),
        MapEntry::new(ValueRef::Unsigned(6), ValueRef::Unsigned(issued)),
        MapEntry::new(ValueRef::Unsigned(4), ValueRef::Unsigned(expires)),
        MapEntry::new(
            ValueRef::Unsigned(if identifier { 65530 } else { 65533 }),
            claim,
        ),
    ];
    let payload = support::encoded(&ValueRef::Map(&claims))?;
    sign_claims(payload.as_bytes(), identifier, protected, issuer)
}

pub fn sign_claims(
    payload: &[u8],
    identifier: bool,
    protected: bool,
    issuer: (mdoc_crypto::Sign1Suite, &[u8]),
) -> Result<Zeroizing<Vec<u8>>, TestError> {
    let media = if identifier {
        ssi_status::IDENTIFIER_LIST_CWT_MEDIA_TYPE
    } else {
        ssi_status::STATUS_LIST_CWT_MEDIA_TYPE
    };
    // Test-only construction independently exercises legacy registrations with
    // their explicit fixture curves. Production CWT verification belongs to SSI.
    let (label, curve, width) = match issuer.0 {
        mdoc_crypto::Sign1Suite::Es256P256 => (6, cose::iso18013::Iso18013SignatureCurve::P256, 32),
        mdoc_crypto::Sign1Suite::Es384P384 => {
            (34, cose::iso18013::Iso18013SignatureCurve::P384, 48)
        }
        mdoc_crypto::Sign1Suite::Es512P521 => {
            (35, cose::iso18013::Iso18013SignatureCurve::P521, 66)
        }
        _ => return Err(TestError::Missing),
    };
    let mut headers = vec![
        MapEntry::new(ValueRef::Unsigned(1), ValueRef::Negative(label)),
        MapEntry::new(ValueRef::Unsigned(16), ValueRef::Text(media)),
    ];
    let chain = MapEntry::new(ValueRef::Unsigned(33), ValueRef::Bytes(issuer.1));
    let unprotected = if protected {
        headers.push(chain);
        Vec::new()
    } else {
        vec![chain]
    };
    let headers = support::encoded(&ValueRef::Map(&headers))?;
    let structure = support::encoded(&ValueRef::Array(&[
        ValueRef::Text("Signature1"),
        ValueRef::Bytes(headers.as_bytes()),
        ValueRef::Bytes(&[]),
        ValueRef::Bytes(payload),
    ]))?;
    let mut scalar = Zeroizing::new(vec![0; width]);
    *scalar.last_mut().ok_or(TestError::Missing)? = 2;
    let signature = Zeroizing::new(
        match issuer.0 {
            mdoc_crypto::Sign1Suite::Es256P256 => {
                crypto_p256::sign_p256_sha256_message_low_s_der(&scalar, structure.as_bytes())
            }
            mdoc_crypto::Sign1Suite::Es384P384 => {
                crypto_p384::sign_p384_der_prehash(&scalar, structure.as_bytes())
            }
            mdoc_crypto::Sign1Suite::Es512P521 => {
                crypto_p521::sign_p521_der_prehash(&scalar, structure.as_bytes())
            }
            _ => return Err(TestError::Missing),
        }
        .map_err(|_| TestError::Missing)?,
    );
    let signature = cose::containers::signature_to_cose(
        curve,
        cose::containers::SignatureEncoding::EcdsaDer,
        &signature,
    )
    .map_err(|_| TestError::Missing)?;
    let container = ValueRef::Array(&[
        ValueRef::Bytes(headers.as_bytes()),
        ValueRef::Map(&unprotected),
        ValueRef::Bytes(payload),
        ValueRef::Bytes(&signature),
    ]);
    Ok(Zeroizing::new(
        support::encoded(&ValueRef::Tag(18, &container))?
            .as_bytes()
            .to_vec(),
    ))
}
