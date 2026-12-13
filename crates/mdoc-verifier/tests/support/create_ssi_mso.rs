// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(
    dead_code,
    reason = "synthetic signed fixtures serve separate test binaries"
)]
use codec_cbor::general::{EncodedCbor, LengthPolicy, Limits, MapEntry, ValueRef, frame_exact};
use mdoc_core::{IsoEncodingProfile, ProximityHandoverMethod, UnverifiedProximityTranscript};
use mdoc_crypto::{DigestAlgorithm, ReallyMeCrypto, Sha2DigestProvider};
use ssi_mdoc::{CoseX5ChainIssuerAuthSigner, IssuerAuthSigner};
use thiserror::Error;
use zeroize::Zeroizing;
#[path = "create_ssi_input.rs"]
pub(super) mod wire;
pub const TYPE: &str = "org.iso.18013.5.1.mDL";
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Common,
    FractionalSigned,
    OffsetSigned,
    FractionalExpectedUpdate,
    WideTag,
    WideTag32,
    WideTag64,
    WideFloat32,
    WideFloat64,
    WideItemTag,
    WideItemBstr,
    WrongWideItemDigest,
    FutureMinor,
    NonpreferredMap,
    ExtraDigest,
    EmptyGrant,
    DuplicateVersion,
    DraftExtension,
    PrivateDeviceKey,
    NoIssuerItems,
    BadDigest,
    BadItemValue,
    BadSignature,
    ForeignDocument,
}
impl Mode {
    pub const fn has_wide_mso_value(self) -> bool {
        matches!(
            self,
            Self::WideTag
                | Self::WideTag32
                | Self::WideTag64
                | Self::WideFloat32
                | Self::WideFloat64
        )
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Grant {
    Absent,
    Namespace,
    Element,
}
#[derive(Debug, Error)]
pub enum TestError {
    #[error("synthetic device signing failed")]
    Cose(#[from] cose::CoseError),
    #[error("synthetic wire operation failed")]
    Wire(#[from] wire::TestError),
    #[error("synthetic reader operation failed")]
    Reader(#[from] mdoc_core::ReaderError),
    #[error("synthetic digest operation failed")]
    Crypto(#[from] mdoc_crypto::CryptoError),
    #[error("synthetic signature operation failed")]
    Signature(#[from] ssi_mdoc::MdocEnvelopeError),
    #[error("synthetic codec operation failed")]
    Codec(#[from] codec_cbor::general::CborError),
    #[error("synthetic verification operation failed")]
    Verification(#[from] mdoc_verifier::VerificationError),
    #[error("synthetic fixture invalid")]
    Fixture,
}
pub struct Fixture {
    pub response: EncodedCbor,
    pub mso: Zeroizing<Vec<u8>>,
}
fn response(issuer: &[u8], device: Option<&str>) -> Result<EncodedCbor, TestError> {
    let issuer = frame_exact(issuer, Limits::default(), LengthPolicy::DefiniteOnly)?;
    let auth = frame_exact(wire::AUTH, Limits::default(), LengthPolicy::DefiniteOnly)?;
    let field = [MapEntry::new(
        ValueRef::Text(device.unwrap_or("unused")),
        ValueRef::Bool(true),
    )];
    let mut groups = Vec::new();
    if device.is_some() {
        groups.push(MapEntry::new(ValueRef::Text("n"), ValueRef::Map(&field)));
    }
    let namespaces = wire::encoded(&ValueRef::Map(&groups))?;
    let ns = ValueRef::Bytes(namespaces.as_bytes());
    let auth = [MapEntry::new(
        ValueRef::Text("deviceSignature"),
        ValueRef::Received(&auth),
    )];
    let device = [
        MapEntry::new(ValueRef::Text("nameSpaces"), ValueRef::Tag(24, &ns)),
        MapEntry::new(ValueRef::Text("deviceAuth"), ValueRef::Map(&auth)),
    ];
    let document = [
        MapEntry::new(ValueRef::Text("docType"), ValueRef::Text(TYPE)),
        MapEntry::new(ValueRef::Text("issuerSigned"), ValueRef::Received(&issuer)),
        MapEntry::new(ValueRef::Text("deviceSigned"), ValueRef::Map(&device)),
    ];
    Ok(wire::encoded(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Text("version"), ValueRef::Text("1.0")),
        MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(0)),
        MapEntry::new(
            ValueRef::Text("documents"),
            ValueRef::Array(&[ValueRef::Map(&document)]),
        ),
    ]))?)
}
pub fn fixture(mode: Mode, grant: Grant, device: Option<&str>) -> Result<Fixture, TestError> {
    let transcript = UnverifiedProximityTranscript::parse::<4096>(
        include_bytes!("../../../../fuzz/seeds/session_setup/public-raw"),
        ProximityHandoverMethod::Qr,
        IsoEncodingProfile::Iso2021,
    )?;
    fixture_with_key(
        mode,
        grant,
        device,
        transcript.reader_key().unverified_key_cbor(),
    )
}
pub fn fixture_with_key(
    mode: Mode,
    grant: Grant,
    device: Option<&str>,
    original: &[u8],
) -> Result<Fixture, TestError> {
    fixture_with_issuer(mode, grant, device, original, IssuerSuite::P256)
}

#[derive(Clone, Copy)]
pub enum IssuerSuite {
    P256,
    P384,
    P521,
}

pub fn fixture_with_issuer(
    mode: Mode,
    grant: Grant,
    device: Option<&str>,
    original: &[u8],
    suite: IssuerSuite,
) -> Result<Fixture, TestError> {
    // Only this synthetic public-key fixture uses a known map header. A private
    // parameter demonstrates that authenticating a key container is not importing
    // it as a usable public verification key. No production key is present.
    let mut private = Zeroizing::new(Vec::new());
    let key = if mode == Mode::PrivateDeviceKey {
        private.extend_from_slice(original);
        let header = private.first_mut().ok_or(TestError::Fixture)?;
        *header = header.checked_add(1).ok_or(TestError::Fixture)?;
        private.extend_from_slice(&[0x23, 0x58, 0x20]);
        private.extend_from_slice(&[1; 32]);
        private.as_slice()
    } else {
        original
    };
    let key = frame_exact(key, Limits::default(), LengthPolicy::DefiniteOnly)?;
    let preferred = wire::item(0, "age_over_21")?;
    let mut wide = Zeroizing::new(Vec::new());
    let item = if matches!(
        mode,
        Mode::WideItemTag | Mode::WideItemBstr | Mode::WrongWideItemDigest
    ) {
        if mode == Mode::WideItemBstr {
            let parsed = mdoc_core::IssuerSignedItemBytes::parse::<4096>(
                preferred.as_bytes(),
                IsoEncodingProfile::Iso2021,
            )?;
            let length =
                u16::try_from(parsed.as_payload().len()).map_err(|_| TestError::Fixture)?;
            wide.extend_from_slice(&[0xd8, 24, 0x59]);
            wide.extend_from_slice(&length.to_be_bytes());
            wide.extend_from_slice(parsed.as_payload());
        } else {
            wide.extend_from_slice(&[0xd9, 0, 24]);
            wide.extend_from_slice(preferred.as_bytes().get(2..).ok_or(TestError::Fixture)?);
        }
        let frame = frame_exact(&wide, Limits::default(), LengthPolicy::DefiniteOnly)?;
        wire::encoded(&ValueRef::Received(&frame))?
    } else {
        wire::item(0, "age_over_21")?
    };
    let digest_input = if mode == Mode::WrongWideItemDigest {
        preferred.as_bytes()
    } else {
        item.as_bytes()
    };
    let digest = ReallyMeCrypto.digest(DigestAlgorithm::Sha256, digest_input)?;
    let mut digests = vec![MapEntry::new(
        ValueRef::Unsigned(0),
        ValueRef::Bytes(digest.as_bytes()),
    )];
    if mode == Mode::ExtraDigest {
        digests.push(MapEntry::new(
            ValueRef::Unsigned(2_147_483_648),
            ValueRef::Bytes(digest.as_bytes()),
        ));
    }
    let catalog = [MapEntry::new(ValueRef::Text("n"), ValueRef::Map(&digests))];
    let names = [ValueRef::Text("n")];
    let elements = [ValueRef::Text("device_value")];
    let grants = [MapEntry::new(
        ValueRef::Text("n"),
        ValueRef::Array(&elements),
    )];
    let mut authorization = Vec::new();
    match grant {
        Grant::Namespace => authorization.push(MapEntry::new(
            ValueRef::Text("nameSpaces"),
            ValueRef::Array(&names),
        )),
        Grant::Element => authorization.push(MapEntry::new(
            ValueRef::Text("dataElements"),
            ValueRef::Map(&grants),
        )),
        Grant::Absent => {}
    }
    // 2021 permits these received floating widths. A negative vendor key
    // in keyInfo keeps the value within the defined MSO grammar; it is not RFU.
    let float_bytes: &[u8] = match mode {
        Mode::WideFloat32 => b"\xfa\x3f\xc0\x00\x00",
        _ => b"\xfb\x3f\xf8\x00\x00\x00\x00\x00\x00",
    };
    let float = frame_exact(float_bytes, Limits::default(), LengthPolicy::DefiniteOnly)?;
    let vendor = [MapEntry::new(
        ValueRef::Negative(0),
        ValueRef::Received(&float),
    )];
    let mut info = vec![MapEntry::new(
        ValueRef::Text("deviceKey"),
        ValueRef::Received(&key),
    )];
    if matches!(mode, Mode::WideFloat32 | Mode::WideFloat64) {
        info.push(MapEntry::new(
            ValueRef::Text("keyInfo"),
            ValueRef::Map(&vendor),
        ));
    }
    if grant != Grant::Absent || mode == Mode::EmptyGrant {
        info.push(MapEntry::new(
            ValueRef::Text("keyAuthorizations"),
            ValueRef::Map(&authorization),
        ));
    }
    let signed = ValueRef::Text(match mode {
        Mode::FractionalSigned => "2023-11-14T22:13:20.5Z",
        Mode::OffsetSigned => "2023-11-14T22:13:20+00:00",
        _ => "2023-11-14T22:13:20Z",
    });
    let valid_from = ValueRef::Text("2023-11-14T22:13:20Z");
    let until = ValueRef::Text("2023-11-14T23:13:20Z");
    let expected = ValueRef::Text("2023-11-14T22:43:20.5Z");
    let mut validity = vec![
        MapEntry::new(ValueRef::Text("signed"), ValueRef::Tag(0, &signed)),
        MapEntry::new(ValueRef::Text("validFrom"), ValueRef::Tag(0, &valid_from)),
        MapEntry::new(ValueRef::Text("validUntil"), ValueRef::Tag(0, &until)),
    ];
    if mode == Mode::FractionalExpectedUpdate {
        validity.push(MapEntry::new(
            ValueRef::Text("expectedUpdate"),
            ValueRef::Tag(0, &expected),
        ));
    }
    let mut fields = vec![
        MapEntry::new(
            ValueRef::Text("version"),
            ValueRef::Text(if mode == Mode::FutureMinor {
                "1.77"
            } else {
                "1.0"
            }),
        ),
        MapEntry::new(ValueRef::Text("digestAlgorithm"), ValueRef::Text("SHA-256")),
        MapEntry::new(
            ValueRef::Text("docType"),
            ValueRef::Text(if mode == Mode::ForeignDocument {
                "org.example.foreign"
            } else {
                TYPE
            }),
        ),
        MapEntry::new(ValueRef::Text("valueDigests"), ValueRef::Map(&catalog)),
        MapEntry::new(ValueRef::Text("deviceKeyInfo"), ValueRef::Map(&info)),
        MapEntry::new(ValueRef::Text("validityInfo"), ValueRef::Map(&validity)),
    ];
    if mode == Mode::DraftExtension {
        fields.push(MapEntry::new(
            ValueRef::Text("future"),
            ValueRef::Bool(true),
        ));
    }
    let body = wire::encoded(&ValueRef::Map(&fields))?;
    let mut altered = Zeroizing::new(Vec::new());
    let body = match mode {
        Mode::NonpreferredMap => {
            altered.extend_from_slice(&[0xb8, 6]);
            altered.extend_from_slice(body.as_bytes().get(1..).ok_or(TestError::Fixture)?);
            altered.as_slice()
        }
        Mode::DuplicateVersion => {
            altered.extend_from_slice(body.as_bytes());
            *altered.first_mut().ok_or(TestError::Fixture)? = 0xa7;
            altered.extend_from_slice(b"\x67version\x631.0");
            altered.as_slice()
        }
        _ => body.as_bytes(),
    };
    let wrapped = wire::encoded(&ValueRef::Tag(24, &ValueRef::Bytes(body)))?;
    let mut mso = Zeroizing::new(Vec::new());
    if matches!(mode, Mode::WideTag | Mode::WideTag32 | Mode::WideTag64) {
        let tag: &[u8] = match mode {
            Mode::WideTag32 => b"\xda\x00\x00\x00\x18",
            Mode::WideTag64 => b"\xdb\x00\x00\x00\x00\x00\x00\x00\x18",
            _ => b"\xd9\x00\x18",
        };
        mso.extend_from_slice(tag);
        mso.extend_from_slice(wrapped.as_bytes().get(2..).ok_or(TestError::Fixture)?);
    } else {
        mso.extend_from_slice(wrapped.as_bytes());
    }
    let (algorithm, width, certificate): (_, usize, &[u8]) = match suite {
        IssuerSuite::P256 => (
            cose::CoseSignatureAlgorithm::Es256,
            32,
            include_bytes!("../../../../vectors/issuer-trust/leaf.der"),
        ),
        IssuerSuite::P384 => (
            cose::CoseSignatureAlgorithm::Es384,
            48,
            include_bytes!("../../../../vectors/issuer-trust/leaf-p384.der"),
        ),
        IssuerSuite::P521 => (
            cose::CoseSignatureAlgorithm::Es512,
            66,
            include_bytes!("../../../../vectors/issuer-trust/leaf-p521.der"),
        ),
    };
    let mut secret = Zeroizing::new(vec![0; width]);
    *secret.last_mut().ok_or(TestError::Fixture)? = 2;
    let chain = [certificate.to_vec()];
    let signer = CoseX5ChainIssuerAuthSigner {
        algorithm,
        private_key: secret.as_slice(),
        kid: None,
        x5chain_der: &chain,
    };
    let mut auth = Zeroizing::new(signer.sign_issuer_auth(&mso)?);
    if mode == Mode::BadSignature {
        *auth.last_mut().ok_or(TestError::Fixture)? ^= 1;
    }
    let received = if mode == Mode::BadDigest {
        wire::item(0, "substitution")?
    } else if mode == Mode::BadItemValue {
        // Keep the requested name and valid framing while altering only its
        // disclosed value. Coverage still succeeds; authenticated digest must fail.
        let mut bytes = Zeroizing::new(item.as_bytes().to_vec());
        let value = bytes.last_mut().ok_or(TestError::Fixture)?;
        if *value != 0xf5 {
            return Err(TestError::Fixture);
        }
        *value = 0xf4;
        let value = frame_exact(&bytes, Limits::default(), LengthPolicy::DefiniteOnly)?;
        wire::encoded(&ValueRef::Received(&value))?
    } else {
        item
    };
    let item = frame_exact(
        received.as_bytes(),
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )?;
    let namespaces = wire::encoded(&ValueRef::Map(&[MapEntry::new(
        ValueRef::Text("n"),
        ValueRef::Array(&[ValueRef::Received(&item)]),
    )]))?;
    let issuer = wire::issuer(
        (mode != Mode::NoIssuerItems).then_some(namespaces.as_bytes()),
        &auth,
    )?;
    Ok(Fixture {
        response: response(issuer.as_bytes(), device)?,
        mso,
    })
}
