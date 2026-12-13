// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{
    CborError, EncodedCbor, ErrorReason as CodecReason, Item, Limits, MajorType, Profile, ValueRef,
    encode,
};
use zeroize::ZeroizeOnDrop;

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{ErrorReason, HandoverErrorReason, IsoEncodingProfile, ReaderError, WireErrorReason};

const NULL_SIMPLE_VALUE: u8 = 22;
const NFC_HANDOVER_ENTRIES: u64 = 2;
/// Local received/captured NFC-message cap, not an ISO or NFC Forum limit.
pub const MAX_HANDOVER_MESSAGE_BYTES: usize = 65_536;
/// Local encoded cap: two maximum messages, two five-byte heads and array head.
pub const MAX_HANDOVER_ENCODED_BYTES: usize = 131_083;

/// Actual proximity acquisition method, supplied independently of received CBOR.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProximityHandoverMethod {
    /// QR engagement uses null handover.
    Qr,
    /// Static NFC uses select bytes and null request.
    NfcStatic,
    /// Negotiated NFC uses both select and request messages.
    NfcNegotiated,
}

/// Exact borrowed acquisition evidence, not proof of valid NDEF or a live holder.
///
/// Nonempty/bounded messages are local capture policy. NFC parsing, selected
/// carrier checks, transport provenance and platform lifecycle remain separate.
///
/// Captures cannot outlive the original protected message:
/// ```compile_fail
/// use mdoc_core::{HandoverCapture, ReaderError, SensitiveBytes};
/// fn invalid_capture() -> Result<HandoverCapture<'static>, ReaderError> {
///     let owner = SensitiveBytes::<16>::copy_from_slice(&[1])?;
///     HandoverCapture::nfc_static(owner.as_slice())
/// }
/// ```
pub struct HandoverCapture<'a> {
    method: ProximityHandoverMethod,
    select: Option<&'a [u8]>,
    request: Option<&'a [u8]>,
}

impl<'a> HandoverCapture<'a> {
    /// Capture QR acquisition without manufacturing NFC message contents.
    #[must_use]
    pub const fn qr() -> Self {
        Self {
            method: ProximityHandoverMethod::Qr,
            select: None,
            request: None,
        }
    }

    /// Borrow an exact static NFC Handover Select message.
    ///
    /// # Errors
    /// Returns fixed empty-message or local byte-limit reasons.
    pub fn nfc_static(select: &'a [u8]) -> Result<Self, ReaderError> {
        check_message(select)?;
        Ok(Self {
            method: ProximityHandoverMethod::NfcStatic,
            select: Some(select),
            request: None,
        })
    }

    /// Borrow exact negotiated NFC Handover Select and Request messages.
    ///
    /// # Errors
    /// Returns fixed empty-message or local byte-limit reasons for either message.
    pub fn nfc_negotiated(select: &'a [u8], request: &'a [u8]) -> Result<Self, ReaderError> {
        check_message(select)?;
        check_message(request)?;
        Ok(Self {
            method: ProximityHandoverMethod::NfcNegotiated,
            select: Some(select),
            request: Some(request),
        })
    }

    /// Return the actual acquisition method, independent of encoded input.
    #[must_use]
    pub const fn method(&self) -> ProximityHandoverMethod {
        self.method
    }

    /// Encode outer CBOR through the shared codec, retaining message bytes exactly.
    ///
    /// Both ISO targets accept this freshly generated preferred representation.
    /// This is the Handover component only, not a complete SessionTranscript.
    ///
    /// # Errors
    /// Returns output-limit, allocation, overflow or provider-contract reasons.
    pub fn encode<const MAX_ENCODED_BYTES: usize>(&self) -> Result<EncodedHandover, ReaderError> {
        let limits = Limits::default()
            .with_output_bytes(MAX_ENCODED_BYTES.min(MAX_HANDOVER_ENCODED_BYTES))
            .map_err(encode_error)?;
        let encoded = match self.method {
            ProximityHandoverMethod::Qr => encode(&ValueRef::Null, Profile::preferred(), limits),
            ProximityHandoverMethod::NfcStatic | ProximityHandoverMethod::NfcNegotiated => {
                let select = self.select.ok_or(WireErrorReason::ProviderContract)?;
                let request = match self.request {
                    Some(bytes) => ValueRef::Bytes(bytes),
                    None => ValueRef::Null,
                };
                let fields = [ValueRef::Bytes(select), request];
                encode(&ValueRef::Array(&fields), Profile::preferred(), limits)
            }
        }
        .map_err(encode_error)?;
        Ok(EncodedHandover {
            encoded,
            method: self.method,
        })
    }
}

/// Protected encoded Handover; the shared codec owns and clears its output.
///
/// A received view cannot escape this protected output owner:
/// ```compile_fail
/// use mdoc_core::{HandoverCapture, IsoEncodingProfile, ProximityHandover, ReaderError};
/// fn invalid_view() -> Result<ProximityHandover<'static>, ReaderError> {
///     let output = HandoverCapture::qr().encode::<16>()?;
///     output.view(IsoEncodingProfile::Iso2021)
/// }
/// ```
pub struct EncodedHandover {
    encoded: EncodedCbor,
    method: ProximityHandoverMethod,
}

// The only owned data buffer is EncodedCbor, whose destructor wipes its storage.
impl ZeroizeOnDrop for EncodedHandover {}

impl EncodedHandover {
    /// Borrow the exact protected encoded component without copying its payloads.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.encoded.as_bytes()
    }

    /// Borrow a checked received view tied to this protected output owner.
    ///
    /// # Errors
    /// Returns the same fixed profile, schema or provider-contract reasons as parsing.
    pub fn view(&self, profile: IsoEncodingProfile) -> Result<ProximityHandover<'_>, ReaderError> {
        ProximityHandover::parse::<MAX_HANDOVER_ENCODED_BYTES>(
            self.as_bytes(),
            self.method,
            profile,
        )
    }
}

/// Exact received proximity handover, checked against the actual capture method.
///
/// 2021 9.1.5.1 and DIS 12.7.1 bind the binary NFC messages, not a
/// re-serialized NDEF interpretation. These contents remain opaque here. This
/// view does not validate NDEF records, a key, a transcript or authentication.
pub struct ProximityHandover<'a> {
    encoded: &'a [u8],
    method: ProximityHandoverMethod,
    select: Option<&'a [u8]>,
    request: Option<&'a [u8]>,
}

impl<'a> ProximityHandover<'a> {
    /// Check one exact handover component and its explicit acquisition method.
    ///
    /// # Errors
    /// Returns encoding/resource, shape, message, arity or method-mismatch reasons.
    pub fn parse<const MAX_ENCODED_BYTES: usize>(
        encoded: &'a [u8],
        expected: ProximityHandoverMethod,
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let item = validate_model(
            encoded,
            profile,
            MAX_ENCODED_BYTES.min(MAX_HANDOVER_ENCODED_BYTES),
        )?;
        let (method, select, request) = if is_null(&item)? {
            (ProximityHandoverMethod::Qr, None, None)
        } else {
            if item.frame().header().major_type() != MajorType::Array {
                return Err(HandoverErrorReason::InvalidShape.into());
            }
            if item.frame().header().argument() != Some(NFC_HANDOVER_ENTRIES) {
                return Err(HandoverErrorReason::InvalidArrayLength.into());
            }
            let mut fields = item.children().map_err(map_codec_error)?;
            let select = fields
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            let select = select
                .frame()
                .as_bytes()
                .map_err(|_| HandoverErrorReason::InvalidMessageType)?;
            check_message(select)?;
            let request = fields
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            if is_null(&request)? {
                (ProximityHandoverMethod::NfcStatic, Some(select), None)
            } else {
                let request = request
                    .frame()
                    .as_bytes()
                    .map_err(|_| HandoverErrorReason::InvalidMessageType)?;
                check_message(request)?;
                (
                    ProximityHandoverMethod::NfcNegotiated,
                    Some(select),
                    Some(request),
                )
            }
        };
        if method != expected {
            return Err(HandoverErrorReason::MethodMismatch.into());
        }
        Ok(Self {
            encoded,
            method,
            select,
            request,
        })
    }

    /// Bind to exact locally captured messages before use in a transcript.
    ///
    /// This compares public protocol-context bytes, not secret keys or MAC tags.
    /// Capture provenance, key role and transcript authentication remain separate.
    ///
    /// # Errors
    /// Returns fixed method or capture-content mismatch reasons.
    pub fn bind_capture(&self, capture: &HandoverCapture<'_>) -> Result<(), ReaderError> {
        if self.method != capture.method {
            return Err(HandoverErrorReason::MethodMismatch.into());
        }
        if self.select != capture.select || self.request != capture.request {
            return Err(HandoverErrorReason::CaptureMismatch.into());
        }
        Ok(())
    }

    /// Borrow complete received CBOR without reconstruction.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Return the checked acquisition method.
    #[must_use]
    pub const fn method(&self) -> ProximityHandoverMethod {
        self.method
    }
    /// Borrow exact NFC Handover Select contents, absent for QR.
    #[must_use]
    pub const fn select_message(&self) -> Option<&'a [u8]> {
        self.select
    }
    /// Borrow exact negotiated Request contents, absent for QR/static NFC.
    #[must_use]
    pub const fn request_message(&self) -> Option<&'a [u8]> {
        self.request
    }
}

fn check_message(message: &[u8]) -> Result<(), ReaderError> {
    if message.is_empty() {
        return Err(HandoverErrorReason::EmptyMessage.into());
    }
    if message.len() > MAX_HANDOVER_MESSAGE_BYTES {
        return Err(HandoverErrorReason::MessageTooLarge.into());
    }
    Ok(())
}

fn is_null(item: &Item<'_>) -> Result<bool, ReaderError> {
    let header = item.frame().header();
    if header.major_type() != MajorType::Simple || header.is_float() {
        return Ok(false);
    }
    Ok(item.frame().simple_value().map_err(map_codec_error)? == NULL_SIMPLE_VALUE)
}

fn encode_error(error: CborError) -> ReaderError {
    match error.reason() {
        CodecReason::OutputLimit => HandoverErrorReason::OutputTooLarge.into(),
        CodecReason::AllocationFailure => ErrorReason::AllocationFailed.into(),
        CodecReason::ArithmeticOverflow => ErrorReason::LengthOverflow.into(),
        _ => WireErrorReason::ProviderContract.into(),
    }
}

impl core::fmt::Debug for HandoverCapture<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HandoverCapture(REDACTED)")
    }
}
impl core::fmt::Debug for ProximityHandover<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ProximityHandover(REDACTED)")
    }
}
impl core::fmt::Debug for EncodedHandover {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EncodedHandover(REDACTED)")
    }
}
