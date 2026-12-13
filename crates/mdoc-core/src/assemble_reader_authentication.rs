// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::encode_device_request::{encode_request, reserved};
use crate::validate_iso_cbor::map_codec_error;
use crate::{
    EncodedDeviceRequest, EncodedReaderAuthentication, ReaderAuthenticationErrorReason as Reason,
    ReaderAuthenticationTarget, ReaderError,
};
use codec_cbor::general::{Frame, LengthPolicy, Limits, MajorType, frame_exact};

/// Local cap for all attached reader signatures, including draft whole-request signatures.
pub const MAX_READER_AUTHENTICATION_ENTRIES: usize = 16;

/// A detached COSE envelope supplied for a particular exact authentication payload.
/// Cryptographic proof is the caller's responsibility at this wire assembly boundary.
pub struct SignedReaderAuthentication<'a> {
    payload: &'a EncodedReaderAuthentication<'a>,
    encoded: &'a [u8],
}

impl<'a> SignedReaderAuthentication<'a> {
    /// Associate a signer output with the exact detached payload used for signing.
    #[must_use]
    pub const fn new(payload: &'a EncodedReaderAuthentication<'a>, encoded: &'a [u8]) -> Self {
        Self { payload, encoded }
    }

    pub(crate) const fn target(&self) -> ReaderAuthenticationTarget {
        self.payload.target()
    }

    pub(crate) const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
}

/// Embed detached reader-authentication outputs into the exact request model.
/// ISO 18013-5:2021 8.3.2.1.2.1 and DIS 10.2.2/.3 preserve the
/// ItemsRequestBytes used in the signature. ReaderAuthAll requires version 1.1.
/// # Errors
/// Returns fixed context, duplicate, container or request-encoding errors.
pub fn assemble_reader_authenticated_request<'a, const MAX_BYTES: usize>(
    request: &EncodedDeviceRequest<'a>,
    signatures: &[SignedReaderAuthentication<'_>],
) -> Result<EncodedDeviceRequest<'a>, ReaderError> {
    if request.has_reader_authentication() {
        return Err(Reason::AlreadyAssembled.into());
    }
    if signatures.is_empty() || signatures.len() > MAX_READER_AUTHENTICATION_ENTRIES {
        return Err(Reason::InvalidSet.into());
    }
    let transcript = signatures
        .first()
        .ok_or(Reason::InvalidSet)?
        .payload
        .transcript();
    let limits = Limits::default();
    for (index, signature) in signatures.iter().enumerate() {
        if !core::ptr::eq(signature.payload.request(), request)
            || !core::ptr::eq(signature.payload.transcript(), transcript)
        {
            return Err(Reason::ContextMismatch.into());
        }
        if let ReaderAuthenticationTarget::Document(id) = signature.target() {
            request.plan().document(id)?;
            if signatures
                .iter()
                .take(index)
                .any(|previous| previous.target() == signature.target())
            {
                return Err(Reason::InvalidSet.into());
            }
        }
        let frame = frame_exact(signature.as_encoded(), limits, LengthPolicy::DefiniteOnly)
            .map_err(map_codec_error)?;
        if frame.header().major_type() != MajorType::Array || frame.header().argument() != Some(4) {
            return Err(Reason::InvalidContainer.into());
        }
    }
    encode_request::<MAX_BYTES>(request.plan(), request.information(), signatures)
}

pub(crate) fn whole_request_frames<'a>(
    authentication: &[SignedReaderAuthentication<'a>],
    limits: Limits,
) -> Result<Vec<Frame<'a>>, ReaderError> {
    let mut frames = reserved(authentication.len())?;
    for signature in authentication {
        if signature.target() == ReaderAuthenticationTarget::AllDocuments {
            frames.push(
                frame_exact(signature.as_encoded(), limits, LengthPolicy::DefiniteOnly)
                    .map_err(map_codec_error)?,
            );
        }
    }
    Ok(frames)
}
