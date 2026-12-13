// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    ChannelClose, MAX_SESSION_MESSAGE_BYTES, NativeTransportFactory, ProximityTransport,
    ProximityTransportError, ReaderSessionCipher, ReaderSessionState, ReaderTransportPlan,
    SessionCloseReason, SessionControl, SessionError, SessionErrorReason, SessionReply,
    SessionTransportEvent, encode_session,
};
use mdoc_core::{EncodedProximityTranscript, ReaderError, SessionData, SessionStatusKind};
use mdoc_crypto::{
    Aes256GcmProvider, Aes256Key, HkdfInput, HkdfSha256Provider, Sha2DigestProvider,
};
use zeroize::ZeroizeOnDrop;

const ENCRYPTION_ERROR: u64 = 10;
const DECODING_ERROR: u64 = 11;
const TERMINATION: u64 = 20;

struct Link<'a, T: ProximityTransport> {
    cipher: ReaderSessionCipher<'a>,
    transport: T,
    first: bool,
    released: bool,
}
impl<T: ProximityTransport> Link<'_, T> {
    fn shutdown(&mut self, disposition: ChannelClose) -> Result<(), ProximityTransportError> {
        self.cipher.close();
        if self.released {
            return Ok(());
        }
        // Mark before native code so unwinding cannot cause a second close attempt.
        // The transport's own destructor must release native handles on that path.
        self.released = true;
        self.transport.close(disposition)
    }
    fn send(&mut self, bytes: &[u8], control: &mut dyn SessionControl) -> Result<(), SessionError> {
        control.check()?;
        self.transport.send(bytes, control)?;
        control.check()?;
        Ok(())
    }
    fn shutdown_checked(
        &mut self,
        disposition: ChannelClose,
        control: &mut dyn SessionControl,
    ) -> Result<(), SessionError> {
        let cleanup = self.shutdown(disposition).err();
        if let Err(interruption) = control.check() {
            return Err(SessionError::from(interruption).with_cleanup(cleanup));
        }
        if let Some(error) = cleanup {
            return Err(error.into());
        }
        Ok(())
    }
    fn error_status(&mut self, status: u64, control: &mut dyn SessionControl) {
        // 2021 9.1.1.4 / DIS 12.2.4 recommend codes 10/11 when applicable. A failed
        // best-effort report cannot replace the primary failure or trigger a retry.
        if let Ok(message) = encode_session::status(status) {
            let _ = self.send(message.as_bytes(), control);
        }
    }
    fn exchange(
        &mut self,
        provider: &impl Aes256GcmProvider<Key = Aes256Key>,
        request: &[u8],
        control: &mut dyn SessionControl,
    ) -> Result<SessionReply, SessionError> {
        control.check()?;
        let encrypted = self.cipher.encrypt_request(provider, request)?;
        let message =
            encode_session::request(self.cipher.transcript(), encrypted.as_slice(), self.first)?;
        self.send(message.as_bytes(), control)?;
        self.first = false;
        control.check()?;
        let received = self.transport.receive(control)?;
        control.check()?;
        let received = match received {
            SessionTransportEvent::Message(message) => message,
            SessionTransportEvent::PeerEnd => {
                return Ok(SessionReply {
                    plaintext: None,
                    status: None,
                    transport_ended: true,
                });
            }
        };
        let wire = match SessionData::parse::<MAX_SESSION_MESSAGE_BYTES>(
            received.as_slice(),
            self.cipher
                .transcript()
                .context()
                .engagement()
                .encoding_profile(),
        ) {
            Ok(wire) => wire,
            Err(error) => {
                self.error_status(DECODING_ERROR, control);
                return Err(error.into());
            }
        };
        let status = wire.status().map(|status| status.kind());
        if status == Some(SessionStatusKind::Unrecognized) {
            return Err(SessionErrorReason::UnrecognizedStatus.into());
        }
        // Status is outside AEAD. In particular, a simultaneous 20 never bypasses
        // ciphertext authentication or becomes proof of document acceptance.
        let plaintext = if let Some(data) = wire.encrypted_data() {
            match self.cipher.decrypt_response(provider, data) {
                Ok(plaintext) => Some(plaintext),
                Err(error) => {
                    self.error_status(ENCRYPTION_ERROR, control);
                    return Err(error.into());
                }
            }
        } else {
            None
        };
        Ok(SessionReply {
            plaintext,
            status,
            transport_ended: false,
        })
    }
}
impl<T: ProximityTransport> Drop for Link<'_, T> {
    fn drop(&mut self) {
        // Drop cannot report errors. Fallible public termination reports cleanup
        // separately; the native transport destructor still owns handle release.
        let _ = self.shutdown(ChannelClose::Abort);
    }
}

/// Linear reader session over a single injected native complete-message channel.
///
/// Construction still requires fresh validated agreement output matching the actual
/// transcript. This layer owns keys, counters, message sequencing and channel release;
/// `request_response` additionally checks the response wire model. Other verification
/// layers validate request schemas, issuer and device authentication, and licence policy.
/// Operations run off platform UI/binder threads. No session, key or channel can be cloned.
pub struct ReaderSession<'a, T: ProximityTransport> {
    link: Option<Link<'a, T>>,
    closed: SessionCloseReason,
}
impl<T: ProximityTransport> ZeroizeOnDrop for ReaderSession<'_, T> {}
impl<'a, T: ProximityTransport> ReaderSession<'a, T> {
    /// Derive fresh cipher state and activate the supplied native channel once.
    /// # Errors
    /// Returns derivation, trusted control, native open or post-open interruption reasons.
    pub fn open(
        input: HkdfInput,
        transcript: &'a EncodedProximityTranscript<'a>,
        digest: &impl Sha2DigestProvider,
        hkdf: &impl HkdfSha256Provider,
        transport: T,
        control: &mut dyn SessionControl,
    ) -> Result<Self, SessionError> {
        let cipher = ReaderSessionCipher::derive(input, transcript, digest, hkdf)?;
        Self::activate(cipher, transport, control)
    }
    /// Bind actual selected parameters to the transcript, derive protected keys,
    /// then prepare and activate the configured native channel under trusted control.
    /// The factory cannot receive a plan from a different acquisition context.
    /// Fresh validated agreement matching this transcript remains a prerequisite.
    /// # Errors
    /// Returns fixed plan/control/provider/native preparation or activation failures.
    pub fn open_on(
        input: HkdfInput,
        transcript: &'a EncodedProximityTranscript<'a>,
        digest: &impl Sha2DigestProvider,
        hkdf: &impl HkdfSha256Provider,
        selected: &ReaderTransportPlan<'_>,
        factory: &mut impl NativeTransportFactory<Transport = T>,
        control: &mut dyn SessionControl,
    ) -> Result<Self, SessionError> {
        selected.bind_transcript(transcript)?;
        control.check()?;
        let cipher = ReaderSessionCipher::derive(input, transcript, digest, hkdf)?;
        let transport = factory.prepare(selected, control)?;
        // Activation's first check is also the post-prepare interruption gate.
        Self::activate(cipher, transport, control)
    }
    fn activate(
        cipher: ReaderSessionCipher<'a>,
        transport: T,
        control: &mut dyn SessionControl,
    ) -> Result<Self, SessionError> {
        let mut link = Link {
            cipher,
            transport,
            first: true,
            released: false,
        };
        let result = (|| {
            control.check()?;
            link.transport.open(control)?;
            control.check()?;
            Ok::<(), SessionError>(())
        })();
        if let Err(error) = result {
            return Err(error.with_cleanup(link.shutdown(ChannelClose::Abort).err()));
        }
        Ok(Self {
            link: Some(link),
            closed: SessionCloseReason::Interrupted,
        })
    }
    /// Return the next permitted phase without exposing counters or wire contents.
    #[must_use]
    pub fn state(&self) -> ReaderSessionState {
        match &self.link {
            Some(link) if link.first => ReaderSessionState::ReadyToEstablish,
            Some(_) => ReaderSessionState::ReadyToRespond,
            None => ReaderSessionState::Closed(self.closed),
        }
    }
    /// Borrow the actual transcript while this channel is open.
    /// # Errors
    /// Returns a closed-session reason after the channel has been released.
    pub fn active_transcript(&self) -> Result<&'a EncodedProximityTranscript<'a>, SessionError> {
        self.link
            .as_ref()
            .map(|link| link.cipher.transcript())
            .ok_or_else(|| SessionErrorReason::Closed.into())
    }

    fn take(&mut self) -> Result<Link<'a, T>, SessionError> {
        let link = self.link.take().ok_or(SessionErrorReason::Closed)?;
        // An operation owns the entire link, so provider/native unwinding destroys
        // both keys and channel rather than leaving a recoverable ambiguous send.
        self.closed = SessionCloseReason::Interrupted;
        Ok(link)
    }
    /// Send one opaque encoded request and receive exactly one session-data message.
    /// First send is SessionEstablishment; subsequent sends are SessionData. Received
    /// optional data is authenticated before exposure. Another request or finish must
    /// answer a nonterminal reply. Any error is terminal; no operation is retried.
    /// # Errors
    /// Returns fixed wire/cipher/control/native/status failures with optional cleanup reason.
    pub fn request(
        &mut self,
        provider: &impl Aes256GcmProvider<Key = Aes256Key>,
        encoded_request: &[u8],
        control: &mut dyn SessionControl,
    ) -> Result<SessionReply, SessionError> {
        self.request_with_check(provider, encoded_request, control, |_, _| Ok(()))
            .map(|(reply, ())| reply)
    }
    pub(crate) fn request_with_check<R>(
        &mut self,
        provider: &impl Aes256GcmProvider<Key = Aes256Key>,
        encoded_request: &[u8],
        control: &mut dyn SessionControl,
        check: impl FnOnce(&SessionReply, &'a EncodedProximityTranscript<'a>) -> Result<R, ReaderError>,
    ) -> Result<(SessionReply, R), SessionError> {
        let mut link = self.take()?;
        let result = link
            .exchange(provider, encoded_request, control)
            .and_then(|reply| {
                let context = check(&reply, link.cipher.transcript()).map_err(|error| {
                    if crate::decode_session_response::report_cbor_failure(error) {
                        link.error_status(DECODING_ERROR, control);
                    }
                    SessionError::from(SessionErrorReason::Response(error))
                })?;
                // Parsing/AEAD can outlast the post-receive check. Recheck before
                // exposing any plaintext or restoring the usable session owner.
                control.check()?;
                Ok((reply, context))
            });
        match result {
            Ok((reply, context)) => {
                let terminal = if reply.transport_ended {
                    Some(SessionCloseReason::PeerTransportEnd)
                } else {
                    reply.status.map(SessionCloseReason::PeerStatus)
                };
                if let Some(reason) = terminal {
                    if let Err(error) = link.shutdown_checked(ChannelClose::Graceful, control) {
                        self.closed = SessionCloseReason::Failure;
                        return Err(error);
                    }
                    // A successful terminal disposition cannot precede native close:
                    // unwinding during close retains Interrupted from take().
                    self.closed = reason;
                } else {
                    self.link = Some(link);
                }
                Ok((reply, context))
            }
            Err(error) => {
                self.closed = SessionCloseReason::Failure;
                Err(error.with_cleanup(link.shutdown(ChannelClose::Abort).err()))
            }
        }
    }
    /// Send an unencrypted 20 after a nonterminal reply, destroy keys, then close.
    /// Before the first request, simply cancel the unopened protocol transaction.
    /// Repeated termination returns Closed without performing native I/O again.
    /// # Errors
    /// Returns fixed status-encoding/control/send/release failures and cleanup metadata.
    pub fn finish(&mut self, control: &mut dyn SessionControl) -> Result<(), SessionError> {
        let mut link = self.take()?;
        let result = if link.first {
            Ok(())
        } else {
            encode_session::status(TERMINATION)
                .and_then(|message| link.send(message.as_bytes(), control))
        };
        if let Err(error) = result {
            self.closed = SessionCloseReason::Failure;
            return Err(error.with_cleanup(link.shutdown(ChannelClose::Abort).err()));
        }
        let disposition = if link.first {
            ChannelClose::Abort
        } else {
            ChannelClose::Graceful
        };
        if let Err(error) = link.shutdown_checked(disposition, control) {
            self.closed = SessionCloseReason::Failure;
            return Err(error);
        }
        self.closed = SessionCloseReason::LocalTermination;
        Ok(())
    }
    /// Cancel without another wire message; keys are cleared before channel release.
    /// # Errors
    /// Returns Closed or a fixed channel-cleanup failure.
    pub fn abort(&mut self) -> Result<(), SessionError> {
        let mut link = self.take()?;
        if let Err(error) = link.shutdown(ChannelClose::Abort) {
            self.closed = SessionCloseReason::Failure;
            return Err(error.into());
        }
        self.closed = SessionCloseReason::LocalTermination;
        Ok(())
    }
}
impl<T: ProximityTransport> core::fmt::Debug for ReaderSession<'_, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReaderSession(REDACTED)")
    }
}
