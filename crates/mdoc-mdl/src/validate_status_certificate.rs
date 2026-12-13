// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    DeploymentError, DeploymentErrorReason as Reason, DeploymentStatusTransport, SsiMdlDeployment,
};
use cose::containers::{
    CertificateHeaders, CertificateSelection, CertificateValidator, CryptoVerificationKey,
    SignatureSuite,
};
use cose::iso18013::Iso18013SignatureCurve as Curve;
use cose::{CoseError, CoseSignatureAlgorithm as Algorithm, X5ChainHeaderPlacement};
use rmdoc_proto::v1::{DeploymentStatusEndpoint, DeploymentStatusSignature as Signature};
use std::cell::{Cell, OnceCell};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

struct SelectedCertificate {
    key: CryptoVerificationKey,
    originals: Zeroizing<Vec<Vec<u8>>>,
}
impl ZeroizeOnDrop for SelectedCertificate {}

/// One list's certificate capability, bound to the actual deployment and epoch.
/// The cache owns the key so the shared certificate callback can lend a stable
/// selection without exporting a key, retaining a mutable guard or parsing CBOR.
pub(crate) struct StatusCertificateValidator<'a, 'b, T> {
    deployment: &'a SsiMdlDeployment<'b, T>,
    anchor: &'a [u8],
    endpoint: &'a DeploymentStatusEndpoint,
    now: u64,
    suite: SignatureSuite,
    selected: OnceCell<Result<SelectedCertificate, DeploymentError>>,
    resolving: Cell<bool>,
}
impl<'a, 'b, T: DeploymentStatusTransport> StatusCertificateValidator<'a, 'b, T> {
    pub(crate) fn new(
        deployment: &'a SsiMdlDeployment<'b, T>,
        anchor: &'a [u8],
        endpoint: &'a DeploymentStatusEndpoint,
        now: u64,
    ) -> Result<Self, DeploymentError> {
        let (algorithm, curve) = match endpoint.signature.as_known() {
            Some(Signature::Es256P256) => (Algorithm::Es256, Curve::P256),
            Some(Signature::Es384P384) => (Algorithm::Es384, Curve::P384),
            Some(Signature::Es512P521) => (Algorithm::Es512, Curve::P521),
            _ => return Err(Reason::Configuration.into()),
        };
        Ok(Self {
            deployment,
            anchor,
            endpoint,
            now,
            suite: SignatureSuite::iso(algorithm, curve).map_err(|_| Reason::Configuration)?,
            selected: OnceCell::new(),
            resolving: Cell::new(false),
        })
    }
    pub(crate) const fn suite(&self) -> SignatureSuite {
        self.suite
    }
    fn select(
        &self,
        headers: &CertificateHeaders<'_>,
    ) -> Result<SelectedCertificate, DeploymentError> {
        let count = headers.certificates().len();
        if count == 0 || count > cose::limits::MAX_COSE_X5CHAIN_CERTIFICATES {
            return Err(Reason::Certificate.into());
        }
        let mut originals = Zeroizing::new(Vec::new());
        originals
            .try_reserve_exact(count)
            .map_err(|_| Reason::Resource)?;
        let mut total = 0_usize;
        for der in headers.certificates() {
            total = total.checked_add(der.len()).ok_or(Reason::Resource)?;
            if der.is_empty()
                || der.len() > cose::limits::MAX_COSE_X5CHAIN_CERTIFICATE_BYTES
                || total > cose::limits::MAX_COSE_X5CHAIN_TOTAL_BYTES
            {
                return Err(Reason::Resource.into());
            }
            let mut owned = Zeroizing::new(Vec::new());
            owned
                .try_reserve_exact(der.len())
                .map_err(|_| Reason::Resource)?;
            owned.extend_from_slice(der);
            originals.push(core::mem::take(&mut *owned));
        }
        let public_key =
            self.deployment
                .status_signer(&originals, self.anchor, self.endpoint, self.now)?;
        let context = <&[u8; 32]>::try_from(self.deployment.transaction.as_slice())
            .map_err(|_| Reason::Context)?;
        let key = CryptoVerificationKey::new(self.suite, public_key, *context)
            .map_err(|_| Reason::Certificate)?;
        Ok(SelectedCertificate { key, originals })
    }
}
impl<T: DeploymentStatusTransport> CertificateValidator for StatusCertificateValidator<'_, '_, T> {
    fn resolve(
        &self,
        headers: &CertificateHeaders<'_>,
        algorithm: i64,
    ) -> Result<CertificateSelection<'_>, CoseError> {
        if algorithm != self.suite.registration().identifier() {
            return Err(CoseError::UnsupportedAlgorithm);
        }
        if headers.placement() != Some(X5ChainHeaderPlacement::Protected) {
            return Err(CoseError::InvalidFormat);
        }
        if self.selected.get().is_none() {
            if self.resolving.replace(true) {
                return Err(CoseError::InvalidKeyMaterial);
            }
            // Avoid OnceCell's re-entrant initializer panic at host callback boundaries.
            let lease = ResolutionLease(&self.resolving);
            let result = self.select(headers);
            self.selected
                .set(result)
                .map_err(|_| CoseError::InvalidKeyMaterial)?;
            drop(lease);
        }
        let selection = self
            .selected
            .get()
            .ok_or(CoseError::InvalidKeyMaterial)?
            .as_ref()
            .map_err(|_| CoseError::InvalidKeyMaterial)?;
        if selection.originals.len() != headers.certificates().len()
            || !selection
                .originals
                .iter()
                .zip(headers.certificates())
                .all(|(original, received)| original.as_slice() == received)
        {
            return Err(CoseError::InvalidKeyMaterial);
        }
        Ok(CertificateSelection {
            key: &selection.key,
            end_entity_der: selection
                .originals
                .first()
                .ok_or(CoseError::InvalidKeyMaterial)?,
        })
    }
}
struct ResolutionLease<'a>(&'a Cell<bool>);
impl Drop for ResolutionLease<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}
impl<T> Drop for StatusCertificateValidator<'_, '_, T> {
    fn drop(&mut self) {
        self.now.zeroize();
    }
}
// The destructor clears the copied evaluation time; T is only borrowed.
impl<T> ZeroizeOnDrop for StatusCertificateValidator<'_, '_, T> {}
