// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    AuthenticatedMdlClaims, DeploymentError, DeploymentErrorReason as Reason,
    DeploymentStatusTransport, DrivingEvaluationContext, ProfileKind, SsiMdlDeployment,
    TrustedDeploymentSnapshot,
};
use mdoc_crypto::{DigestAlgorithm, DigestValue, ReallyMeCrypto, Sha2DigestProvider};
use std::cell::{Ref, RefCell};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// One scope-bound source observation; all digests, time and generated data clear.
pub(crate) struct RuntimeObservation {
    credential: DigestValue,
    signer: DigestValue,
    anchor: DigestValue,
    document: DigestValue,
    profile: Option<ProfileKind>,
    now: u64,
    pub(crate) snapshot: Option<TrustedDeploymentSnapshot>,
}
impl ZeroizeOnDrop for RuntimeObservation {}
impl Drop for RuntimeObservation {
    fn drop(&mut self) {
        self.now.zeroize();
    }
}
impl<T: DeploymentStatusTransport> SsiMdlDeployment<'_, T> {
    pub(crate) fn runtime_evidence(
        &self,
        claims: &AuthenticatedMdlClaims<'_>,
        now: u64,
    ) -> Result<Ref<'_, Option<RuntimeObservation>>, DeploymentError> {
        self.observation(
            &self.runtime,
            claims,
            None,
            now,
            self.snapshot.message.administrative_source_id.as_ref(),
            || self.transport.observe_administration(claims, now),
        )
    }
    pub(crate) fn jurisdiction_evidence(
        &self,
        context: &DrivingEvaluationContext<'_>,
    ) -> Result<Ref<'_, Option<RuntimeObservation>>, DeploymentError> {
        self.observation(
            &self.jurisdiction_runtime,
            context.claims(),
            Some(context.profile()),
            context.evaluated_at(),
            self.snapshot.message.jurisdiction_source_id.as_ref(),
            || self.transport.observe_jurisdiction(context),
        )
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "cache scope, actual claims, trusted epoch and independently pinned source are separate security inputs"
    )]
    fn observation<'a>(
        &'a self,
        cache: &'a RefCell<Option<RuntimeObservation>>,
        claims: &AuthenticatedMdlClaims<'_>,
        profile: Option<ProfileKind>,
        now: u64,
        source: &[u8],
        fetch: impl FnOnce() -> Result<Option<TrustedDeploymentSnapshot>, DeploymentError>,
    ) -> Result<Ref<'a, Option<RuntimeObservation>>, DeploymentError> {
        let credential = crate::verify_deployment_status::payload_digest(claims)?;
        let (signer, anchor) = crate::verify_deployment_status::issuer_digests(claims)?;
        let document = ReallyMeCrypto
            .digest(
                DigestAlgorithm::Sha256,
                claims.mdl().document().as_encoded(),
            )
            .map_err(|_| Reason::Context)?;
        {
            let view = cache.try_borrow().map_err(|_| Reason::Context)?;
            if view.as_ref().is_some_and(|value| {
                value.now == now
                    && value.profile == profile
                    && value.credential.as_bytes() == credential.as_bytes()
                    && value.signer.as_bytes() == signer.as_bytes()
                    && value.anchor.as_bytes() == anchor.as_bytes()
                    && value.document.as_bytes() == document.as_bytes()
            }) {
                return Ok(view);
            }
        }
        // Hosts authenticate observations with their existing SSI/Identity services.
        // Independently pinned identities prevent a status source authorizing rules.
        // Empty pins disable retrieval, rather than trusting a self-declared source.
        // Hold a fallible mutable lease during the host call so re-entry returns
        // Context instead of recursively starting another fetch.
        let mut view = cache.try_borrow_mut().map_err(|_| Reason::Context)?;
        let snapshot = if source.is_empty() { None } else { fetch()? };
        if let Some(snapshot) = &snapshot {
            if snapshot.source.source_id.as_slice() != source {
                return Err(Reason::Source.into());
            }
            snapshot.current(now)?;
        }
        *view = Some(RuntimeObservation {
            credential,
            signer,
            anchor,
            document,
            profile,
            now,
            snapshot,
        });
        drop(view);
        cache.try_borrow().map_err(|_| Reason::Context.into())
    }
}
