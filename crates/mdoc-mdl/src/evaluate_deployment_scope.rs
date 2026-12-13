// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{DeploymentError, DeploymentErrorReason, SsiMdlDeployment};
use std::cell::Cell;

pub(crate) struct DeploymentEvaluation<'a>(&'a Cell<bool>);
impl Drop for DeploymentEvaluation<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}
impl<T> SsiMdlDeployment<'_, T> {
    pub(crate) fn enter_evaluation(&self) -> Result<DeploymentEvaluation<'_>, DeploymentError> {
        // Any injected source, signature or certificate-status callback can
        // re-enter its provider. Cover the entire evaluation, including cache
        // hits and CWT retrieval, rather than only runtime observation fetches.
        if self.evaluating.replace(true) {
            return Err(DeploymentErrorReason::Context.into());
        }
        Ok(DeploymentEvaluation(&self.evaluating))
    }
}
