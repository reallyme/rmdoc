// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    ConstraintAssessment, DeploymentStatusTransport, DomesticDrivingPrivilege, DomesticVehicleCode,
    DrivingEvaluationContext, DrivingPrivilege, MdlDrivingConstraintPolicy, MdlText, PrivilegeCode,
    SsiMdlDeployment,
};
use mdoc_crypto::{DigestAlgorithm, ReallyMeCrypto, Sha2DigestProvider};
use rmdoc_proto::v1::{
    DeploymentConstraintAssessment as Assessment, DeploymentDrivingRuleKind as Kind,
};

impl<T: DeploymentStatusTransport> SsiMdlDeployment<'_, T> {
    fn decision(
        &self,
        context: &DrivingEvaluationContext<'_>,
        kind: Kind,
        privilege: &[u8],
        condition: Option<&[u8]>,
    ) -> ConstraintAssessment {
        self.bound_decision(context, kind, privilege, condition)
            .unwrap_or(ConstraintAssessment::Unassessed)
    }
    fn bound_decision(
        &self,
        context: &DrivingEvaluationContext<'_>,
        kind: Kind,
        privilege: &[u8],
        condition: Option<&[u8]>,
    ) -> Option<ConstraintAssessment> {
        let _evaluation = self.enter_evaluation().ok()?;
        let now = context.evaluated_at();
        self.snapshot.current(now).ok()?;
        let claims = context.claims();
        let issuer = claims.issuer_profile();
        let owner = issuer.certificate_context()?;
        if owner.evaluated_at() != now
            || owner.decision().evidence().source != Some(self.snapshot.source)
        {
            return None;
        }
        let jurisdiction = issuer.subject().effective_jurisdiction().ok()??;
        let credential = crate::verify_deployment_status::payload_digest(claims).ok()?;
        let document = ReallyMeCrypto
            .digest(
                DigestAlgorithm::Sha256,
                claims.mdl().document().as_encoded(),
            )
            .ok()?;
        let (signer, anchor) = crate::verify_deployment_status::issuer_digests(claims).ok()?;
        let privilege = ReallyMeCrypto
            .digest(DigestAlgorithm::Sha256, privilege)
            .ok()?;
        let condition = condition
            .map(|value| ReallyMeCrypto.digest(DigestAlgorithm::Sha256, value))
            .transpose()
            .ok()?;
        let expected_condition = condition
            .as_ref()
            .map_or(&[][..], |digest| digest.as_bytes());
        let expected_profile = crate::validate_deployment::profile(context.profile());
        let runtime = self.jurisdiction_evidence(context).ok()?;
        let runtime_message = runtime
            .as_ref()
            .and_then(|cache| cache.snapshot.as_ref())
            .map(|snapshot| &snapshot.message);
        let rows = self
            .snapshot
            .message
            .driving_decisions
            .iter()
            .chain(
                runtime_message
                    .into_iter()
                    .flat_map(|message| message.driving_decisions.iter()),
            )
            .filter(|row| {
                row.transaction_id.as_ref() == self.transaction.as_slice()
                    && row.disclosed_document_sha256.as_ref() == document.as_bytes()
                    && row.issuer_certificate_sha256.as_ref() == signer.as_bytes()
                    && row.iaca_certificate_sha256.as_ref() == anchor.as_bytes()
                    && row.issuer_auth_payload_sha256.as_ref() == credential.as_bytes()
                    && row.jurisdiction.as_str() == jurisdiction
                    && row.profile.as_known() == Some(expected_profile)
                    && row.kind.as_known() == Some(kind)
                    && row.privilege_sha256.as_ref() == privilege.as_bytes()
                    && row.condition_sha256.as_ref() == expected_condition
            });
        let mut selected: Option<&rmdoc_proto::v1::DeploymentDrivingDecision> = None;
        for row in rows {
            match selected {
                Some(old)
                    if row.observed_at == old.observed_at && row.assessment != old.assessment =>
                {
                    return None;
                }
                Some(old) if row.observed_at == old.observed_at => {
                    // Equal observations cannot widen one another's validity.
                    if row.valid_until < old.valid_until {
                        selected = Some(row);
                    }
                }
                Some(old) if row.observed_at < old.observed_at => {}
                _ => selected = Some(row),
            }
        }
        let row = selected?;
        // Select the newest authoritative observation before checking its window.
        // An expired denial cannot silently reactivate an older approval.
        crate::validate_deployment::current(
            self.snapshot.message.not_before,
            row.observed_at,
            row.valid_until,
            now,
        )
        .ok()?;
        match row.assessment.as_known()? {
            Assessment::Satisfied => Some(ConstraintAssessment::Satisfied),
            Assessment::Denied => Some(ConstraintAssessment::Denied),
            Assessment::Unassessed => Some(ConstraintAssessment::Unassessed),
            _ => None,
        }
    }
}
impl<T: DeploymentStatusTransport> MdlDrivingConstraintPolicy for SsiMdlDeployment<'_, T> {
    fn assess_iso_entitlement(
        &self,
        context: &DrivingEvaluationContext<'_>,
        privilege: &DrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        self.decision(context, Kind::IsoEntitlement, privilege.as_encoded(), None)
    }
    fn assess_domestic_entitlement(
        &self,
        context: &DrivingEvaluationContext<'_>,
        privilege: &DomesticDrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        self.decision(
            context,
            Kind::DomesticEntitlement,
            privilege.as_encoded(),
            None,
        )
    }
    fn assess_eu_entitlement(
        &self,
        context: &DrivingEvaluationContext<'_>,
        privilege: &DrivingPrivilege<'_>,
    ) -> ConstraintAssessment {
        self.decision(
            context,
            Kind::EuropeanEntitlement,
            privilege.as_encoded(),
            None,
        )
    }
    fn assess_iso_code(
        &self,
        context: &DrivingEvaluationContext<'_>,
        privilege: &DrivingPrivilege<'_>,
        code: &PrivilegeCode<'_>,
    ) -> ConstraintAssessment {
        self.decision(
            context,
            Kind::IsoCode,
            privilege.as_encoded(),
            Some(code.as_encoded()),
        )
    }
    fn assess_domestic_restriction(
        &self,
        context: &DrivingEvaluationContext<'_>,
        privilege: &DomesticDrivingPrivilege<'_>,
        code: &DomesticVehicleCode<'_>,
    ) -> ConstraintAssessment {
        self.decision(
            context,
            Kind::DomesticRestriction,
            privilege.as_encoded(),
            Some(code.as_encoded()),
        )
    }
    fn assess_domestic_endorsement(
        &self,
        context: &DrivingEvaluationContext<'_>,
        privilege: &DomesticDrivingPrivilege<'_>,
        code: &DomesticVehicleCode<'_>,
    ) -> ConstraintAssessment {
        self.decision(
            context,
            Kind::DomesticEndorsement,
            privilege.as_encoded(),
            Some(code.as_encoded()),
        )
    }
    fn assess_eu_code(
        &self,
        context: &DrivingEvaluationContext<'_>,
        privilege: &DrivingPrivilege<'_>,
        code: &PrivilegeCode<'_>,
    ) -> ConstraintAssessment {
        self.decision(
            context,
            Kind::EuropeanCode,
            privilege.as_encoded(),
            Some(code.as_encoded()),
        )
    }
    fn assess_administrative_information(
        &self,
        context: &DrivingEvaluationContext<'_>,
        text: &MdlText<'_>,
    ) -> ConstraintAssessment {
        self.decision(
            context,
            Kind::EuropeanAdministrativeInformation,
            text.as_str().as_bytes(),
            None,
        )
    }
}
