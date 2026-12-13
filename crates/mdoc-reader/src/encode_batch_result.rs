// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_proximity::SessionControl;
use rmdoc_proto_codec::v1::{
    BatchVerificationErrorReason as Reason, RequestErrorReason, VerifyBatchResponse,
    verify_batch_response::Outcome,
};
use rmdoc_proto_codec::{ProtectedProtobuf, RequestError, encode_batch_verification_protobuf};

pub(crate) fn encode(
    response: VerifyBatchResponse,
    control: &mut dyn SessionControl,
) -> Result<ProtectedProtobuf, RequestError> {
    let encoded = match encode_batch_verification_protobuf(&response) {
        Ok(encoded) => encoded,
        Err(error) if error.reason() == RequestErrorReason::OutputLimit => {
            return failure(Reason::ResourceLimit);
        }
        Err(error) => return Err(error),
    };
    if matches!(
        response.outcome.as_ref(),
        Some(Outcome::Assessed(_) | Outcome::NoDocuments(_))
    ) && control.check().is_err()
    {
        // Bounded serialization can still outlast a deadline. Clear the candidate
        // buffer before returning a fixed failure through the same generated contract.
        drop(encoded);
        return failure(Reason::SessionFailed);
    }
    Ok(encoded)
}
fn failure(reason: Reason) -> Result<ProtectedProtobuf, RequestError> {
    encode_batch_verification_protobuf(&VerifyBatchResponse {
        outcome: Some(Outcome::Failure(reason.into())),
    })
}
