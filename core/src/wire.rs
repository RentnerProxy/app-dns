//! DNS payloads carried by the v1 provider envelope. The broker supplies the
//! authorized challenge separately, including on requests without a zone ID.
use crate::{
    Challenges, CheckOutcome, Error, Journal, Present, Provider, Scope, binding::valid_id,
};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(
    tag = "action",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Request {
    Present {
        challenge_id: String,
        zone_id: String,
        name: String,
        value: String,
    },
    Check {
        challenge_id: String,
    },
    Cleanup {
        challenge_id: String,
    },
}

/// The broker decides whether the callback can observe or change the record.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Present,
    Check,
    Cleanup,
}

/// Trusted authorization for this single callback. The broker authenticates the
/// installation and generation and selects a stable operation ID for each mutation.
pub struct Authorization<'a> {
    pub action: Action,
    pub scope: &'a Scope,
    pub challenge_id: &'a str,
    pub operation_id: &'a str,
}

/// Dispatch an already authenticated DNS provider payload. Only the result payload
/// is returned. The SDK supplies and checks the outer profile envelope.
///
/// # Errors
/// Invalid input and scope errors never echo raw DNS data. Storage failures and
/// uncertain mutations are propagated to the caller for bounded recovery.
pub fn invoke<S: Journal, P: Provider>(
    service: &mut Challenges<'_, S, P>,
    authorization: Authorization<'_>,
    payload: Value,
) -> Result<Value, Error> {
    let request: Request = serde_json::from_value(payload).map_err(|_| Error::InvalidRequest)?;
    let (id, requested) = match &request {
        Request::Present { challenge_id, .. } => (challenge_id, Action::Present),
        Request::Check { challenge_id } => (challenge_id, Action::Check),
        Request::Cleanup { challenge_id } => (challenge_id, Action::Cleanup),
    };
    if requested != authorization.action
        || id != authorization.challenge_id
        || !valid_id(id)
        || !valid_id(authorization.operation_id)
    {
        return Err(Error::InvalidRequest);
    }
    let scope = authorization.scope;
    let action = match &request {
        Request::Present {
            zone_id,
            name,
            value,
            ..
        } => {
            service.present(
                scope,
                Present {
                    challenge_id: id,
                    zone_id,
                    name,
                    value,
                },
            )?;
            "present"
        }
        Request::Cleanup { .. } => {
            service.cleanup(scope, id)?;
            "cleanup"
        }
        Request::Check { .. } => {
            let outcome = match service.check(scope, id) {
                Ok(CheckOutcome::Verified) => "verified",
                Ok(CheckOutcome::Missing) => "missing",
                Err(Error::ProviderUnavailable) => "unavailable",
                Err(problem) => return Err(problem),
            };
            return Ok(json!({"action":"check","challengeId":id,"outcome":outcome}));
        }
    };
    Ok(
        json!({"action":action,"challengeId":id,"operation":{"id":authorization.operation_id,"status":"succeeded"}}),
    )
}
