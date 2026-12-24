//! Resolves a target's registered `zk_ticket_auth` side-record
//! (`bulletin::r#trait::ZkTicketAuthRecord` — hex-encoded wire strings,
//! installed via `orbis-sdk`'s `set_zk_ticket_auth`/`cli-tool`'s
//! `SetZkTicketAuth` command) into this crate's own typed [`crate::ZkTicketAuth`],
//! and independently re-verifies a ticket-authenticated request's evidence
//! against it. Shared by Sign's and PRE's own ticket dispatch, at both the
//! ingress-stage and coordinator-stage call sites in whatever calls into
//! this crate (`orbis-node` today) — none of this is service-specific,
//! unlike `crate::native::sign_wire`/`pre_wire`'s own proto conversions.

use authn::BearerToken;
use bulletin::r#trait::{Bulletin, ZkTicketAuthRecord};

use crate::{
    TicketVerificationContext, ZkGrantVerifier, ZkSuiteId, ZkTicketAuth, ZkTicketEndpoint,
    ZkTicketEvidence, ZkVerifierConfig,
};

#[derive(Debug, thiserror::Error)]
pub enum ZkTicketAuthRecordError {
    #[error("registered zk_ticket_auth record names an unsupported suite: {0}")]
    UnsupportedSuite(String),
    #[error("registered zk_ticket_auth record has invalid hex: {0}")]
    InvalidHex(String),
}

/// Converts the bulletin's hex-string-encoded record into this crate's
/// typed representation. Callers resolve this themselves from registered
/// configuration — never from anything a caller's request supplies; see
/// this crate's own module doc comment.
pub fn zk_ticket_auth_from_record(
    record: ZkTicketAuthRecord,
) -> Result<ZkTicketAuth, ZkTicketAuthRecordError> {
    let suite_id = ZkSuiteId::parse(&record.payload.suite_id).ok_or(
        ZkTicketAuthRecordError::UnsupportedSuite(record.payload.suite_id),
    )?;
    let owner_secret_commitment = hex::decode(&record.payload.owner_secret_commitment)
        .map_err(|e| ZkTicketAuthRecordError::InvalidHex(e.to_string()))?;
    let verifying_key = hex::decode(&record.payload.verifying_key)
        .map_err(|e| ZkTicketAuthRecordError::InvalidHex(e.to_string()))?;
    let proving_artifacts_digest = record
        .payload
        .proving_artifacts_digest
        .as_deref()
        .map(hex::decode)
        .transpose()
        .map_err(|e| ZkTicketAuthRecordError::InvalidHex(e.to_string()))?;
    Ok(ZkTicketAuth {
        revision: record.revision,
        owner_secret_commitment,
        require_ticket_and_acp: record.payload.require_ticket_and_acp,
        verifier: ZkVerifierConfig {
            suite_id,
            circuit_version: record.payload.circuit_version,
            verifying_key,
            proving_artifacts_digest,
        },
    })
}

/// Outcome of a successful [`verify_ticket_evidence`] call: the verified
/// bearer token, plus whether the target's registered `ZkTicketAuth` this
/// ticket was checked against additionally requires a second, real
/// identity alongside it — see [`crate::ZkTicketAuth::require_ticket_and_acp`]'s own
/// doc comment for the full design. A named struct, not a bare
/// `(BearerToken<C>, bool)` tuple, so a caller forwarding this through two
/// more hops (`resolve_sign_zk_ticket`/`resolve_pre_zk_ticket`, then each
/// service's own dispatch) can't mix up which field means what.
pub struct TicketAuthResolution<C> {
    pub token: BearerToken<C>,
    pub require_ticket_and_acp: bool,
}

/// Independently verifies a ticket-authenticated request's evidence
/// against the caller's own bulletin read of the target's registered
/// `ZkTicketAuth` — never trusting a relay's/leader's word that this
/// already passed. The one, shared place Sign's and PRE's own ingress and
/// coordinator call sites all route through; the returned token is handed
/// to `orbis-node`'s own `resolve_request_auth` as that function's
/// highest-priority, already-resolved `zk_ticket` branch, while
/// `require_ticket_and_acp` tells the caller whether it additionally needs to
/// resolve and verify a second identity before treating the request as
/// authorized — see `TicketAuthResolution`'s own doc comment.
///
/// `ring_id` is supplied by the caller rather than resolved here, since
/// Sign and PRE each already read it through their own, differently-shaped
/// bulletin helper for reasons unrelated to ticket auth — duplicating that
/// lookup here would just be a second, divergent copy of it.
pub async fn verify_ticket_evidence<E: ZkTicketEndpoint>(
    bulletin: &(dyn Bulletin + Send + Sync),
    verifier: &dyn ZkGrantVerifier,
    target_object_id: &str,
    ring_id: &str,
    fields: &E::Fields,
    evidence: &ZkTicketEvidence,
    restrictions: E::Restrictions,
    current_time: u64,
) -> Result<TicketAuthResolution<E::Claims>, String> {
    let registered_record = bulletin
        .zk_ticket_auth(target_object_id.to_string())
        .await
        .map_err(|e| format!("failed to read zk_ticket_auth for '{target_object_id}': {e}"))?
        .ok_or_else(|| format!("no zk_ticket_auth configured for '{target_object_id}'"))?;
    let registered = zk_ticket_auth_from_record(registered_record).map_err(|e| e.to_string())?;
    let network_id = bulletin.chain_id();
    let ctx = TicketVerificationContext {
        network_id: &network_id,
        ring_id,
        account_scope: target_object_id.as_bytes(),
        registered: &registered,
    };
    let (token, _statement) = crate::verify_ticket_auth::<E>(
        fields,
        restrictions,
        evidence,
        &ctx,
        verifier,
        current_time,
    )
    .map_err(|e| e.to_string())?;
    Ok(TicketAuthResolution {
        token,
        require_ticket_and_acp: registered.require_ticket_and_acp,
    })
}

/// Whether `target_object_id` has a registered `ZkTicketAuth` whose
/// `require_ticket_and_acp` is set. `require_ticket_and_acp` is meant to make a ticket
/// mandatory for *every* redemption against the target, not just an
/// extra check layered onto redemptions that happen to already carry
/// one -- so every call site that runs the ordinary (no-ticket) ACP
/// check must call this first and reject outright if it returns `true`,
/// exactly mirroring how [`verify_ticket_evidence`] independently
/// re-reads this same record on the ticket branch. `Ok(false)` covers
/// both "nothing registered for this target" and "something registered,
/// but `require_ticket_and_acp` was left at its default `false`" -- callers never
/// need to tell those two apart.
pub async fn target_requires_ticket(
    bulletin: &(dyn Bulletin + Send + Sync),
    target_object_id: &str,
) -> Result<bool, String> {
    let Some(record) = bulletin
        .zk_ticket_auth(target_object_id.to_string())
        .await
        .map_err(|e| format!("failed to read zk_ticket_auth for '{target_object_id}': {e}"))?
    else {
        return Ok(false);
    };
    Ok(zk_ticket_auth_from_record(record)
        .map_err(|e| e.to_string())?
        .require_ticket_and_acp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bulletin::r#trait::ZkTicketAuthPayload;

    fn sample_record() -> ZkTicketAuthRecord {
        ZkTicketAuthRecord {
            revision: 3,
            payload: ZkTicketAuthPayload {
                owner_secret_commitment: hex::encode([1u8; 32]),
                suite_id: "groth16-bls12-381-v1".to_string(),
                circuit_version: 1,
                verifying_key: hex::encode([2u8; 16]),
                proving_artifacts_digest: Some(hex::encode([3u8; 8])),
                require_ticket_and_acp: false,
            },
        }
    }

    #[test]
    fn converts_a_well_formed_record() {
        let converted = zk_ticket_auth_from_record(sample_record()).unwrap();
        assert_eq!(converted.revision, 3);
        assert_eq!(converted.owner_secret_commitment, vec![1u8; 32]);
        assert_eq!(converted.verifier.suite_id, ZkSuiteId::Groth16Bls12381V1);
        assert_eq!(converted.verifier.circuit_version, 1);
        assert_eq!(converted.verifier.verifying_key, vec![2u8; 16]);
        assert_eq!(
            converted.verifier.proving_artifacts_digest,
            Some(vec![3u8; 8])
        );
        assert!(!converted.require_ticket_and_acp);
    }

    #[test]
    fn converts_a_record_with_require_ticket_and_acp_true() {
        let mut record = sample_record();
        record.payload.require_ticket_and_acp = true;
        let converted = zk_ticket_auth_from_record(record).unwrap();
        assert!(converted.require_ticket_and_acp);
    }

    #[test]
    fn converts_a_record_with_no_proving_artifacts_digest() {
        let mut record = sample_record();
        record.payload.proving_artifacts_digest = None;
        let converted = zk_ticket_auth_from_record(record).unwrap();
        assert_eq!(converted.verifier.proving_artifacts_digest, None);
    }

    #[test]
    fn rejects_an_unsupported_suite_id() {
        let mut record = sample_record();
        record.payload.suite_id = "not-a-real-suite".to_string();
        assert!(matches!(
            zk_ticket_auth_from_record(record),
            Err(ZkTicketAuthRecordError::UnsupportedSuite(_))
        ));
    }

    #[test]
    fn rejects_invalid_hex() {
        let mut record = sample_record();
        record.payload.owner_secret_commitment = "not hex".to_string();
        assert!(matches!(
            zk_ticket_auth_from_record(record),
            Err(ZkTicketAuthRecordError::InvalidHex(_))
        ));
    }
}
