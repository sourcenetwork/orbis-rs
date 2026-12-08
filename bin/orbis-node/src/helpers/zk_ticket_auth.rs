//! Resolves a target's registered `zk_ticket_auth` side-record
//! (`bulletin::r#trait::ZkTicketAuthRecord` — hex-encoded wire strings,
//! installed via 0.5's `set_zk_ticket_auth`/`cli-tool`'s `SetZkTicketAuth`
//! command) into `orbis-zk-ticket-core`'s typed `ZkTicketAuth`, and
//! independently re-verifies a ticket-authenticated request's evidence
//! against it. Shared by Sign's and PRE's own ticket dispatch, at both
//! the ingress-stage (`sign`/`pre::v0::service::stages`) and
//! coordinator-stage (`sign`/`pre::v0::coordinator::handlers`) call
//! sites — none of this is service-specific, unlike
//! `sign`/`pre::v0::zk_ticket_auth`'s own proto conversions.

use authn::BearerToken;
use bulletin::r#trait::{Bulletin, ZkTicketAuthRecord};
use orbis_zk_ticket_core::{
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

/// Converts the bulletin's hex-string-encoded record into this node's
/// typed representation. Nodes resolve this themselves from registered
/// configuration — never from anything a caller's request supplies; see
/// `orbis_zk_ticket_core`'s own module doc comment.
pub(crate) fn zk_ticket_auth_from_record(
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
        verifier: ZkVerifierConfig {
            suite_id,
            circuit_version: record.payload.circuit_version,
            verifying_key,
            proving_artifacts_digest,
        },
    })
}

/// Independently verifies a ticket-authenticated request's evidence
/// against this node's own bulletin read of the target's registered
/// `ZkTicketAuth` — never trusting a relay's/leader's word that this
/// already passed. The one, shared place Sign's and PRE's own ingress and
/// coordinator call sites all route through; its result is handed to
/// `crate::helpers::auth::resolve_request_auth` as that function's
/// highest-priority, already-resolved `zk_ticket` branch (see that
/// function's own doc comment for why ticket verification happens here,
/// bound on `ZkTicketEndpoint`, rather than inside it).
///
/// `ring_id` is supplied by the caller rather than resolved here, since
/// Sign and PRE each already read it through their own, differently-shaped
/// bulletin helper (`fetch_bulletin_payloads_for_version`/
/// `resolve_document_and_ring_payloads`) for reasons unrelated to ticket
/// auth — duplicating that lookup here would just be a second, divergent
/// copy of it.
pub(crate) async fn verify_ticket_evidence<E: ZkTicketEndpoint>(
    bulletin: &(dyn Bulletin + Send + Sync),
    verifier: &dyn ZkGrantVerifier,
    target_object_id: &str,
    ring_id: &str,
    fields: &E::Fields,
    evidence: &ZkTicketEvidence,
    restrictions: E::Restrictions,
    current_time: u64,
) -> Result<BearerToken<E::Claims>, String> {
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
    let (token, _statement) = orbis_zk_ticket_core::verify_ticket_auth::<E>(
        fields,
        restrictions,
        evidence,
        &ctx,
        verifier,
        current_time,
    )
    .map_err(|e| e.to_string())?;
    Ok(token)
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
