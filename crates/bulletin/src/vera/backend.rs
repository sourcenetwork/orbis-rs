//! Bulletin operations over the durable native worker and certified reads.

use super::*;
use crate::{
    error::{BulletinError, Result},
    r#trait::{
        Bulletin, BulletinGovernanceUpdateSubmission, BulletinKind, BulletinWriteKind,
        RingCancellationPayload, RingFinalizationPayload, ZkTicketAuthPayload, ZkTicketAuthRecord,
    },
};
use async_trait::async_trait;
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;
use vera_client::{create_scoped_bearer_token, DelegationScope, ExecutionReceipt};

#[cfg(test)]
#[path = "backend_tests.rs"]
mod tests;

pub struct VeraBulletin {
    reader: SdkVeraClient,
    trusted: vera_client::service_finality::ServiceFinality,
    writer: Mutex<VeraClient>,
    namespace: String,
    minimum: AtomicU64,
    maximum_age: u64,
    timeout: Duration,
}

fn error(cause: impl std::fmt::Display) -> BulletinError {
    BulletinError::NativeError(cause.to_string())
}
fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(error)
}

fn native_zk_ticket_auth_payload(
    payload: &ZkTicketAuthPayload,
) -> vera_client::zk_ticket_auth::ZkTicketAuthPayload {
    vera_client::zk_ticket_auth::ZkTicketAuthPayload {
        owner_secret_commitment: payload.owner_secret_commitment.clone(),
        suite_id: payload.suite_id.clone(),
        circuit_version: payload.circuit_version as u64,
        verifying_key: payload.verifying_key.clone(),
        proving_artifacts_digest: payload.proving_artifacts_digest.clone(),
        require_ticket_and_acp: payload.require_ticket_and_acp,
    }
}

fn bulletin_zk_ticket_auth_payload(
    payload: vera_client::zk_ticket_auth::ZkTicketAuthPayload,
) -> ZkTicketAuthPayload {
    ZkTicketAuthPayload {
        owner_secret_commitment: payload.owner_secret_commitment,
        suite_id: payload.suite_id,
        circuit_version: payload.circuit_version as u32,
        verifying_key: payload.verifying_key,
        proving_artifacts_digest: payload.proving_artifacts_digest,
        require_ticket_and_acp: payload.require_ticket_and_acp,
    }
}

fn prepare_finalization(
    writer: &mut VeraClient,
    ring: &RingRecord,
    requested: RingPublicKeys,
    expires_at: u64,
) -> Result<bool> {
    requested
        .validate(ring.config.requires_pet)
        .map_err(error)?;
    match &ring.state {
        RingState::Active { keys } if keys == &requested => return Ok(false),
        RingState::Pending {
            keys,
            confirmations,
        } if keys.as_ref() == Some(&requested) && confirmations.contains(&writer.node_key()) => {
            return Ok(false);
        }
        _ => {}
    }
    writer
        .prepare_ring_participant_request(
            ring.id.clone(),
            RingParticipantCommand::Confirm(requested),
            expires_at,
        )
        .map_err(error)?;
    Ok(true)
}

fn unauthorized_report_session_key(
    deployment: &str,
    ring_id: &str,
    origin_protocol: &str,
    accused_node_key: &str,
    session_id: &str,
) -> Result<Vec<u8>> {
    if ring_id.len() != 64
        || !ring_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(error("invalid native ring identifier"));
    }
    let mut bytes = Vec::new();
    for field in [
        "orbis-mpc-fault-report-session",
        deployment,
        ring_id,
        orbis_reporting::UNAUTHORIZED_REQUEST_REPORT_TYPE,
        origin_protocol,
        accused_node_key,
        session_id,
    ] {
        orbis_reporting::codec::write_string(&mut bytes, field);
    }
    // Native report-session v1 includes the optional DKG attempt after the strings.
    orbis_reporting::codec::write_bytes(&mut bytes, &[]);
    use sha2::{Digest, Sha256};
    let session = hex::encode(Sha256::digest(bytes));
    Ok(format!("orbis/reports/v1/{ring_id}/session/{session}").into_bytes())
}

fn report_session_is_current(value: Option<&[u8]>, timestamp: u64) -> Result<bool> {
    let Some(value) = value else { return Ok(false) };
    if value.len() != 72
        || !value[8..]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Err(error("invalid native report retention record"));
    }
    let expires = u64::from_be_bytes(value[..8].try_into().map_err(error)?);
    Ok(expires >= timestamp)
}

impl VeraBulletin {
    /// Readers remain available while one durable writer waits for finality.
    pub async fn connect(
        writer: VeraClient,
        reader: SdkVeraClient,
        maximum_age: u64,
        timeout: Duration,
    ) -> Result<Self> {
        if maximum_age == 0 || timeout.is_zero() {
            return Err(error("invalid freshness bound or request timeout"));
        }
        common::blockchain::vera::verify_deployment_root(
            &reader,
            &writer.trusted,
            writer.deployment_root,
        )
        .await
        .map_err(error)?;
        Ok(Self {
            namespace: writer.deployment_label(),
            trusted: writer.trusted.clone(),
            reader,
            writer: Mutex::new(writer),
            minimum: AtomicU64::new(1),
            maximum_age,
            timeout,
        })
    }

    fn observe(&self, requested_minimum: u64, height: u64, timestamp: u64) -> Result<()> {
        let now = now()?;
        if timestamp > now.saturating_add(15) || now.saturating_sub(timestamp) > self.maximum_age {
            return Err(error("bulletin evidence is stale or from the future"));
        }
        if height < requested_minimum {
            return Err(error("bulletin revision regressed"));
        }
        self.minimum.fetch_max(height, Ordering::AcqRel);
        Ok(())
    }

    async fn ring(&self, id: &str) -> Result<RingRecord> {
        let requested_minimum = self.minimum.load(Ordering::Acquire);
        let response = self
            .reader
            .read_threshold_ring_with_trust(id, requested_minimum, &self.trusted)
            .await
            .map_err(error)?;
        self.observe(requested_minimum, response.revision, response.timestamp)?;
        response
            .record
            .ok_or_else(|| BulletinError::NotFound { id: id.into() })
    }

    async fn object(
        &self,
        kind: ObjectKind,
        id: &str,
    ) -> Result<Option<vera_client::threshold_objects::ObjectRecord>> {
        let requested_minimum = self.minimum.load(Ordering::Acquire);
        let response = self
            .reader
            .read_threshold_object_with_trust(kind, id, requested_minimum, &self.trusted)
            .await
            .map_err(error)?;
        self.observe(requested_minimum, response.revision, response.timestamp)?;
        Ok(response.record)
    }

    async fn zk_ticket_auth_record(
        &self,
        object_id: &str,
    ) -> Result<vera_client::zk_ticket_auth::ZkTicketAuthRead> {
        let requested_minimum = self.minimum.load(Ordering::Acquire);
        let response = self
            .reader
            .read_zk_ticket_auth_with_trust(object_id, requested_minimum, &self.trusted)
            .await
            .map_err(error)?;
        self.observe(requested_minimum, response.revision, response.timestamp)?;
        Ok(response)
    }

    async fn completion(
        &self,
        writer: &VeraClient,
    ) -> Result<Option<vera_client::ReceiptResponse>> {
        let Some(id) = writer.pending_id().map_err(error)? else {
            return Ok(None);
        };
        let mut sent = false;
        loop {
            if let Some(proof) = self
                .reader
                .read_receipt(id, &self.trusted)
                .await
                .map_err(error)?
            {
                return Ok(Some(proof));
            }
            if !sent {
                // A transport error can follow acceptance; only certified execution clears the journal.
                sent = writer.submit_pending().await.is_ok();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Advance the reserved sequence only after certifying its execution.
    async fn settle(&self, writer: &mut VeraClient) -> Result<Option<ExecutionReceipt>> {
        self.completion(writer)
            .await?
            .map(|proof| {
                let receipt = writer
                    .worker
                    .acknowledge(&proof, &self.trusted)
                    .map_err(error)?;
                self.minimum
                    .fetch_max(proof.revision.height, Ordering::AcqRel);
                Ok(receipt)
            })
            .transpose()
    }

    /// Keep the exact request until the next distinct write, so a lost reply can be recovered.
    async fn finish_retained(&self, writer: &VeraClient) -> Result<()> {
        let id = writer
            .pending_id()
            .map_err(error)?
            .ok_or_else(|| error("native bulletin command is missing"))?;
        let proof = self
            .completion(writer)
            .await?
            .ok_or_else(|| error("native bulletin completion is missing"))?;
        let success = proof
            .verify_with_finality(id, &self.trusted)
            .map_err(error)?
            .success();
        self.minimum
            .fetch_max(proof.revision.height, Ordering::AcqRel);
        if success {
            Ok(())
        } else {
            Err(error("native bulletin command was rejected"))
        }
    }

    async fn finish(&self, writer: &mut VeraClient) -> Result<()> {
        match self.settle(writer).await? {
            Some(receipt) if receipt.success() => Ok(()),
            _ => Err(error("native bulletin command was rejected")),
        }
    }

    async fn cancel_pending_ring(
        &self,
        writer: &mut VeraClient,
        id: String,
        expiry: u64,
    ) -> Result<String> {
        use alloy_sol_types::SolCall as _;
        use vera_client::rings::SignedRingParticipantRequest;
        use vera_modules::vera::abi::IVera::applyRingParticipantRequestCall;

        if let Some(call) = writer.pending_call().map_err(error)? {
            if call.starts_with(&applyRingParticipantRequestCall::SELECTOR) {
                let call = applyRingParticipantRequestCall::abi_decode(&call).map_err(error)?;
                let signed: SignedRingParticipantRequest =
                    serde_json::from_slice(&call.request).map_err(error)?;
                if signed.request.ring_id == id
                    && matches!(signed.request.command, RingParticipantCommand::Cancel)
                {
                    self.finish(writer).await?;
                    return Ok(id);
                }
            }
        }
        self.settle(writer).await?;
        let ring = self.ring(&id).await?;
        if !matches!(ring.state, RingState::Cancelled { .. }) {
            writer
                .prepare_ring_participant_request(
                    id.clone(),
                    RingParticipantCommand::Cancel,
                    expiry,
                )
                .map_err(error)?;
            self.finish(writer).await?;
        }
        Ok(id)
    }

    async fn post_inner(&self, kind: BulletinWriteKind, payload: &[u8]) -> Result<String> {
        if payload.len() > 512 << 10 {
            return Err(error("bulletin request exceeds byte limit"));
        }
        let mut writer = self.writer.lock().await;
        if kind != BulletinWriteKind::CancelPendingRing {
            self.settle(&mut writer).await?;
        }
        let expiry = now()?
            .checked_add(120)
            .ok_or_else(|| error("request expiry overflow"))?;
        let id = match kind {
            BulletinWriteKind::Finalize => {
                let request: RingFinalizationPayload =
                    serde_json::from_slice(payload).map_err(error)?;
                let ring = self.ring(&request.ring_id).await?;
                let keys = RingPublicKeys {
                    public_key: request.ring_pk,
                    pet_public_key: request.pet_pk,
                };
                if !prepare_finalization(&mut writer, &ring, keys, expiry)? {
                    return Ok(request.ring_id);
                }
                request.ring_id
            }
            BulletinWriteKind::CancelPendingRing => {
                let request: RingCancellationPayload =
                    serde_json::from_slice(payload).map_err(error)?;
                return self
                    .cancel_pending_ring(&mut writer, request.ring_id, expiry)
                    .await;
            }
            BulletinWriteKind::NodeInfo => {
                let mut info: NodeInfo = serde_json::from_slice(payload).map_err(error)?;
                info.whitelisted_policy_ids.sort();
                info.whitelisted_ring_ids.sort();
                let id = writer.node_key();
                let requested_minimum = self.minimum.load(Ordering::Acquire);
                let current = self
                    .reader
                    .read_threshold_node_with_trust(&id, requested_minimum, &self.trusted)
                    .await
                    .map_err(error)?;
                self.observe(requested_minimum, current.revision, current.timestamp)?;
                if let Some(record) = current.record {
                    if record.info.peer_id == info.peer_id
                        && record.info.controller_key == info.controller_key
                        && record.info.allowed_policy_ids == info.whitelisted_policy_ids
                        && record.info.allowed_ring_ids == info.whitelisted_ring_ids
                    {
                        return Ok(id);
                    }
                    return Err(error("node info already exists with different settings"));
                }
                writer
                    .prepare_node_registration(info, expiry)
                    .map_err(error)?;
                id
            }
            BulletinWriteKind::Document | BulletinWriteKind::KeyDerivation => {
                let object = if kind == BulletinWriteKind::Document {
                    ThresholdObject::Document(serde_json::from_slice(payload).map_err(error)?)
                } else {
                    ThresholdObject::KeyDerivation(serde_json::from_slice(payload).map_err(error)?)
                };
                object.validate().map_err(error)?;
                let id = object.id().map_err(error)?;
                if self.object(object.kind(), &id).await?.is_some() {
                    return Ok(id);
                }
                let token = create_scoped_bearer_token(
                    &writer.authority,
                    writer.worker.did(),
                    writer.worker.deployment_id(),
                    now()?,
                    expiry,
                    DelegationScope::StoreThresholdObject,
                )
                .map_err(error)?;
                writer
                    .prepare_call(encode_threshold_object(&object, &token).map_err(error)?)
                    .map_err(error)?;
                id
            }
        };
        self.finish(&mut writer).await?;
        Ok(id)
    }
}

#[async_trait]
impl Bulletin for VeraBulletin {
    async fn post(&self, kind: BulletinWriteKind, payload: Vec<u8>) -> Result<String> {
        tokio::time::timeout(self.timeout, self.post_inner(kind, &payload))
            .await
            .map_err(|_| {
                error("native bulletin deadline exceeded; any pending submission remains durable")
            })?
    }

    async fn update(&self, id: String, signature_scheme: String, signature: Vec<u8>) -> Result<()> {
        tokio::time::timeout(self.timeout, async {
            let mut writer = self.writer.lock().await;
            let scheme = serde_json::from_value(serde_json::Value::String(signature_scheme))
                .map_err(error)?;
            let signature_hex = hex::encode(&signature);
            if let Some(call) = writer.pending_call().map_err(error)? {
                if let Some(previous) =
                    vera_client::rings::decode_ring_reshare(&call).map_err(error)?
                {
                    if previous.ring_id == id
                        && previous.scheme == scheme
                        && previous.signature == signature_hex
                    {
                        return self.finish_retained(&writer).await;
                    }
                }
            }
            self.settle(&mut writer).await?;
            let record = self.ring(&id).await?;
            writer
                .prepare_ring_reshare(&record, scheme, &signature)
                .map_err(error)?;
            self.finish_retained(&writer).await
        })
        .await
        .map_err(|_| {
            error("native reshare deadline exceeded; any pending submission remains durable")
        })?
    }

    async fn apply_governance_update(
        &self,
        submission: BulletinGovernanceUpdateSubmission,
    ) -> Result<String> {
        tokio::time::timeout(self.timeout, async {
            let mut writer = self.writer.lock().await;
            let scheme = serde_json::from_value(serde_json::Value::String(
                submission.signature_scheme,
            ))
            .map_err(error)?;
            let signature_hex = hex::encode(&submission.signature);
            if let Some(call) = writer.pending_call().map_err(error)? {
                if let Some(previous) =
                    vera_client::rings::decode_ring_governance_update(&call).map_err(error)?
                {
                    if previous.ring_id == submission.ring_id
                        && previous.expected_sequence == submission.expected_sequence
                        && previous.expires_at == submission.expires_at
                        && previous.scheme == scheme
                        && previous.signature == signature_hex
                        && serde_json::to_vec(&previous.update).map_err(error)? == submission.update
                    {
                        let tx_id = writer
                            .pending_id()
                            .map_err(error)?
                            .ok_or_else(|| error("native bulletin command is missing"))?;
                        self.finish_retained(&writer).await?;
                        return Ok(hex::encode(tx_id.0));
                    }
                }
            }
            self.settle(&mut writer).await?;
            let record = self.ring(&submission.ring_id).await?;
            let update: RingUpdate =
                serde_json::from_slice(&submission.update).map_err(error)?;
            let tx_id = writer
                .prepare_ring_governance_update(
                    &record,
                    update,
                    submission.expires_at,
                    scheme,
                    &submission.signature,
                )
                .map_err(error)?;
            self.finish_retained(&writer).await?;
            Ok(hex::encode(tx_id.0))
        })
        .await
        .map_err(|_| {
            error(
                "native governance update deadline exceeded; any pending submission remains durable",
            )
        })?
    }

    async fn submit_report(&self, report: BulletinReportSubmission) -> Result<()> {
        tokio::time::timeout(self.timeout, async {
            if report.chain_id != self.namespace {
                return Err(error("report deployment mismatch"));
            }
            let call = encode_ring_report(&native_report(report)).map_err(error)?;
            let mut writer = self.writer.lock().await;
            if writer.pending_call().map_err(error)?.as_ref() == Some(&call) {
                return self.finish_retained(&writer).await;
            }
            self.settle(&mut writer).await?;
            writer.prepare_call(call).map_err(error)?;
            self.finish_retained(&writer).await
        })
        .await
        .map_err(|_| {
            error("native report deadline exceeded; any pending submission remains durable")
        })?
    }

    async fn accepted_report_session(
        &self,
        ring_id: &str,
        report_type: &str,
        origin_protocol: &str,
        accused_node_key: &str,
        session_id: &str,
    ) -> Result<bool> {
        // DKG evidence includes an attempt identifier, which this interface does
        // not carry. The relay pre-check only uses unauthorized-request reports.
        if report_type != orbis_reporting::UNAUTHORIZED_REQUEST_REPORT_TYPE {
            return Err(error(
                "native session pre-check supports unauthorized-request reports only",
            ));
        }
        let key = unauthorized_report_session_key(
            &self.namespace,
            ring_id,
            origin_protocol,
            accused_node_key,
            session_id,
        )?;
        tokio::time::timeout(self.timeout, async {
            let requested_minimum = self.minimum.load(Ordering::Acquire);
            let response = self
                .reader
                .read_current_record_with_trust(
                    vera_client::ModuleId::Vera,
                    &key,
                    requested_minimum,
                    &self.trusted,
                    vera_client::RECORD_PROOF_BYTES,
                )
                .await
                .map_err(error)?;
            self.observe(
                requested_minimum,
                response.revision.height,
                response.revision.timestamp,
            )?;
            report_session_is_current(
                response.record.value.as_deref().map(|value| value.as_ref()),
                now()?.max(response.revision.timestamp),
            )
        })
        .await
        .map_err(|_| error("native report session read deadline exceeded"))?
    }

    async fn set_zk_ticket_auth(
        &self,
        object_id: String,
        payload: ZkTicketAuthPayload,
        expected_revision: u64,
    ) -> Result<u64> {
        tokio::time::timeout(self.timeout, async {
            let next_revision = expected_revision
                .checked_add(1)
                .ok_or_else(|| error("zk ticket auth revision overflow"))?;
            let native_payload = native_zk_ticket_auth_payload(&payload);
            let current = self.zk_ticket_auth_record(&object_id).await?;
            if let Some(record) = &current.record {
                if record.revision == next_revision && record.payload == native_payload {
                    return Ok(next_revision);
                }
            }
            let request = vera_client::zk_ticket_auth::SetZkTicketAuthRequest {
                object_id: object_id.clone(),
                expected_revision,
                payload: native_payload,
            };
            let mut writer = self.writer.lock().await;
            self.settle(&mut writer).await?;
            let expiry = now()?
                .checked_add(120)
                .ok_or_else(|| error("request expiry overflow"))?;
            let token = create_scoped_bearer_token(
                &writer.authority,
                writer.worker.did(),
                writer.worker.deployment_id(),
                now()?,
                expiry,
                DelegationScope::SetZkTicketAuth,
            )
            .map_err(error)?;
            writer
                .prepare_call(
                    vera_client::zk_ticket_auth::encode_set_zk_ticket_auth(&request, &token)
                        .map_err(error)?,
                )
                .map_err(error)?;
            self.finish(&mut writer).await?;
            Ok(next_revision)
        })
        .await
        .map_err(|_| {
            error("native zk ticket auth deadline exceeded; any pending submission remains durable")
        })?
    }

    async fn retire_zk_ticket_auth(&self, object_id: String, expected_revision: u64) -> Result<()> {
        tokio::time::timeout(self.timeout, async {
            let current = self.zk_ticket_auth_record(&object_id).await?;
            if current.record.is_none() {
                return Ok(());
            }
            let request = vera_client::zk_ticket_auth::RetireZkTicketAuthRequest {
                object_id: object_id.clone(),
                expected_revision,
            };
            let mut writer = self.writer.lock().await;
            self.settle(&mut writer).await?;
            let expiry = now()?
                .checked_add(120)
                .ok_or_else(|| error("request expiry overflow"))?;
            let token = create_scoped_bearer_token(
                &writer.authority,
                writer.worker.did(),
                writer.worker.deployment_id(),
                now()?,
                expiry,
                DelegationScope::RetireZkTicketAuth,
            )
            .map_err(error)?;
            writer
                .prepare_call(
                    vera_client::zk_ticket_auth::encode_retire_zk_ticket_auth(&request, &token)
                        .map_err(error)?,
                )
                .map_err(error)?;
            self.finish(&mut writer).await
        })
        .await
        .map_err(|_| {
            error(
                "native zk ticket auth retire deadline exceeded; any pending submission remains durable",
            )
        })?
    }

    async fn zk_ticket_auth(&self, object_id: String) -> Result<Option<ZkTicketAuthRecord>> {
        tokio::time::timeout(self.timeout, async {
            let current = self.zk_ticket_auth_record(&object_id).await?;
            Ok(current.record.map(|record| ZkTicketAuthRecord {
                revision: record.revision,
                payload: bulletin_zk_ticket_auth_payload(record.payload),
            }))
        })
        .await
        .map_err(|_| error("native zk ticket auth read deadline exceeded"))?
    }

    async fn read(&self, id: String, kind: BulletinKind) -> Result<BulletinPost> {
        tokio::time::timeout(self.timeout, async {
            match kind {
                BulletinKind::Ring => ring_post(self.ring(&id).await?),
                BulletinKind::Document | BulletinKind::KeyDerivation => {
                    let kind = if kind == BulletinKind::Document {
                        ObjectKind::Document
                    } else {
                        ObjectKind::KeyDerivation
                    };
                    object_post(
                        self.object(kind, &id)
                            .await?
                            .ok_or(BulletinError::NotFound { id })?,
                    )
                }
                BulletinKind::NodeInfo => {
                    let requested_minimum = self.minimum.load(Ordering::Acquire);
                    let current = self
                        .reader
                        .read_threshold_node_with_trust(&id, requested_minimum, &self.trusted)
                        .await
                        .map_err(error)?;
                    self.observe(requested_minimum, current.revision, current.timestamp)?;
                    let record = current
                        .record
                        .ok_or_else(|| BulletinError::NotFound { id: id.clone() })?;
                    let info = NodeInfo {
                        peer_id: record.info.peer_id,
                        controller_key: record.info.controller_key,
                        whitelisted_policy_ids: record.info.allowed_policy_ids,
                        whitelisted_ring_ids: record.info.allowed_ring_ids,
                    };
                    Ok(BulletinPost {
                        id,
                        payload: info.try_into()?,
                    })
                }
            }
        })
        .await
        .map_err(|_| error("native read deadline exceeded"))?
    }

    async fn ring_finalization_status(&self, id: String) -> Result<RingFinalizationStatus> {
        tokio::time::timeout(self.timeout, async { ring_status(&self.ring(&id).await?) })
            .await
            .map_err(|_| error("native ring status deadline exceeded"))?
    }

    fn chain_id(&self) -> String {
        self.namespace.clone()
    }
    fn ring_reshare_finalize_sign_bytes(
        &self,
        chain_id: &str,
        ring_id: &str,
        ring_pk: &str,
        current_ring_sha256: Vec<u8>,
        finalized_ring_sha256: Vec<u8>,
        sequence: u64,
    ) -> Result<Vec<u8>> {
        if chain_id != self.namespace {
            return Err(error("reshare deployment mismatch"));
        }
        common::blockchain::orbis::ring_reshare_finalize_sign_bytes(
            chain_id,
            ring_id,
            ring_pk,
            current_ring_sha256,
            finalized_ring_sha256,
            sequence,
        )
        .map_err(error)
    }

    fn ring_governance_update_sign_bytes(
        &self,
        chain_id: &str,
        ring_id: &str,
        ring_pk: &str,
        update: &[u8],
        expected_sequence: u64,
        expires_at: u64,
    ) -> Result<Vec<u8>> {
        if chain_id != self.namespace {
            return Err(error("governance update deployment mismatch"));
        }
        Ok(
            common::blockchain::orbis::ring_governance_update_sign_bytes(
                chain_id,
                ring_id,
                ring_pk,
                update,
                expected_sequence,
                expires_at,
            ),
        )
    }
}
