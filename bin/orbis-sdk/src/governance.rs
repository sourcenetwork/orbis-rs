//! Ring self-governance: the local approval-manifest format, and
//! collecting a threshold signature for an already-approved administrative
//! ring update and submitting it on-chain.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Digest as _;

use proto::v0::governance::governance_service_client::GovernanceServiceClient;
use proto::v0::governance::StartRingUpdateRequest;

use crate::client::OrbisClient;
use crate::error::{Result, SdkError};

pub const GOVERNANCE_MANIFEST_SCHEMA_VERSION: u32 = 1;

const GOVERNANCE_PROPOSAL_ID_DOMAIN: &[u8] = b"orbis/governance-proposal/v1";

/// A single operator's local approval for one ring-governance proposal --
/// the same shape `orbis-node`'s own `governance::v0::manifest::
/// GovernanceApprovalManifest` reads off disk at `<governance_base_path>/
/// <ring_id>/<proposal_id>.json`. `update` is kept as an untyped [`Value`]
/// rather than a typed `RingUpdate` so this crate stays independent of
/// native's `vera_client` dependency while still being human-readable for
/// an operator reviewing the file before installing it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernanceApprovalManifest {
    pub schema_version: u32,
    pub deployment_id: u64,
    /// Hex-encoded 32-byte deployment root.
    pub deployment_root: String,
    pub ring_id: String,
    pub expected_sequence: u64,
    /// Unix seconds after which the proposal is no longer valid.
    pub expires_at: u64,
    pub update: Value,
}

impl GovernanceApprovalManifest {
    /// Canonical proposal ID: a SHA-256 over the manifest's defining
    /// fields, length-prefixed and domain-separated -- deterministic
    /// regardless of the manifest JSON's own formatting, so two operators
    /// who independently propose the identical change arrive at the
    /// identical ID.
    pub fn proposal_id(&self) -> Result<String> {
        let update_bytes = serde_json::to_vec(&self.update)
            .map_err(|e| SdkError::Encoding(format!("serialize governance update: {e}")))?;
        let deployment_root = hex::decode(&self.deployment_root)
            .map_err(|e| SdkError::Encoding(format!("deployment_root must be hex-encoded: {e}")))?;
        let mut hasher = sha2::Sha256::new();
        hasher.update(GOVERNANCE_PROPOSAL_ID_DOMAIN);
        write_len_prefixed(&mut hasher, &self.deployment_id.to_le_bytes());
        write_len_prefixed(&mut hasher, &deployment_root);
        write_len_prefixed(&mut hasher, self.ring_id.as_bytes());
        write_len_prefixed(&mut hasher, &self.expected_sequence.to_le_bytes());
        write_len_prefixed(&mut hasher, &self.expires_at.to_le_bytes());
        write_len_prefixed(&mut hasher, &update_bytes);
        Ok(hex::encode(hasher.finalize()))
    }
}

fn write_len_prefixed(hasher: &mut sha2::Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

impl OrbisClient {
    /// Collect a threshold signature for an already-approved ring
    /// governance proposal and submit it on-chain, returning the
    /// confirmed transaction hash. `ring_id`/`expected_sequence`/
    /// `expires_at`/`update` come straight from `manifest`; only
    /// `proposal_id` is supplied separately -- the lightweight coordinator
    /// this calls never needs to trust (or even see) a well-formed
    /// manifest to do its job, only the proposal's content, so this is
    /// safe to send to any node, including one that is not itself a ring
    /// member: coordinating isn't approving, and every actual signer
    /// independently checks this content against its own local manifest
    /// before contributing a share. A failed attempt is simply retried by
    /// calling this again.
    pub async fn trigger_ring_update(
        &self,
        proposal_id: impl Into<String>,
        manifest: &GovernanceApprovalManifest,
    ) -> Result<String> {
        let update = serde_json::to_vec(&manifest.update)
            .map_err(|e| SdkError::Encoding(format!("serialize governance update: {e}")))?;
        self.start_ring_update(
            manifest.ring_id.clone(),
            proposal_id,
            manifest.expected_sequence,
            manifest.expires_at,
            update,
        )
        .await
    }

    /// Lower-level than [`Self::trigger_ring_update`]: send exactly these
    /// fields, with no [`GovernanceApprovalManifest`] involved at all.
    pub async fn start_ring_update(
        &self,
        ring_id: impl Into<String>,
        proposal_id: impl Into<String>,
        expected_sequence: u64,
        expires_at: u64,
        update: Vec<u8>,
    ) -> Result<String> {
        let mut client = GovernanceServiceClient::new(self.channel());
        let response = client
            .start_ring_update(StartRingUpdateRequest {
                ring_id: ring_id.into(),
                proposal_id: proposal_id.into(),
                expected_sequence,
                expires_at,
                update,
            })
            .await?
            .into_inner();
        Ok(response.tx_hash)
    }
}
