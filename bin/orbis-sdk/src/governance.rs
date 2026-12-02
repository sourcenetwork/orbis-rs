//! Ring self-governance: collecting a threshold signature for an
//! already-approved administrative ring update and submitting it on-chain.

use proto::v0::governance::governance_service_client::GovernanceServiceClient;
use proto::v0::governance::StartRingUpdateRequest;

use crate::client::OrbisClient;
use crate::error::Result;

impl OrbisClient {
    /// Collects a threshold signature for an already-approved ring
    /// governance proposal and submits it on-chain, returning the
    /// confirmed transaction hash. `update`/`expected_sequence`/
    /// `expires_at` are the proposal's full content -- the caller's own
    /// copy of the same manifest every real signer holds -- which is why
    /// this is safe to send to any node, including one that is not itself
    /// a ring member: coordinating isn't approving, and every actual
    /// signer independently checks this content against its own local
    /// manifest before contributing a share. A failed attempt is simply
    /// retried by calling this again.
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
