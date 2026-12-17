//! Deployment-trust bootstrap for a Vera (Commonware / vera.rs) reader.

use vera_client::{service_finality::ServiceFinality, ClientError, VeraClient};
use vera_domain::ConsensusPublicKey;

#[derive(Debug, thiserror::Error)]
pub enum DeploymentTrustError {
    #[error(transparent)]
    Schedule(#[from] vera_client::service_finality::ServiceTrustError),
    #[error("failed to read the deployment revision: {0}")]
    ReadDeployment(#[source] ClientError),
    #[error("consensus proof does not bind the configured deployment")]
    Mismatch,
}

/// Load the operator schedule before opening either service. A configured
/// schedule must belong to the same deployment as the caller's trust root.
pub fn service_finality(
    key: ConsensusPublicKey,
    root: [u8; 32],
) -> Result<ServiceFinality, DeploymentTrustError> {
    let Some(dir) = std::env::var_os("VERA_FINALITY_DIR") else {
        return Ok(ServiceFinality::historical(key));
    };
    let policy = ServiceFinality::load(std::path::Path::new(&dir))?;
    policy.check(&key, Some(vera_domain::BlockId(root.into())))?;
    Ok(policy)
}

/// Verify that `reader`'s finalized revision 1 binds the configured
/// deployment root, establishing trust before serving any request. Call
/// once, right after constructing the reader client.
pub async fn verify_deployment_root(
    reader: &VeraClient,
    trusted: &(impl vera_domain::FinalityTrust + Sync),
    root: [u8; 32],
) -> Result<(), DeploymentTrustError> {
    let first = reader
        .read_finalized_revision_with_trust(1, trusted)
        .await
        .map_err(DeploymentTrustError::ReadDeployment)?;
    if first
        .parent_hash
        .strip_prefix("0x")
        .unwrap_or(&first.parent_hash)
        != hex::encode(root)
    {
        return Err(DeploymentTrustError::Mismatch);
    }
    Ok(())
}
