//! Bulletin operations: namespace/collaborator administration and posting/reading
//! bulletin entries (documents, rings, key derivations).
//!
//! Thin wrappers over `orbis-sdk`: this module's job is CLI output
//! (`println!`) and cli-tool's own devnet convenience of defaulting to a
//! well-known test signing key where the original CLI surface never asked
//! for one — `orbis-sdk` itself makes no such assumption and always
//! requires the key as an explicit argument.

use anyhow::Result;
use common::blockchain::{ChainConfig, TEST_ACCOUNT_HEX_KEY};
use orbis_sdk::{BulletinKind, BulletinWriteKind, ZkTicketAuthPayload};

pub async fn register_bulletin_namespace(
    namespace: String,
    config: ChainConfig,
    signing_key_hex: &str,
) -> Result<()> {
    let newly_registered =
        orbis_sdk::register_bulletin_namespace(namespace.clone(), config, signing_key_hex).await?;
    if newly_registered {
        println!("Registered bulletin namespace: {namespace}");
    } else {
        println!("Bulletin namespace already exists: {namespace}");
    }
    Ok(())
}

pub async fn add_bulletin_collaborator(
    namespace: String,
    collaborator_address: String,
    config: ChainConfig,
    signing_key_hex: &str,
) -> Result<()> {
    let newly_added = orbis_sdk::add_bulletin_collaborator(
        namespace.clone(),
        collaborator_address.clone(),
        config,
        signing_key_hex,
    )
    .await?;
    if newly_added {
        println!("Added collaborator {collaborator_address} to namespace {namespace}");
    } else {
        println!("Collaborator {collaborator_address} already on namespace {namespace}");
    }
    Ok(())
}

/// Posts an arbitrary bulletin entry, signed by `cli-tool`'s own
/// well-known devnet test account — a convenience for local/CI use, never
/// a real deployment. Unused outside this crate's own tests; see
/// [`create_bulletin_post_with_config`] for the version that takes a
/// `ChainConfig`.
pub async fn create_bulletin_post(kind: BulletinWriteKind, payload: Vec<u8>) -> Result<String> {
    create_bulletin_post_with_config(kind, payload, ChainConfig::local()).await
}

pub async fn create_bulletin_post_with_config(
    kind: BulletinWriteKind,
    payload: Vec<u8>,
    config: ChainConfig,
) -> Result<String> {
    let post_id =
        orbis_sdk::create_bulletin_post(kind, payload, config, TEST_ACCOUNT_HEX_KEY).await?;
    println!("Created bulletin post with ID: {post_id}");
    Ok(post_id)
}

pub async fn read_bulletin_post_with_config(
    id: String,
    kind: BulletinKind,
    config: ChainConfig,
) -> Result<Vec<u8>> {
    orbis_sdk::read_bulletin_post(id, kind, config)
        .await
        .map_err(Into::into)
}

/// List all bulletin posts in a namespace
pub async fn list_bulletin_posts(namespace: String, config: ChainConfig) -> Result<Vec<Vec<u8>>> {
    orbis_sdk::list_bulletin_posts(namespace, config)
        .await
        .map_err(Into::into)
}

/// Post a `KeyDerivation` to the bulletin under `namespace`.
///
/// Returns `(post_id, derived_pk_hex)` where `post_id` is used as the
/// `derivation_id` in sign requests and `derived_pk_hex` is the public key
/// derived from the ring PK and the derivation bytes.
///
/// The caller must ensure the node's public address has been added as a
/// collaborator on the namespace before posting.
pub async fn post_key_derivation(
    ring_id: String,
    derivation: String,
    policy_id: String,
    resource: String,
    permission: String,
    config: ChainConfig,
    signing_key_hex: &str,
) -> Result<(String, String)> {
    let (derivation_id, derived_pk_hex) = orbis_sdk::post_key_derivation(
        ring_id,
        derivation,
        policy_id,
        resource,
        permission,
        config,
        signing_key_hex,
    )
    .await?;
    println!("Posted KeyDerivation: derivation_id={derivation_id} derived_pk={derived_pk_hex}");
    Ok((derivation_id, derived_pk_hex))
}

/// Same as [`post_key_derivation`], but signed by `cli-tool`'s own
/// well-known devnet test account — a convenience for local/CI tooling
/// (`orbis-bench`, integration tests) that doesn't manage its own ring-admin
/// key. Never a real deployment's provisioning path.
// Only called via the `cli-tool` lib target (orbis-bench, orbis-node integration tests);
// unused from the bin target.
#[allow(dead_code)]
pub async fn post_key_derivation_with_config(
    ring_id: String,
    derivation: String,
    policy_id: String,
    resource: String,
    permission: String,
    config: ChainConfig,
) -> Result<(String, String)> {
    post_key_derivation(
        ring_id,
        derivation,
        policy_id,
        resource,
        permission,
        config,
        TEST_ACCOUNT_HEX_KEY,
    )
    .await
}

/// Install or update the ZK ticket-authorization side-record for an
/// existing `KeyDerivation` or `DocumentPayload`. See
/// `docs/zk-ticket-authorization.md`.
// Only called via the `cli-tool` bin target (this CLI's own subcommands);
// unused from the lib target.
#[allow(clippy::too_many_arguments, dead_code)]
pub async fn set_zk_ticket_auth(
    object_id: String,
    expected_revision: u64,
    owner_secret_commitment: String,
    suite_id: String,
    circuit_version: u32,
    verifying_key: String,
    proving_artifacts_digest: Option<String>,
    require_ticket_and_acp: bool,
    config: ChainConfig,
    signing_key_hex: &str,
) -> Result<()> {
    let revision = orbis_sdk::set_zk_ticket_auth(
        object_id,
        ZkTicketAuthPayload {
            owner_secret_commitment,
            suite_id,
            circuit_version,
            verifying_key,
            proving_artifacts_digest,
            require_ticket_and_acp,
        },
        expected_revision,
        config,
        signing_key_hex,
    )
    .await?;
    println!("Set zk_ticket_auth: revision={revision}");
    Ok(())
}

/// Delete the ZK ticket-authorization side-record for an existing
/// `KeyDerivation` or `DocumentPayload`, authorized the same way as
/// [`set_zk_ticket_auth`].
// Only called via the `cli-tool` bin target; unused from the lib target.
#[allow(dead_code)]
pub async fn retire_zk_ticket_auth(
    object_id: String,
    expected_revision: u64,
    config: ChainConfig,
    signing_key_hex: &str,
) -> Result<()> {
    orbis_sdk::retire_zk_ticket_auth(
        object_id.clone(),
        expected_revision,
        config,
        signing_key_hex,
    )
    .await?;
    println!("Retired zk_ticket_auth for object_id={object_id}");
    Ok(())
}

/// Read the ZK ticket-authorization side-record for an object id.
/// Read-only; no signing key needed.
// Only called via the `cli-tool` bin target; unused from the lib target.
#[allow(dead_code)]
pub async fn read_zk_ticket_auth(object_id: String, config: ChainConfig) -> Result<()> {
    match orbis_sdk::read_zk_ticket_auth(object_id.clone(), config).await? {
        Some(record) => println!(
            "zk_ticket_auth for {object_id}: revision={} suite_id={} circuit_version={} owner_secret_commitment={} verifying_key={} proving_artifacts_digest={:?} require_ticket_and_acp={}",
            record.revision,
            record.payload.suite_id,
            record.payload.circuit_version,
            record.payload.owner_secret_commitment,
            record.payload.verifying_key,
            record.payload.proving_artifacts_digest,
            record.payload.require_ticket_and_acp,
        ),
        None => println!("No zk_ticket_auth installed for object_id={object_id}"),
    }
    Ok(())
}
