use anyhow::{bail, ensure, Context, Result};
use bulletin::vera::decode_node_signing_key;
use clap::{Parser, Subcommand};
use common::blockchain::vera::{open_vera_worker, VeraConfig};
use local_storage::{r#trait::LocalStorage, redb::RedbStorage};
use serde_json::json;
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use vera_client::{
    nodes::{encode_node_request, sign_node_request, NodeCommand, NodeRequest, SignedNodeRequest},
    rings::encode_ring_command,
    rings::{RingCommand, RingUpdate},
    NativeWorker, VeraClient, VERA_ADDRESS,
};
use vera_domain::NativeTx;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(about = "Native Vera node and ring administration with certified results")]
struct Args {
    /// Deployment trust file — the same shape as the `bulletin` section of
    /// orbis-node's `--services-config`.
    #[arg(long)]
    vera_config: PathBuf,
    /// Private operator directory, separate from running node storage.
    #[arg(long)]
    directory: Option<PathBuf>,
    /// Password file for the encrypted worker store.
    #[arg(long, env = "ORBIS_PASSWORD_FILE")]
    password_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Open or create a worker and print its delegation identity and pending request.
    Worker,
    /// Derive a new ring's identity from its create request.
    RingId { request: PathBuf },
    /// Read a ring from certified current state.
    Ring {
        ring_id: String,
        #[arg(long, default_value_t = 1)]
        minimum_revision: u64,
    },
    /// Read a participant's route, controller and admission settings from certified state.
    Node {
        node_key: String,
        #[arg(long, default_value_t = 1)]
        minimum_revision: u64,
    },
    /// Sign an exact node command locally; write the returned authorization to a file.
    SignNode {
        command: PathBuf,
        #[arg(long)]
        node_key: String,
        #[arg(long)]
        sequence: u64,
        #[arg(long)]
        expires_at: u64,
        #[arg(long)]
        key_file: PathBuf,
    },
    /// Journal a signed node/controller command without submitting it.
    PrepareNode { request: PathBuf },
    /// Journal an exact Create, Update or Cancel request without submitting it.
    PrepareRing {
        request: PathBuf,
        #[arg(long)]
        token_file: PathBuf,
    },
    /// Recover the pending result or submit its exact bytes; retain it until acknowledged.
    Submit,
    /// Release a completed request after recording its result.
    Acknowledge { submission_id: String },
    /// Read certified ring state and print a governance proposal manifest
    /// (and its canonical proposal ID) authorizing one administrative
    /// update, once the ring governs itself. `update` is a JSON file in
    /// `RingUpdate`'s own shape, e.g. `{"SetPssInterval":90000}`.
    GovernancePropose {
        ring_id: String,
        #[arg(long)]
        update: PathBuf,
        /// Unix seconds after which the proposal is no longer valid.
        #[arg(long)]
        expires_at: u64,
        #[arg(long, default_value_t = 1)]
        minimum_revision: u64,
    },
    /// Atomically install a governance proposal manifest so this node can
    /// contribute a signature share toward it. Recomputes the manifest's
    /// canonical proposal ID rather than trusting a caller-supplied one --
    /// the installed filename always matches its own content.
    GovernanceApprove {
        manifest: PathBuf,
        /// `<runtime-base-path>/governance` on the node that will sign --
        /// the same path orbis-node resolves `--runtime-base-path` into.
        #[arg(long)]
        governance_base_path: PathBuf,
    },
}

/// Mirrors `orbis-node`'s `governance::v0::manifest::GovernanceApprovalManifest`
/// -- duplicated rather than shared across the crate boundary, matching
/// this codebase's existing convention of each side carrying its own copy
/// of an identically-shaped message (see `store_secret_service.proto`'s
/// `WebAuthnAssertion` doc comment).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GovernanceApprovalManifest {
    schema_version: u32,
    deployment_id: u64,
    deployment_root: String,
    ring_id: String,
    expected_sequence: u64,
    expires_at: u64,
    update: serde_json::Value,
}

const GOVERNANCE_MANIFEST_SCHEMA_VERSION: u32 = 1;
const GOVERNANCE_PROPOSAL_ID_DOMAIN: &[u8] = b"orbis/governance-proposal/v1";

fn write_len_prefixed(hasher: &mut sha2::Sha256, bytes: &[u8]) {
    use sha2::Digest as _;
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// Canonical proposal ID: a SHA-256 over the manifest's defining fields,
/// length-prefixed and domain-separated -- deterministic regardless of the
/// manifest JSON's own formatting, so two operators who independently
/// propose the identical change arrive at the identical ID.
fn governance_proposal_id(manifest: &GovernanceApprovalManifest) -> Result<String> {
    use sha2::Digest as _;
    let update_bytes = serde_json::to_vec(&manifest.update)?;
    let deployment_root =
        hex::decode(&manifest.deployment_root).context("deployment_root must be hex-encoded")?;
    let mut hasher = sha2::Sha256::new();
    hasher.update(GOVERNANCE_PROPOSAL_ID_DOMAIN);
    write_len_prefixed(&mut hasher, &manifest.deployment_id.to_le_bytes());
    write_len_prefixed(&mut hasher, &deployment_root);
    write_len_prefixed(&mut hasher, manifest.ring_id.as_bytes());
    write_len_prefixed(&mut hasher, &manifest.expected_sequence.to_le_bytes());
    write_len_prefixed(&mut hasher, &manifest.expires_at.to_le_bytes());
    write_len_prefixed(&mut hasher, &update_bytes);
    Ok(hex::encode(hasher.finalize()))
}

/// `ring_id`/`proposal_id` are canonical lowercase-hex SHA-256 ids; this is
/// the same check `orbis-node`'s manifest loader applies before ever
/// joining either into a filesystem path.
fn is_canonical_hex_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn governance_install(manifest_path: &Path, governance_base_path: &Path) -> Result<()> {
    let manifest: GovernanceApprovalManifest =
        serde_json::from_slice(&read_bounded(manifest_path, 64 * 1024)?)?;
    ensure!(
        manifest.schema_version == GOVERNANCE_MANIFEST_SCHEMA_VERSION,
        "unsupported governance manifest schema version {}",
        manifest.schema_version
    );
    ensure!(
        is_canonical_hex_id(&manifest.ring_id),
        "manifest ring_id is not a canonical hex id"
    );
    let proposal_id = governance_proposal_id(&manifest)?;
    let ring_dir = governance_base_path.join(&manifest.ring_id);
    fs::create_dir_all(&ring_dir).with_context(|| format!("create {}", ring_dir.display()))?;
    let final_path = ring_dir.join(format!("{proposal_id}.json"));
    let tmp_path = ring_dir.join(format!("{proposal_id}.json.tmp"));
    fs::write(&tmp_path, serde_json::to_vec(&manifest)?)
        .with_context(|| format!("write {}", tmp_path.display()))?;
    fs::rename(&tmp_path, &final_path)
        .with_context(|| format!("rename {} to {}", tmp_path.display(), final_path.display()))?;
    print(
        json!({"ring_id": manifest.ring_id, "proposal_id": proposal_id, "installed_at": final_path.display().to_string()}),
    )
}

fn read_bounded(path: &Path, maximum: u64) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    fs::File::open(path)
        .with_context(|| format!("open {}", path.display()))?
        .take(maximum + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= maximum,
        "{} exceeds {maximum} bytes",
        path.display()
    );
    Ok(bytes)
}

fn ring_command(path: &Path) -> Result<RingCommand> {
    Ok(serde_json::from_slice(&read_bounded(path, 64 * 1024)?)?)
}

fn open_worker(args: &Args, config: &VeraConfig) -> Result<NativeWorker> {
    let base = args
        .directory
        .as_ref()
        .context("--directory is required for worker operations")?
        .join(hex::encode(config.root));
    fs::create_dir_all(&base)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700))?;
    }
    let password = read_bounded(
        args.password_file
            .as_ref()
            .context("--password-file is required for worker operations")?,
        4096,
    )?;
    let password = std::str::from_utf8(&password)?.trim_end_matches(['\r', '\n']);
    ensure!(!password.is_empty(), "store password is empty");
    let storage = RedbStorage::new(
        password.to_owned(),
        base.join("keys.redb")
            .to_str()
            .context("store path is not UTF-8")?
            .to_owned(),
    )?;
    Ok(open_vera_worker(
        &storage,
        &base.join("worker"),
        config.root,
        config.deployment_id,
    )?)
}

fn print(value: serde_json::Value) -> Result<()> {
    use std::io::Write;
    let mut output = std::io::stdout().lock();
    serde_json::to_writer(&mut output, &value)?;
    writeln!(output)?;
    output.flush()?;
    Ok(())
}

fn observe(timestamp: u64, config: &VeraConfig) -> Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    ensure!(
        timestamp <= now.saturating_add(15) && now.saturating_sub(timestamp) <= config.maximum_age,
        "evidence is stale or from the future"
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let raw: common::blockchain::vera::VeraChainConfig =
        serde_json::from_slice(&read_bounded(&args.vera_config, 16 * 1024)?)?;
    let config = VeraConfig::try_from(raw).map_err(|e| anyhow::anyhow!(e.to_string()))?;
    if let Command::RingId { request } = &args.command {
        let RingCommand::Create(ring) = ring_command(request)? else {
            bail!("ring-id requires a Create request")
        };
        return print(json!({"ring_id": ring.id()?}));
    }
    if let Command::SignNode {
        command,
        node_key,
        sequence,
        expires_at,
        key_file,
    } = &args.command
    {
        let command: NodeCommand = serde_json::from_slice(&read_bounded(command, 48 * 1024)?)?;
        let bytes = read_bounded(key_file, 128)?;
        let key = if bytes.len() == 32 {
            vera_client::Secp256k1SigningKey::from_slice(&bytes).context("raw node signing key")?
        } else {
            let encoded = bytes.trim_ascii();
            decode_node_signing_key(encoded.strip_prefix(b"0x").unwrap_or(encoded))?
        };
        let signed = sign_node_request(
            NodeRequest {
                deployment_root: config.root,
                deployment_id: config.deployment_id,
                node_key: node_key.clone(),
                sequence: *sequence,
                expires_at: *expires_at,
                command,
            },
            &key,
        )?;
        return print(serde_json::to_value(signed)?);
    }
    if let Command::GovernanceApprove {
        manifest,
        governance_base_path,
    } = &args.command
    {
        return governance_install(manifest, governance_base_path);
    }
    tokio::time::timeout(config.timeout, run(&args, &config))
        .await
        .context("request deadline exceeded; any pending submission remains journaled")?
}

async fn run(args: &Args, config: &VeraConfig) -> Result<()> {
    let client = VeraClient::new(&config.endpoint);
    let first = client.read_finalized_revision(1, &config.trusted).await?;
    ensure!(
        first.parent_hash.trim_start_matches("0x") == hex::encode(config.root),
        "consensus proof does not bind the configured deployment"
    );
    if let Command::Ring {
        ring_id,
        minimum_revision,
    } = &args.command
    {
        let read = client
            .read_threshold_ring(ring_id, *minimum_revision, &config.trusted)
            .await?;
        observe(read.timestamp, config)?;
        return print(
            json!({"revision": read.revision, "timestamp": read.timestamp, "ring": read.record}),
        );
    }
    if let Command::Node {
        node_key,
        minimum_revision,
    } = &args.command
    {
        let read = client
            .read_threshold_node(node_key, *minimum_revision, &config.trusted)
            .await?;
        observe(read.timestamp, config)?;
        return print(
            json!({"revision": read.revision, "timestamp": read.timestamp, "node": read.record}),
        );
    }
    if let Command::GovernancePropose {
        ring_id,
        update,
        expires_at,
        minimum_revision,
    } = &args.command
    {
        let read = client
            .read_threshold_ring(ring_id, *minimum_revision, &config.trusted)
            .await?;
        observe(read.timestamp, config)?;
        let record = read.record.context("ring not found in certified state")?;
        // Round-trip through the real `RingUpdate` type: catches a typo'd
        // variant name or field shape here, at propose time, rather than
        // handing operators a manifest they'd only discover was malformed
        // once some signer rejected it. The canonicalized value (not the
        // caller's raw JSON formatting) is what gets hashed and stored.
        let update: RingUpdate = serde_json::from_slice(&read_bounded(update, 16 * 1024)?)?;
        let manifest = GovernanceApprovalManifest {
            schema_version: GOVERNANCE_MANIFEST_SCHEMA_VERSION,
            deployment_id: config.deployment_id,
            deployment_root: hex::encode(config.root),
            ring_id: ring_id.clone(),
            expected_sequence: record.sequence,
            expires_at: *expires_at,
            update: serde_json::to_value(&update)?,
        };
        let proposal_id = governance_proposal_id(&manifest)?;
        return print(json!({
            "proposal_id": proposal_id,
            "manifest": manifest,
        }));
    }
    let mut worker = open_worker(args, config)?;
    match &args.command {
        Command::Worker => print(
            json!({"worker_did": worker.did(), "next_sequence": worker.next_sequence(),
            "pending_id": worker.pending().map(NativeTx::decode_wire).transpose()?.map(|tx| tx.tx_id().0)}),
        ),
        Command::PrepareRing {
            request,
            token_file,
        } => {
            let command = ring_command(request)?;
            let token = read_bounded(token_file, 64 * 1024)?;
            let wire = worker.prepare(
                VERA_ADDRESS,
                encode_ring_command(&command, std::str::from_utf8(&token)?.trim())?,
            )?;
            print(json!({"submission_id": NativeTx::decode_wire(wire)?.tx_id().0}))
        }
        Command::PrepareNode { request } => {
            let signed: SignedNodeRequest =
                serde_json::from_slice(&read_bounded(request, 48 * 1024)?)?;
            ensure!(
                signed.request.deployment_root == config.root
                    && signed.request.deployment_id == config.deployment_id,
                "node request targets a different deployment"
            );
            let wire = worker.prepare(VERA_ADDRESS, encode_node_request(&signed)?)?;
            print(json!({"submission_id": NativeTx::decode_wire(wire)?.tx_id().0}))
        }
        Command::Submit | Command::Acknowledge { .. } => {
            let wire = worker.pending().context("no pending request")?;
            let id = NativeTx::decode_wire(wire)?.tx_id().0;
            if let Command::Acknowledge { submission_id } = &args.command {
                ensure!(
                    submission_id.parse::<alloy_primitives::B256>()? == id,
                    "submission ID does not match the pending request"
                );
                let proof = client
                    .read_receipt(id, &config.trusted)
                    .await?
                    .context("pending request has no certified receipt")?;
                let result = worker.acknowledge(&proof, &config.trusted)?;
                return print(json!({"acknowledged": id, "success": result.success()}));
            }
            let mut submitted = false;
            loop {
                if let Some(proof) = client.read_receipt(id, &config.trusted).await? {
                    let result = proof.verify(id, &config.trusted)?;
                    print(
                        json!({"submission_id": id, "revision": proof.revision.height, "success": result.success()}),
                    )?;
                    ensure!(result.success(), "command was rejected; acknowledge its receipt before preparing another request");
                    return Ok(());
                }
                if !submitted {
                    accept_submission(client.send_native_tx(wire).await, id)?;
                    submitted = true;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        Command::Ring { .. }
        | Command::RingId { .. }
        | Command::Node { .. }
        | Command::SignNode { .. }
        | Command::GovernancePropose { .. }
        | Command::GovernanceApprove { .. } => unreachable!(),
    }
}

// A duplicate confirms admission only; the caller must still verify its receipt.
fn accept_submission(
    result: std::result::Result<alloy_primitives::B256, vera_client::ClientError>,
    expected: alloy_primitives::B256,
) -> Result<()> {
    match result {
        Ok(id) => ensure!(id == expected, "submission identifier mismatch"),
        Err(vera_client::ClientError::Rpc {
            code: -32602,
            message,
        }) if message == "invalid transaction: duplicate transaction" => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[cfg(test)]
#[path = "vera-admin/tests.rs"]
mod tests;
