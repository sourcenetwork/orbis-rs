mod commands;

use anyhow::{Context, Result};
use bulletin::r#trait::BulletinKind;
use clap::{Args, Parser, Subcommand};
pub use commands::{
    add_bulletin_collaborator, add_node_to_whitelist, add_policy_to_chain,
    cancel_ring_reshare_by_acp, cancel_ring_upgrade_by_acp, create_bulletin_post, create_ring,
    derive_signer_did, do_dkg, do_encrypt_secret, do_pre, do_pre_and_save, do_pre_with_passkey,
    do_retrieve_pre, do_sign, do_sign_with_passkey, do_store_secret, fund_with_signer,
    get_account_sequence, get_latest_ring, list_bulletin_posts, post_key_derivation,
    prepare_secret, query_node_info, query_pet_ring_state, query_ring_state,
    read_bulletin_post_with_config, read_zk_ticket_auth, register_bulletin_namespace,
    register_object_to_chain, remove_node_from_whitelist, retire_zk_ticket_auth,
    schedule_ring_upgrade_by_acp, set_relationship_on_chain, set_ring_pss_interval_by_acp,
    set_zk_ticket_auth, start_ring_reshare_by_acp, store_prepared_secret, transfer_node_controller,
    trigger_ring_update, update_node_peer_id, PendingPreRetrieval, PreparedSecret, SignResult,
};
use commands::{reader_did_from_seed, secp256k1_pubkey_to_did};
use common::blockchain::{orbis::WhitelistTarget, ChainConfig};

/// Network and signing configuration, shared across every subcommand.
#[derive(Args, Debug, Clone)]
struct NetworkArgs {
    /// gRPC endpoint of the orbis node (e.g., http://localhost:50051)
    #[arg(
        short,
        long,
        env = "ORBIS_ENDPOINT",
        default_value = "http://localhost:50051",
        global = true
    )]
    endpoint: String,

    /// Chain ID of the target Vera network
    #[arg(
        long,
        env = "ORBIS_CHAIN_ID",
        default_value = "vera-localnet",
        global = true
    )]
    chain_id: String,

    /// Tendermint RPC URL of the target chain
    #[arg(
        long,
        env = "ORBIS_RPC_URL",
        default_value = "http://localhost:26657",
        global = true
    )]
    rpc_url: String,

    /// Cosmos REST API URL of the target chain
    #[arg(
        long,
        env = "ORBIS_REST_URL",
        default_value = "http://localhost:1317",
        global = true
    )]
    rest_url: String,

    /// gRPC URL of the target chain (distinct from --endpoint, which is the orbis node)
    #[arg(
        long,
        env = "ORBIS_CHAIN_GRPC_URL",
        default_value = "http://localhost:9090",
        global = true
    )]
    chain_grpc_url: String,

    /// Bech32 account address prefix of the target chain
    #[arg(
        long,
        env = "ORBIS_ACCOUNT_PREFIX",
        default_value = "vera",
        global = true
    )]
    account_prefix: String,

    /// Hex-encoded secp256k1 private key used to sign chain transactions.
    /// Required for any command that writes to chain. For local devnet
    /// testing only, see README.md for the well-known local test key —
    /// never use it against a real network.
    #[arg(long, env = "ORBIS_SIGNING_KEY", global = true, hide_env_values = true)]
    signing_key: Option<String>,

    /// Accept a plaintext `http://` chain RPC/REST endpoint on a non-local,
    /// non-private host. Chain responses are trusted as-is, so prefer an
    /// `https://` endpoint. Only set this when the endpoint is reached over a
    /// network you control.
    #[arg(long, env = "ORBIS_ALLOW_INSECURE_RPC", global = true)]
    allow_insecure_rpc: bool,
}

impl NetworkArgs {
    fn chain_config(&self) -> ChainConfig {
        ChainConfig::builder()
            .chain_id(Some(self.chain_id.clone()))
            .rpc_url(Some(self.rpc_url.clone()))
            .rest_url(Some(self.rest_url.clone()))
            .grpc_url(Some(self.chain_grpc_url.clone()))
            .account_prefix(Some(self.account_prefix.clone()))
            .allow_insecure_rpc(Some(self.allow_insecure_rpc))
            .build()
    }

    fn require_signing_key(&self) -> Result<String> {
        self.signing_key.clone().ok_or_else(|| {
            anyhow::anyhow!(
                "No signing key configured. Pass --signing-key <hex> or set ORBIS_SIGNING_KEY.\n\
                 For local devnet testing only, you may use the well-known Vera localnet \
                 test key documented in README.md — never use it against a real network."
            )
        })
    }
}

#[derive(Parser, Debug, Clone)]
#[clap(version, about = "CLI tool for interacting with an orbis network")]
pub struct Cli {
    #[clap(flatten)]
    network: NetworkArgs,

    #[clap(subcommand)]
    command: SubCommands,
}

#[derive(Subcommand, Debug, Clone)]
pub enum SubCommands {
    /// Create a blank ring on-chain, to be targeted by a subsequent `dkg` session
    CreateRing {
        /// Peer node keys for the ring's initial committee (comma-separated, secp256k1 hex)
        #[clap(long, value_delimiter = ',')]
        peer_node_keys: Vec<String>,
        /// Signing/reconstruction threshold
        #[clap(long)]
        threshold: u32,
        /// Seconds between automatic PSS refresh ceremonies (the chain enforces a minimum)
        #[clap(long, default_value_t = 86400)]
        pss_interval: u64,
        /// ACP policy ID authorizing this ring
        #[clap(long)]
        policy_id: String,
        /// Optional nonce to avoid ring_id collisions when creating multiple rings in one block
        #[clap(long)]
        nonce: Option<String>,
        /// Protocol version this ring starts on
        #[clap(long, default_value_t = 0)]
        current_version: u64,
        /// Trusted auth-relay DIDs allowed to relay requests on this ring's behalf (comma-separated)
        #[clap(long, value_delimiter = ',')]
        trusted_auth_relay_dids: Vec<String>,
        /// Opt this ring into requiring a PET check before PRE release
        #[clap(long)]
        requires_pet: bool,
        /// DefraDB HTTP base URLs. When set, PRE responders store their
        /// signed reencryption share in Defra instead of returning it
        /// directly to the relayer (comma-separated)
        #[clap(long, value_delimiter = ',')]
        pre_share_endpoints: Vec<String>,
    },
    /// Start a Distributed Key Generation session
    Dkg {
        /// Blank ring entry targeted by this DKG (create one with `create-ring`)
        #[clap(long)]
        ring_id: String,
    },

    /// Start a Proxy Re-Encryption session
    Pre {
        /// Ring public key (from DKG) in hex format
        #[clap(long)]
        ring_pk: String,

        /// Id of object
        #[clap(long)]
        object_id: String,

        /// A private key to generate a reader did
        #[clap(long, env = "ORBIS_READER_DID_PK", hide_env_values = true)]
        reader_did_pk: Option<String>,

        /// Optional derivation path (hex encoded)
        #[clap(long)]
        derivation: Option<String>,
        /// Optional salt
        #[clap(long)]
        salt: Option<String>,

        /// Start of the validity window (Unix timestamp, inclusive). Requires --valid-window-end.
        #[clap(long)]
        valid_window_start: Option<u64>,

        /// End of the validity window (Unix timestamp, inclusive). Requires --valid-window-start.
        #[clap(long)]
        valid_window_end: Option<u64>,

        /// Don't decrypt now — print a JSON blob (reader key + raw response)
        /// that `retrieve-pre` can decrypt later, independently of this process.
        #[clap(long)]
        save_only: bool,
    },
    /// Decrypt via PRE, authorized by a WebAuthn assertion instead of a
    /// JWT — the passkey's own public key is the identity ACP grants or
    /// revokes directly. There is no browser or hardware authenticator
    /// here: `--passkey-key-hex` supplies a raw P-256 private key
    /// directly, standing in for one. Fine for scripting/testing; a real
    /// end-user flow drives this through an actual WebAuthn ceremony.
    PreWithPasskey {
        /// Ring public key (from DKG) in hex format
        #[clap(long)]
        ring_pk: String,
        /// Id of object
        #[clap(long)]
        object_id: String,
        /// Hex-encoded 32-byte P-256 private key, standing in for a passkey.
        #[clap(long, env = "ORBIS_PASSKEY_KEY_HEX", hide_env_values = true)]
        passkey_key_hex: String,
        /// Relying-party ID to embed in the assertion; must match the
        /// node's own `--webauthn-rp-id`.
        #[clap(long)]
        rp_id: String,
        /// Origin to embed in the assertion; must match the node's own
        /// `--webauthn-origin`.
        #[clap(long)]
        origin: String,
        /// Optional derivation path (hex encoded)
        #[clap(long)]
        derivation: Option<String>,
        /// Optional salt
        #[clap(long)]
        salt: Option<String>,
        /// Start of the validity window (Unix timestamp, inclusive). Requires --valid-window-end.
        #[clap(long)]
        valid_window_start: Option<u64>,
        /// End of the validity window (Unix timestamp, inclusive). Requires --valid-window-start.
        #[clap(long)]
        valid_window_end: Option<u64>,
    },
    /// Decrypt a PRE response saved earlier via `pre --save-only`
    RetrievePre {
        /// The JSON printed by `pre --save-only`
        #[clap(long)]
        pending_json: String,
    },
    /// Encrypts a secret to the ring public key (from DKG)
    EncryptSecret {
        /// Secret to encrypt. If omitted, you'll be prompted for it (hidden input).
        #[clap(long)]
        secret: Option<String>,
        /// Ring public key (from DKG) in hex format
        #[clap(long)]
        ring_pk: String,
        /// Optional derivation path (hex encoded)
        #[clap(long)]
        derivation: Option<String>,
        /// Policy to attach to secret
        #[clap(long)]
        policy_id: String,
        /// Resource type of secret
        #[clap(long)]
        resource: String,
        /// Permission to read secret
        #[clap(long)]
        permission: String,
        /// Optional tier
        #[clap(long)]
        tier: Option<String>,
        /// Optional timestamp
        #[clap(long)]
        timestamp: Option<u64>,
        /// Optional salt
        #[clap(long)]
        salt: Option<String>,
    },

    /// Derive the secp256k1 public key and did:key for --signing-key. Pure local
    /// computation, no network calls. Vera resolves ACP actor identity for
    /// signed transactions (e.g. create-ring's `create_ring` permission check)
    /// from this same derivation -- use this to find out, ahead of time, which
    /// DID needs a relation granted (via `set-relationship-on-chain --actor-pubkey`)
    /// before such a transaction will be authorized.
    DeriveSignerDid,
    /// Add a policy to the chain
    AddPolicyToChain,
    /// Register object to the chain
    RegisterObjectToChain {
        /// Policy to add object to
        #[clap(long)]
        policy_id: String,
        /// Id of object
        #[clap(long)]
        object_id: String,
        #[clap(long)]
        resource: String,
    },
    /// Set an object relationship on chain
    SetRelationshipOnChain {
        /// Policy to set relationship to
        #[clap(long)]
        policy_id: String,
        /// Id of object
        #[clap(long)]
        object_id: String,
        #[clap(long)]
        resource: String,
        #[clap(long)]
        relation: String,
        /// A private key to generate a reader did
        #[clap(
            long,
            env = "ORBIS_READER_DID_PK",
            hide_env_values = true,
            conflicts_with = "actor_pubkey"
        )]
        reader_did_pk: Option<String>,
        /// Grant this relation to the DID derived from a secp256k1 public key
        /// instead of --reader-did-pk -- matches the identity Vera resolves
        /// for ACP checks on signed transactions (see `derive-signer-did`).
        #[clap(long, conflicts_with_all = ["reader_did_pk", "subject_did"])]
        actor_pubkey: Option<String>,
        /// Grant this relation to an already-known did:key verbatim, e.g.
        /// one derived from a passkey's own public key
        /// (see `authn::did_from_p256_public_key`) rather than one this
        /// tool derives itself.
        #[clap(long, conflicts_with_all = ["reader_did_pk", "actor_pubkey"])]
        subject_did: Option<String>,
    },
    /// Register a bulletin namespace
    RegisterBulletinNamespace {
        /// Namespace to register
        #[clap(long)]
        namespace: String,
    },
    /// Add a collaborator to a bulletin namespace
    AddBulletinCollaborator {
        /// Namespace to add collaborator to
        #[clap(long)]
        namespace: String,
        /// Collaborator address to add
        #[clap(long)]
        collaborator: String,
    },
    /// Initiate a committee/threshold reshare for a ring via ACP authorization
    StartRingReshare {
        #[clap(long)]
        ring_id: String,
        /// New committee peer node keys (comma-separated)
        #[clap(long, value_delimiter = ',')]
        new_peer_node_keys: Vec<String>,
        /// New threshold (absent means keep current)
        #[clap(long)]
        new_threshold: Option<u32>,
    },
    /// Cancel a pending reshare for a ring via ACP authorization
    CancelRingReshare {
        #[clap(long)]
        ring_id: String,
    },
    /// Set the PSS refresh interval for a ring via ACP authorization
    SetRingPssInterval {
        #[clap(long)]
        ring_id: String,
        /// Seconds between automatic PSS refresh ceremonies
        #[clap(long)]
        pss_interval: u64,
    },
    /// Schedule a protocol version upgrade for a ring via ACP authorization
    ScheduleRingUpgrade {
        #[clap(long)]
        ring_id: String,
        /// Protocol version to activate
        #[clap(long)]
        next_version: u64,
        /// Unix timestamp (seconds) at which the upgrade activates; must be at least 10 minutes in the future
        #[clap(long)]
        activation_time: u64,
    },
    /// Cancel a pending protocol version upgrade for a ring via ACP authorization
    CancelRingUpgrade {
        #[clap(long)]
        ring_id: String,
    },
    /// Update the peer ID of a registered node
    UpdateNodePeerId {
        #[clap(long)]
        node_key: String,
        #[clap(long)]
        peer_id: String,
    },
    /// Transfer the controller key of a registered node
    TransferNodeController {
        #[clap(long)]
        node_key: String,
        #[clap(long)]
        controller_key: String,
    },
    /// Add a policy or ring to a node's whitelist
    AddNodeToWhitelist {
        #[clap(long)]
        node_key: String,
        /// Policy ID to whitelist (mutually exclusive with --ring-id)
        #[clap(long, conflicts_with = "ring_id")]
        policy_id: Option<String>,
        /// Ring ID to whitelist (mutually exclusive with --policy-id)
        #[clap(long, conflicts_with = "policy_id")]
        ring_id: Option<String>,
    },
    /// Remove a policy or ring from a node's whitelist
    RemoveNodeFromWhitelist {
        #[clap(long)]
        node_key: String,
        /// Policy ID to remove (mutually exclusive with --ring-id)
        #[clap(long, conflicts_with = "ring_id")]
        policy_id: Option<String>,
        /// Ring ID to remove (mutually exclusive with --policy-id)
        #[clap(long, conflicts_with = "policy_id")]
        ring_id: Option<String>,
    },
    /// Fund an account from the pre funded account
    Fund {
        /// Address to fund
        #[clap(long)]
        address: String,
    },
    /// Read an item from a bulletin
    ReadBulletinPost {
        /// Post ID to read
        #[clap(long)]
        id: String,
    },
    /// List all bulletin posts on the namespace
    ListBulletinPost {
        /// Namespace to add collaborator to
        #[clap(long)]
        namespace: String,
    },
    /// Prepare a secret for storage (encrypt locally, output JSON for later use)
    PrepareSecret {
        /// Plaintext secret to encrypt. If omitted, you'll be prompted for it (hidden input).
        #[clap(long)]
        secret: Option<String>,
        /// Ring public key (hex) - used for encryption
        #[clap(long)]
        ring_pk_hex: String,
        /// Optional derivation path (hex encoded)
        #[clap(long)]
        derivation: Option<String>,
        /// Policy to attach to secret
        #[clap(long)]
        policy_id: String,
        /// Resource type of secret
        #[clap(long)]
        resource: String,
        /// Permission to read secret
        #[clap(long)]
        permission: String,
        /// Optional tier
        #[clap(long)]
        tier: Option<String>,
        /// Optional timestamp
        #[clap(long)]
        timestamp: Option<u64>,
        /// Optional salt
        #[clap(long)]
        salt: Option<String>,
    },
    /// Store a prepared (pre-encrypted) secret - idempotent, safe for retries
    StorePreparedSecret {
        /// Prepared secret JSON (from prepare-secret command). Carries the policy
        /// fields the encryption proof is bound to.
        #[clap(long)]
        prepared_json: String,
        /// Ring id of ring to encrypt to
        #[clap(long)]
        ring_id: String,
        /// A private key to generate a reader did
        #[clap(long, env = "ORBIS_READER_DID_PK", hide_env_values = true)]
        reader_did_pk: Option<String>,
        /// Request a proof
        #[clap(long)]
        with_proof: bool,
    },
    /// Store secret by sending it to node (encrypts and stores in one step)
    StoreSecret {
        /// Plaintext secret encrypted locally before sending. If omitted, you'll be prompted for it (hidden input).
        #[clap(long)]
        secret: Option<String>,
        /// Ring public key (hex) - used for encryption
        #[clap(long)]
        ring_pk_hex: String,
        /// Ring id of ring to encrypt to
        #[clap(long)]
        ring_id: String,
        /// Policy to attach to secret
        #[clap(long)]
        policy_id: String,
        /// Resource type of secret
        #[clap(long)]
        resource: String,
        /// Permision to read secret
        #[clap(long)]
        permission: String,
        /// A private key to generate a reader did
        #[clap(long, env = "ORBIS_READER_DID_PK", hide_env_values = true)]
        reader_did_pk: Option<String>,
        /// Optional derivation path (hex encoded)
        #[clap(long)]
        derivation: Option<String>,
        /// Request a proof
        #[clap(long)]
        with_proof: bool,
        /// Optional tier
        #[clap(long)]
        tier: Option<String>,
        /// Optional timestamp
        #[clap(long)]
        timestamp: Option<u64>,
        /// Optional salt
        #[clap(long)]
        salt: Option<String>,
    },
    /// Query node info
    Info,
    /// Query the local ring state (public polynomial + last refresh timestamp) from a node
    RingState {
        /// Ring public key hex (from DKG)
        #[clap(long)]
        ring_pk_hex: String,
    },
    /// Query the local PET checking-key ring state (public polynomial + last
    /// RefreshPet/ResharePet timestamp) from a node
    PetRingState {
        /// Ring ID (the PET key has no public key of its own to query by)
        #[clap(long)]
        ring_id: String,
    },
    /// Collect a threshold signature for an already-approved ring
    /// governance proposal on a node and submit it on-chain. `manifest`
    /// supplies the proposal's content (the same file `vera-admin
    /// governance-propose` prints), so the target node doesn't need to
    /// hold its own copy to coordinate. Prints the confirmed TX_HASH.
    TriggerRingUpdate {
        #[clap(long)]
        ring_id: String,
        #[clap(long)]
        proposal_id: String,
        #[clap(long)]
        manifest: std::path::PathBuf,
    },
    /// Fetch a ring from the orbis module by ring_id. Prints RING_ID and RING_PK for sourcing in scripts.
    GetLatestRing {
        /// Ring ID to look up
        #[clap(long)]
        ring_id: String,
    },
    /// Post a KeyDerivation to the bulletin (registers a sign key derivation config)
    PostKeyDerivation {
        /// Ring ID from DKG (used to fetch the ring public key from the bulletin)
        #[clap(long)]
        ring_id: String,
        /// Derivation path string
        #[clap(long)]
        derivation: String,
        /// Policy ID for authz check
        #[clap(long)]
        policy_id: String,
        /// Resource type on the policy
        #[clap(long)]
        resource: String,
        /// Permission required on the policy
        #[clap(long)]
        permission: String,
    },
    /// Install or update the ZK ticket-authorization side-record for an
    /// existing KeyDerivation or Document (see docs/zk-ticket-authorization.md)
    SetZkTicketAuth {
        /// Id of the KeyDerivation or Document this record targets
        #[clap(long)]
        object_id: String,
        /// Revision the caller believes is current (0 to install for the first time)
        #[clap(long)]
        expected_revision: u64,
        /// C = H(protocol_domain, account_scope, K), hex-encoded
        #[clap(long)]
        owner_secret_commitment: String,
        /// Approved ZK proof suite (e.g. "groth16-bls12-381-v1")
        #[clap(long)]
        suite_id: String,
        /// Approved circuit construction within suite_id
        #[clap(long)]
        circuit_version: u32,
        /// Verifying key, hex-encoded, in the backend's own canonical form
        #[clap(long)]
        verifying_key: String,
        /// Content-addressed digest (hex) of this configuration's proving artifacts
        #[clap(long)]
        proving_artifacts_digest: Option<String>,
        /// Require a redemption against this object to also carry and
        /// independently verify a second, ACP-resolvable identity alongside
        /// the ticket (see docs/zk-ticket-authorization.md)
        #[clap(long)]
        require_ticket_and_acp: bool,
    },
    /// Delete the ZK ticket-authorization side-record for an existing
    /// KeyDerivation or Document
    RetireZkTicketAuth {
        /// Id of the KeyDerivation or Document this record targets
        #[clap(long)]
        object_id: String,
        /// Revision the caller believes is current
        #[clap(long)]
        expected_revision: u64,
    },
    /// Read the ZK ticket-authorization side-record for an object id
    ReadZkTicketAuth {
        /// Id of the KeyDerivation or Document this record targets
        #[clap(long)]
        object_id: String,
    },
    /// Start a threshold Sign session (Policy pathway)
    Sign {
        /// Message to sign (hex encoded)
        #[clap(long)]
        message: String,
        /// Derivation ID (post ID returned by post-key-derivation)
        #[clap(long)]
        derivation_id: String,
        /// A private key to generate a reader DID for JWT
        #[clap(long, env = "ORBIS_READER_DID_PK", hide_env_values = true)]
        reader_did_pk: Option<String>,
        /// Start of the validity window (Unix timestamp, inclusive). Requires --valid-window-end.
        #[clap(long)]
        valid_window_start: Option<u64>,
        /// End of the validity window (Unix timestamp, inclusive). Requires --valid-window-start.
        #[clap(long)]
        valid_window_end: Option<u64>,
    },
    /// Start a threshold Sign session authorized by a WebAuthn assertion
    /// instead of a JWT — the passkey's own public key is the identity ACP
    /// grants/revokes directly. There is no browser or hardware
    /// authenticator here: `--passkey-key-hex` supplies a raw P-256 private
    /// key directly, standing in for one. Fine for scripting/testing; a
    /// real end-user flow drives this through an actual WebAuthn ceremony.
    SignWithPasskey {
        /// Message to sign (hex encoded)
        #[clap(long)]
        message: String,
        /// Derivation ID (post ID returned by post-key-derivation)
        #[clap(long)]
        derivation_id: String,
        /// Hex-encoded 32-byte P-256 private key, standing in for a passkey.
        #[clap(long, env = "ORBIS_PASSKEY_KEY_HEX", hide_env_values = true)]
        passkey_key_hex: String,
        /// Relying-party ID to embed in the assertion; must match the
        /// node's own `--webauthn-rp-id`.
        #[clap(long)]
        rp_id: String,
        /// Origin to embed in the assertion; must match the node's own
        /// `--webauthn-origin`.
        #[clap(long)]
        origin: String,
        /// Start of the validity window (Unix timestamp, inclusive). Requires --valid-window-end.
        #[clap(long)]
        valid_window_start: Option<u64>,
        /// End of the validity window (Unix timestamp, inclusive). Requires --valid-window-start.
        #[clap(long)]
        valid_window_end: Option<u64>,
    },
}

/// Returns `secret` if given, otherwise prompts for it interactively with hidden input.
fn resolve_secret(secret: Option<String>, prompt: &str) -> Result<String> {
    match secret {
        Some(s) => Ok(s),
        None => rpassword::prompt_password(prompt)
            .map_err(|e| anyhow::anyhow!("Failed to read secret from prompt: {}", e)),
    }
}

/// Decode an optional `--derivation` hex string into bytes.
fn parse_derivation_hex(derivation: Option<String>) -> Result<Option<Vec<u8>>> {
    derivation
        .map(|d| hex::decode(&d).context("--derivation must be valid hex"))
        .transpose()
}

/// Every user must supply their own value here (via `--reader-did-pk` or `ORBIS_READER_DID_PK`) —
/// there is no shared default, since one would silently collapse every unspecified user onto the
/// same on-chain DID identity.
fn require_reader_did_pk(reader_did_pk: Option<String>) -> Result<String> {
    reader_did_pk.ok_or_else(|| {
        anyhow::anyhow!(
            "No reader DID identity configured. Pass --reader-did-pk <value> or set ORBIS_READER_DID_PK.\n\
             Each user needs their own value — a shared default would collapse everyone onto the same DID."
        )
    })
}

/// Resolve the DID to grant a relationship to: either the Ed25519 DID derived
/// from --reader-did-pk's seed, or the secp256k1 DID derived from
/// --actor-pubkey (matching Vera's ACP actor identity for signed
/// transactions -- see `derive-signer-did`). Clap's `conflicts_with` already
/// rejects both being given; this handles neither being given.
fn resolve_relationship_actor_did(
    reader_did_pk: Option<String>,
    actor_pubkey: Option<String>,
    subject_did: Option<String>,
) -> Result<String> {
    if let Some(did) = subject_did {
        return Ok(did);
    }
    if let Some(seed) = reader_did_pk {
        return Ok(reader_did_from_seed(&seed));
    }
    if let Some(pubkey_hex) = actor_pubkey {
        return secp256k1_pubkey_to_did(&pubkey_hex);
    }
    Err(anyhow::anyhow!(
        "Must provide --reader-did-pk, --actor-pubkey, or --subject-did"
    ))
}

/// `--valid-window-start`/`--valid-window-end` must be given together or not at all.
fn require_valid_window_pair(start: Option<u64>, end: Option<u64>) -> Result<()> {
    match (start, end) {
        (Some(_), None) | (None, Some(_)) => {
            anyhow::bail!("--valid-window-start and --valid-window-end must both be provided");
        }
        _ => Ok(()),
    }
}

/// Resolve `--policy-id`/`--ring-id` into a single whitelist target. Clap's `conflicts_with`
/// already rejects both being given; this handles neither being given.
fn resolve_whitelist_target(
    policy_id: Option<String>,
    ring_id: Option<String>,
) -> Result<WhitelistTarget> {
    match (policy_id, ring_id) {
        (Some(id), _) => Ok(WhitelistTarget::PolicyId(id)),
        (_, Some(id)) => Ok(WhitelistTarget::RingId(id)),
        _ => Err(anyhow::anyhow!("Must provide --policy-id or --ring-id")),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let network = cli.network.clone();

    match cli.command {
        SubCommands::CreateRing {
            peer_node_keys,
            threshold,
            pss_interval,
            policy_id,
            nonce,
            current_version,
            trusted_auth_relay_dids,
            requires_pet,
            pre_share_endpoints,
        } => {
            let signing_key = network.require_signing_key()?;
            let ring_id = create_ring(
                peer_node_keys,
                threshold,
                pss_interval,
                policy_id,
                nonce,
                current_version,
                trusted_auth_relay_dids,
                requires_pet,
                pre_share_endpoints,
                network.chain_config(),
                &signing_key,
            )
            .await?;
            println!("RING_ID={}", ring_id);
        }
        SubCommands::Dkg { ring_id } => {
            do_dkg(network.endpoint.clone(), ring_id).await?;
        }
        SubCommands::Pre {
            ring_pk,
            object_id,
            reader_did_pk,
            derivation,
            salt,
            valid_window_start,
            valid_window_end,
            save_only,
        } => {
            require_valid_window_pair(valid_window_start, valid_window_end)?;
            let reader_did_pk = require_reader_did_pk(reader_did_pk)?;
            let derivation_bytes = parse_derivation_hex(derivation)?;
            if save_only {
                let pending = do_pre_and_save(
                    network.endpoint.clone(),
                    network.chain_id.clone(),
                    ring_pk,
                    object_id,
                    Some(reader_did_pk),
                    derivation_bytes,
                    salt,
                    valid_window_start,
                    valid_window_end,
                )
                .await?;
                println!(
                    "PENDING_PRE_RETRIEVAL={}",
                    serde_json::to_string(&pending).map_err(|e| anyhow::anyhow!(
                        "Failed to serialize pending retrieval: {}",
                        e
                    ))?
                );
            } else {
                do_pre(
                    network.endpoint.clone(),
                    network.chain_id.clone(),
                    ring_pk,
                    object_id,
                    Some(reader_did_pk),
                    derivation_bytes,
                    salt,
                    valid_window_start,
                    valid_window_end,
                )
                .await?;
            }
        }
        SubCommands::PreWithPasskey {
            ring_pk,
            object_id,
            passkey_key_hex,
            rp_id,
            origin,
            derivation,
            salt,
            valid_window_start,
            valid_window_end,
        } => {
            require_valid_window_pair(valid_window_start, valid_window_end)?;
            let derivation_bytes = parse_derivation_hex(derivation)?;
            let key_bytes = hex::decode(&passkey_key_hex)
                .map_err(|e| anyhow::anyhow!("Failed to decode passkey key hex: {}", e))?;
            let key_bytes: [u8; 32] = key_bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("--passkey-key-hex must be 32 bytes"))?;
            let signing_key = p256::ecdsa::SigningKey::from_bytes((&key_bytes).into())
                .map_err(|e| anyhow::anyhow!("Invalid P-256 private key: {}", e))?;
            do_pre_with_passkey(
                network.endpoint.clone(),
                network.chain_id.clone(),
                ring_pk,
                object_id,
                &signing_key,
                &rp_id,
                &origin,
                derivation_bytes,
                salt,
                valid_window_start,
                valid_window_end,
                None,
            )
            .await?;
        }
        SubCommands::RetrievePre { pending_json } => {
            do_retrieve_pre(pending_json).await?;
        }
        SubCommands::EncryptSecret {
            secret,
            ring_pk,
            derivation,
            policy_id,
            resource,
            permission,
            tier,
            timestamp,
            salt,
        } => {
            let secret = resolve_secret(secret, "Secret to encrypt: ")?;
            let derivation_bytes = parse_derivation_hex(derivation)?;
            do_encrypt_secret(
                ring_pk,
                secret,
                derivation_bytes,
                policy_id,
                resource,
                permission,
                tier,
                timestamp,
                salt,
            )
            .await?;
        }
        SubCommands::DeriveSignerDid => {
            let signing_key = network.require_signing_key()?;
            let (public_key, did) = derive_signer_did(&signing_key)?;
            println!("PUBLIC_KEY={}", public_key);
            println!("DID={}", did);
        }
        SubCommands::AddPolicyToChain => {
            let signing_key = network.require_signing_key()?;
            let policy_id = add_policy_to_chain(network.chain_config(), &signing_key).await?;
            println!("POLICY_ID={}", policy_id);
        }
        SubCommands::RegisterObjectToChain {
            policy_id,
            object_id,
            resource,
        } => {
            let signing_key = network.require_signing_key()?;
            register_object_to_chain(
                policy_id,
                object_id,
                resource,
                network.chain_config(),
                &signing_key,
            )
            .await?;
        }
        SubCommands::SetRelationshipOnChain {
            policy_id,
            object_id,
            resource,
            relation,
            reader_did_pk,
            actor_pubkey,
            subject_did,
        } => {
            let signing_key = network.require_signing_key()?;
            let did_uri = resolve_relationship_actor_did(reader_did_pk, actor_pubkey, subject_did)?;
            set_relationship_on_chain(
                policy_id,
                object_id,
                resource,
                relation,
                did_uri,
                network.chain_config(),
                &signing_key,
            )
            .await?;
        }
        SubCommands::RegisterBulletinNamespace { namespace } => {
            let signing_key = network.require_signing_key()?;
            register_bulletin_namespace(namespace, network.chain_config(), &signing_key).await?;
        }
        SubCommands::AddBulletinCollaborator {
            namespace,
            collaborator,
        } => {
            let signing_key = network.require_signing_key()?;
            add_bulletin_collaborator(
                namespace,
                collaborator,
                network.chain_config(),
                &signing_key,
            )
            .await?;
        }
        SubCommands::StartRingReshare {
            ring_id,
            new_peer_node_keys,
            new_threshold,
        } => {
            let signing_key = network.require_signing_key()?;
            start_ring_reshare_by_acp(
                ring_id,
                new_peer_node_keys,
                new_threshold,
                network.chain_config(),
                &signing_key,
            )
            .await?;
        }
        SubCommands::CancelRingReshare { ring_id } => {
            let signing_key = network.require_signing_key()?;
            cancel_ring_reshare_by_acp(ring_id, network.chain_config(), &signing_key).await?;
        }
        SubCommands::SetRingPssInterval {
            ring_id,
            pss_interval,
        } => {
            let signing_key = network.require_signing_key()?;
            set_ring_pss_interval_by_acp(
                ring_id,
                pss_interval,
                network.chain_config(),
                &signing_key,
            )
            .await?;
        }
        SubCommands::ScheduleRingUpgrade {
            ring_id,
            next_version,
            activation_time,
        } => {
            let signing_key = network.require_signing_key()?;
            schedule_ring_upgrade_by_acp(
                ring_id,
                next_version,
                activation_time,
                network.chain_config(),
                &signing_key,
            )
            .await?;
        }
        SubCommands::CancelRingUpgrade { ring_id } => {
            let signing_key = network.require_signing_key()?;
            cancel_ring_upgrade_by_acp(ring_id, network.chain_config(), &signing_key).await?;
        }
        SubCommands::UpdateNodePeerId { node_key, peer_id } => {
            let signing_key = network.require_signing_key()?;
            update_node_peer_id(node_key, peer_id, network.chain_config(), &signing_key).await?;
        }
        SubCommands::TransferNodeController {
            node_key,
            controller_key,
        } => {
            let signing_key = network.require_signing_key()?;
            transfer_node_controller(
                node_key,
                controller_key,
                network.chain_config(),
                &signing_key,
            )
            .await?;
        }
        SubCommands::AddNodeToWhitelist {
            node_key,
            policy_id,
            ring_id,
        } => {
            let target = resolve_whitelist_target(policy_id, ring_id)?;
            let signing_key = network.require_signing_key()?;
            add_node_to_whitelist(node_key, target, network.chain_config(), &signing_key).await?;
        }
        SubCommands::RemoveNodeFromWhitelist {
            node_key,
            policy_id,
            ring_id,
        } => {
            let target = resolve_whitelist_target(policy_id, ring_id)?;
            let signing_key = network.require_signing_key()?;
            remove_node_from_whitelist(node_key, target, network.chain_config(), &signing_key)
                .await?;
        }
        SubCommands::Fund { address } => {
            let signing_key = network.require_signing_key()?;
            fund_with_signer(address, network.chain_config(), &signing_key).await?;
        }
        SubCommands::ReadBulletinPost { id } => {
            read_bulletin_post_with_config(id, BulletinKind::Ring, network.chain_config()).await?;
        }
        SubCommands::ListBulletinPost { namespace } => {
            list_bulletin_posts(namespace, network.chain_config()).await?;
        }
        SubCommands::PrepareSecret {
            secret,
            ring_pk_hex,
            derivation,
            policy_id,
            resource,
            permission,
            tier,
            timestamp,
            salt,
        } => {
            let secret = resolve_secret(secret, "Secret to encrypt: ")?;
            let derivation_bytes = parse_derivation_hex(derivation)?;
            let prepared = prepare_secret(
                secret.as_bytes(),
                &ring_pk_hex,
                derivation_bytes,
                policy_id,
                resource,
                permission,
                tier,
                timestamp,
                salt,
                None,
            )?;
            let json = serde_json::to_string_pretty(&prepared)?;
            println!("Prepared Secret (save this for store-prepared-secret):");
            println!("{}", "=".repeat(60));
            println!("{}", json);
        }
        SubCommands::StorePreparedSecret {
            prepared_json,
            ring_id,
            reader_did_pk,
            with_proof,
        } => {
            let reader_did_pk = require_reader_did_pk(reader_did_pk)?;
            let prepared: PreparedSecret = serde_json::from_str(&prepared_json)
                .map_err(|e| anyhow::anyhow!("Invalid prepared_json: {}", e))?;
            store_prepared_secret(
                network.endpoint.clone(),
                &prepared,
                ring_id,
                Some(reader_did_pk),
                with_proof,
                None,
            )
            .await?;
        }
        SubCommands::StoreSecret {
            secret,
            ring_pk_hex,
            ring_id,
            policy_id,
            resource,
            permission,
            tier,
            timestamp,
            salt,
            reader_did_pk,
            derivation,
            with_proof,
        } => {
            let secret = resolve_secret(secret, "Plaintext secret to store: ")?;
            let reader_did_pk = require_reader_did_pk(reader_did_pk)?;
            let derivation_bytes = parse_derivation_hex(derivation)?;
            do_store_secret(
                network.endpoint.clone(),
                secret.as_bytes(),
                ring_pk_hex,
                ring_id,
                policy_id,
                resource,
                permission,
                tier,
                timestamp,
                salt,
                Some(reader_did_pk),
                derivation_bytes,
                with_proof,
            )
            .await?;
        }
        SubCommands::Info => {
            query_node_info(network.endpoint.clone()).await?;
        }
        SubCommands::RingState { ring_pk_hex } => {
            let (poly, last_pss) = query_ring_state(network.endpoint.clone(), ring_pk_hex).await?;
            println!("PUBLIC_POLYNOMIAL={}", poly);
            println!("LAST_PSS={}", last_pss);
        }
        SubCommands::PetRingState { ring_id } => {
            let (poly, last_pss) = query_pet_ring_state(network.endpoint.clone(), ring_id).await?;
            println!("PUBLIC_POLYNOMIAL={}", poly);
            println!("LAST_PSS={}", last_pss);
        }
        SubCommands::TriggerRingUpdate {
            ring_id,
            proposal_id,
            manifest,
        } => {
            let tx_hash =
                trigger_ring_update(network.endpoint.clone(), ring_id, proposal_id, &manifest)
                    .await?;
            println!("TX_HASH={}", tx_hash);
        }
        SubCommands::GetLatestRing { ring_id } => {
            let (ring_id, ring_pk) = get_latest_ring(ring_id, network.chain_config()).await?;
            println!("RING_ID={}", ring_id);
            println!("RING_PK={}", ring_pk);
        }
        SubCommands::PostKeyDerivation {
            ring_id,
            derivation,
            policy_id,
            resource,
            permission,
        } => {
            let signing_key = network.require_signing_key()?;
            let (derivation_id, derived_pk_hex) = post_key_derivation(
                ring_id,
                derivation,
                policy_id,
                resource,
                permission,
                network.chain_config(),
                &signing_key,
            )
            .await?;
            println!("DERIVATION_ID={}", derivation_id);
            println!("DERIVED_PK={}", derived_pk_hex);
        }
        SubCommands::SetZkTicketAuth {
            object_id,
            expected_revision,
            owner_secret_commitment,
            suite_id,
            circuit_version,
            verifying_key,
            proving_artifacts_digest,
            require_ticket_and_acp,
        } => {
            let signing_key = network.require_signing_key()?;
            set_zk_ticket_auth(
                object_id,
                expected_revision,
                owner_secret_commitment,
                suite_id,
                circuit_version,
                verifying_key,
                proving_artifacts_digest,
                require_ticket_and_acp,
                network.chain_config(),
                &signing_key,
            )
            .await?;
        }
        SubCommands::RetireZkTicketAuth {
            object_id,
            expected_revision,
        } => {
            let signing_key = network.require_signing_key()?;
            retire_zk_ticket_auth(
                object_id,
                expected_revision,
                network.chain_config(),
                &signing_key,
            )
            .await?;
        }
        SubCommands::ReadZkTicketAuth { object_id } => {
            read_zk_ticket_auth(object_id, network.chain_config()).await?;
        }
        SubCommands::Sign {
            message,
            derivation_id,
            reader_did_pk,
            valid_window_start,
            valid_window_end,
        } => {
            require_valid_window_pair(valid_window_start, valid_window_end)?;
            let reader_did_pk = require_reader_did_pk(reader_did_pk)?;
            let message_bytes = hex::decode(&message)
                .map_err(|e| anyhow::anyhow!("Failed to decode message hex: {}", e))?;
            do_sign(
                network.endpoint.clone(),
                message_bytes,
                derivation_id,
                Some(reader_did_pk),
                valid_window_start,
                valid_window_end,
            )
            .await?;
        }
        SubCommands::SignWithPasskey {
            message,
            derivation_id,
            passkey_key_hex,
            rp_id,
            origin,
            valid_window_start,
            valid_window_end,
        } => {
            require_valid_window_pair(valid_window_start, valid_window_end)?;
            let message_bytes = hex::decode(&message)
                .map_err(|e| anyhow::anyhow!("Failed to decode message hex: {}", e))?;
            let key_bytes = hex::decode(&passkey_key_hex)
                .map_err(|e| anyhow::anyhow!("Failed to decode passkey key hex: {}", e))?;
            let key_bytes: [u8; 32] = key_bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("--passkey-key-hex must be 32 bytes"))?;
            let signing_key = p256::ecdsa::SigningKey::from_bytes((&key_bytes).into())
                .map_err(|e| anyhow::anyhow!("Invalid P-256 private key: {}", e))?;
            do_sign_with_passkey(
                network.endpoint.clone(),
                message_bytes,
                derivation_id,
                &signing_key,
                &rp_id,
                &origin,
                valid_window_start,
                valid_window_end,
                None,
            )
            .await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests;
