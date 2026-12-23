//! Spins up a real, local, Docker-backed native Vera cluster and seeds a
//! single ring+policy covering both resources every example-integrations
//! app needs: `key`/`signer` (Sign) and `document`/`reader` (PRE/
//! StoreSecret) — one cluster serves passkey-sign, yubikey-sign, and
//! email-decrypt identically, not a passkey-sign-specific setup.
//!
//! Deliberately Docker-backed, not the in-process `harness` feature:
//! `harness`'s own doc comment says its authorization is always a
//! permissive `DummyAuthZ` ("not ACP policy enforcement"), which can't
//! demonstrate the grant/revoke/recovery story these example apps exist to
//! show.
//!
//! `cli-tool`'s `set-relationship-on-chain` can't be used for the grant step
//! after a passkey registers: its admin commands only talk to the Cosmos
//! backend (`common::blockchain::cosmos::*`), not native/Vera. So `grant`/
//! `revoke` are subcommands of this same binary instead — the ACP relation
//! shape is otherwise identical.

use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use orbis_dev_cluster::native_admin;
use orbis_dev_cluster::native_admin::DEPLOYMENT;
use proto::v0::dkg::{dkg_service_client::DkgServiceClient, StartDkgRequest};
use std::time::Duration;
use test_support::node_readiness::wait_for_nodes_ready;
use test_support::{NodeInfo, TrustGateway, VeraNetworkAdapter};
use vera_client::{DelegationScope, VeraClient};

/// The one ready-to-use Sign key derivation `up` creates on the seeded
/// ring, so there's something to grant/sign against immediately.
const DEFAULT_DERIVATION: &str = "example-integrations-dev-key";

/// The one ready-to-use PRE document `up` stores on the seeded ring, so
/// there's something to grant/decrypt against immediately.
const DEFAULT_PLAINTEXT: &str = "hello from orbis-dev-cluster";

const COMBINED_POLICY_YAML: &str = r#"
name: example-integrations-dev-policy
resources:
  - name: ring_policy
    relations:
      - name: creator
        types:
          - actor
    permissions:
      - name: create_ring
        expr: creator
  - name: ring
    relations:
      - name: operator
        types:
          - actor
    permissions:
      - name: update_ring
        expr: operator
  - name: key
    relations:
      - name: signer
        types:
          - actor
      - name: zk_ticket_auth_updater
        types:
          - actor
    permissions:
      - name: sign
        expr: signer
      - name: update_zk_ticket_auth
        expr: zk_ticket_auth_updater
  - name: document
    relations:
      - name: reader
        types:
          - actor
      - name: zk_ticket_auth_updater
        types:
          - actor
    permissions:
      - name: read
        expr: reader
      - name: update_zk_ticket_auth
        expr: zk_ticket_auth_updater
"#;

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Starts a fresh local cluster, seeds the shared ring+policy, and
    /// blocks until Ctrl-C (tearing the cluster down on exit).
    Up {
        /// Number of orbis-node containers to start (1-4).
        #[arg(long, default_value_t = 3)]
        nodes: usize,
        /// DKG threshold for the seeded ring.
        #[arg(long, default_value_t = 2)]
        threshold: u32,
        /// WebAuthn relying-party id the nodes are configured with — must
        /// match whatever a passkey-based example app is passed as its own
        /// `--rp-id` (passkey-sign's own default, reused here, is
        /// `localhost`).
        #[arg(long, default_value = "localhost")]
        webauthn_rp_id: String,
        /// WebAuthn origin the nodes are configured with — must match a
        /// passkey-based example app's own `--origin` (passkey-sign's own
        /// default, reused here, is `http://localhost:8787`).
        #[arg(long, default_value = "http://localhost:8787")]
        webauthn_origin: String,
        /// Also starts a local trust-api native gateway
        /// (`test_support::TrustGateway`) pointed at this cluster, and
        /// prints every example command that supports it with
        /// `--trust-endpoint` added so Sign/PRE redemption routes through
        /// it instead of talking to a node directly. Needs a trust-api
        /// native image, built on demand unless `ORBIS_TRUST_IMAGE` is
        /// already set -- see `../trust/README.md`'s "Setup" step 1 (same
        /// build, just no live-deployment config to fill in here: this
        /// cluster's own genesis/trusted key/endpoint are used instead).
        #[arg(long)]
        with_trust: bool,
        /// Resolve DKIM keys for email-authorized requests from this fixed
        /// file instead of live DNS (see orbis-node's own
        /// `--email-dkim-keys-file`/`orbis_email::PinnedDnsCache`). Email
        /// evidence is always on for this cluster, and live resolution
        /// always accepts a sender domain with no DNSSEC at all (see
        /// `up`'s own comment on both) -- pin a domain's real key here
        /// instead only to test pinned mode specifically, not because
        /// live mode would otherwise reject it.
        #[arg(long)]
        email_dkim_keys_file: Option<String>,
    },
    /// Registers `object_id` under `resource` in `policy_id` — required
    /// before `grant` can set a relation on it. `up` already does this for
    /// the Sign key derivation it creates; a PRE/StoreSecret `document`
    /// object needs it run once, after the document is stored (its object
    /// id comes back from that call, not from this tool).
    RegisterObject(ObjectArgs),
    /// Grants `relation` on `resource`/`object_id` to `subject_did`, against
    /// an already-running cluster started with `up`.
    Grant(RelationshipArgs),
    /// Revokes `relation` on `resource`/`object_id` from `subject_did`,
    /// against an already-running cluster started with `up`.
    Revoke(RelationshipArgs),
    /// Encrypts `plaintext` for the ring, stores it via StoreSecret, and
    /// registers the resulting object under the `document` resource —
    /// everything needed for a PRE decrypt example except the actual
    /// `grant` of `reader` to a specific DID (run that separately once you
    /// know which DID). `up` already does this once automatically; use
    /// this to store additional documents against an already-running
    /// cluster.
    StoreSecret(StoreSecretArgs),
}

#[derive(Parser)]
struct StoreSecretArgs {
    /// orbis-node gRPC endpoint (node0, printed by `up`).
    #[arg(long)]
    orbis_endpoint: String,
    /// Chain RPC URL printed by `up` — needed to register the resulting
    /// object, a separate step from StoreSecret's own gRPC call.
    #[arg(long)]
    rpc_url: String,
    #[arg(long)]
    policy_id: String,
    #[arg(long)]
    ring_id: String,
    /// Finalized ring public key printed by `up`.
    #[arg(long)]
    ring_pk: String,
    /// Plaintext to encrypt and store.
    #[arg(long, default_value = "hello from orbis-dev-cluster")]
    plaintext: String,
}

#[derive(Parser)]
struct ObjectArgs {
    /// Chain RPC URL printed by `up` (e.g. http://127.0.0.1:PORT).
    #[arg(long)]
    rpc_url: String,
    #[arg(long)]
    policy_id: String,
    #[arg(long)]
    resource: String,
    #[arg(long)]
    object_id: String,
}

#[derive(Parser)]
struct RelationshipArgs {
    /// Chain RPC URL printed by `up` (e.g. http://127.0.0.1:PORT).
    #[arg(long)]
    rpc_url: String,
    #[arg(long)]
    policy_id: String,
    #[arg(long)]
    resource: String,
    #[arg(long)]
    object_id: String,
    #[arg(long)]
    relation: String,
    #[arg(long)]
    subject_did: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Up {
            nodes,
            threshold,
            webauthn_rp_id,
            webauthn_origin,
            with_trust,
            email_dkim_keys_file,
        } => {
            up(
                nodes,
                threshold,
                webauthn_rp_id,
                webauthn_origin,
                with_trust,
                email_dkim_keys_file,
            )
            .await
        }
        Command::RegisterObject(args) => {
            let client = VeraClient::new(args.rpc_url.clone());
            let keys = native_admin::derive_admin_keys(&client).await?;
            native_admin::register_object(
                &client,
                &keys,
                &args.policy_id,
                &args.resource,
                &args.object_id,
            )
            .await?;
            println!("Registered: {}/{}", args.resource, args.object_id);
            Ok(())
        }
        Command::Grant(args) => {
            let client = VeraClient::new(args.rpc_url.clone());
            let keys = native_admin::derive_admin_keys(&client).await?;
            native_admin::grant_relationship(
                &client,
                &keys,
                &args.policy_id,
                &args.resource,
                &args.object_id,
                &args.relation,
                &args.subject_did,
            )
            .await?;
            report_relationship_done("Granted", &args);
            Ok(())
        }
        Command::Revoke(args) => {
            let client = VeraClient::new(args.rpc_url.clone());
            let keys = native_admin::derive_admin_keys(&client).await?;
            native_admin::revoke_relationship(
                &client,
                &keys,
                &args.policy_id,
                &args.resource,
                &args.object_id,
                &args.relation,
                &args.subject_did,
            )
            .await?;
            report_relationship_done("Revoked", &args);
            Ok(())
        }
        Command::StoreSecret(args) => {
            let client = VeraClient::new(args.rpc_url.clone());
            let keys = native_admin::derive_admin_keys(&client).await?;
            let document_id = store_sample_document(
                &args.orbis_endpoint,
                &args.ring_id,
                &args.ring_pk,
                &args.policy_id,
                args.plaintext.as_bytes(),
            )
            .await?;
            native_admin::register_object(
                &client,
                &keys,
                &args.policy_id,
                "document",
                &document_id,
            )
            .await?;
            println!("Stored and registered document: {document_id}");
            println!(
                "Grant a reader:\n  cargo run -p orbis-dev-cluster -- grant --rpc-url {} \\
      --policy-id {} --resource document --object-id {document_id} \\
      --relation reader --subject-did <DID>",
                args.rpc_url, args.policy_id
            );
            Ok(())
        }
    }
}

/// Encrypts `plaintext` locally for the ring (`ring_pk`) and stores it via
/// StoreSecret, returning the resulting object id. StoreSecret's own
/// authentication is JWT-only — no passkey/WebAuthn CLI path exists for it
/// (by design; see `crates/authn/README.md`'s `endpoints` section) — but
/// that's irrelevant here: storing a document's *authentication method*
/// doesn't matter to what a PRE decrypt example demonstrates, only that
/// the resulting object is readable by whichever DID gets granted `reader`
/// on it afterward. Mirrors `bin/orbis-node/src/tests/e2e/pre_scenario.rs`'s
/// own `prepare`/`store_with_retry` helpers, built on the same
/// `cli_tool::{prepare_secret, store_prepared_secret}` functions.
async fn store_sample_document(
    orbis_endpoint: &str,
    ring_id: &str,
    ring_pk: &str,
    policy_id: &str,
    plaintext: &[u8],
) -> Result<String> {
    let prepared = cli_tool::prepare_secret(
        plaintext,
        ring_pk,
        None,
        policy_id.to_string(),
        "document".to_string(),
        "read".to_string(),
        None,
        None,
        None,
        None,
    )
    .map_err(|e| anyhow!("prepare document: {e}"))?;
    let stored = cli_tool::store_prepared_secret(
        orbis_endpoint.to_string(),
        &prepared,
        ring_id.to_string(),
        None,
        false,
        None,
    )
    .await
    .map_err(|e| anyhow!("store document: {e}"))?;
    Ok(stored.object_id)
}

fn report_relationship_done(verb: &str, args: &RelationshipArgs) {
    println!(
        "{verb}: {} on {}/{} for {}",
        args.relation, args.resource, args.object_id, args.subject_did
    );
}

async fn up(
    node_count: usize,
    threshold: u32,
    webauthn_rp_id: String,
    webauthn_origin: String,
    with_trust: bool,
    email_dkim_keys_file: Option<String>,
) -> Result<()> {
    println!("Starting a local native Vera cluster ({node_count} nodes)...");
    // Opt-in pass-through `test_support::network::vera` forwards into every
    // node container — see `passkey_sign_scenario.rs`'s `WebAuthnNodeEnv` for
    // the same pattern. Must be set before `start_configured` reads it.
    std::env::set_var("ORBIS_WEBAUTHN_RP_ID", &webauthn_rp_id);
    std::env::set_var("ORBIS_WEBAUTHN_ORIGIN", &webauthn_origin);
    // Both unconditional, no corresponding CLI flag to turn either off:
    // purely additive (a node that also accepts email evidence doesn't
    // change what passkey-sign/yubikey-sign already do against this same
    // shared cluster), and this is a throwaway local dev cluster, not a
    // production deployment, so defaulting live resolution to also accept
    // a sender domain with no DNSSEC at all (`ORBIS_EMAIL_DNS_INSECURE_LIVE`
    // — see orbis-node's own `--email-dns-insecure-live` doc comment for
    // what this actually relaxes, in a real deployment) is the convenient
    // choice here, not the safe-by-default one `orbis-node` itself makes.
    // Confirmed live against `source.network`, which `email-decrypt`
    // otherwise rejects with "did not resolve with a secure DNSSEC chain"
    // even though its mail is Gmail-hosted.
    std::env::set_var("ORBIS_EMAIL_EVIDENCE_ENABLED", "true");
    std::env::set_var("ORBIS_EMAIL_DNS_INSECURE_LIVE", "true");
    if let Some(path) = &email_dkim_keys_file {
        // `ORBIS_EMAIL_DKIM_KEYS_FILE` is the *container* path the node's
        // own flag reads, fixed by the Compose file's own bind mount
        // (`/etc/orbis/email-dkim-keys.json`) — `_SOURCE` is the host path
        // `network/vera.rs`'s own doc comment on this pair describes.
        // Pinned mode never touches live DNS at all, so it wins over the
        // insecure-live default above regardless -- only useful here to
        // test pinned mode itself, not to work around DNSSEC.
        std::env::set_var(
            "ORBIS_EMAIL_DKIM_KEYS_FILE",
            "/etc/orbis/email-dkim-keys.json",
        );
        std::env::set_var("ORBIS_EMAIL_DKIM_KEYS_FILE_SOURCE", path);
    }
    // `.operators(..)` seeds genesis-level administrative authority (see
    // `native_admin::operator_policy`'s own doc comment) -- without it,
    // `with_trust`'s relay grant below would fail with "operator authority
    // is not configured", the same wall every other admin-level
    // `AdministrativeCommand` hits on an uncustomized devnet.
    let network = VeraNetworkAdapter::start_configured(
        DEPLOYMENT,
        node_count,
        false,
        false,
        false,
        vera_harness::cluster::GenesisBuilder::devnet().operators(native_admin::operator_policy()?),
    )
    .await;

    let endpoints = network.node_endpoints();
    let nodes: Vec<NodeInfo> = wait_for_nodes_ready(&endpoints).await;
    println!("All {} nodes are ready.", nodes.len());

    let rpc_url = network.cluster().node(0).rpc_url();
    let client = VeraClient::new(rpc_url.clone());
    let keys = native_admin::derive_admin_keys(&client).await?;

    println!("Creating the shared dev policy...");
    let policy_id =
        native_admin::create_policy(&client, &keys.worker, &keys.trusted, COMBINED_POLICY_YAML)
            .await?;

    println!("Authorizing nodes and creating the ring (threshold {threshold})...");
    let ring_id = native_admin::register_and_create_ring(
        &client,
        &keys,
        &policy_id,
        &nodes,
        threshold,
        with_trust.then(|| vec![TrustGateway::orbis_relay_did()]),
    )
    .await?;

    println!("Triggering DKG...");
    let mut dkg_client = DkgServiceClient::connect(nodes[0].grpc_endpoint.clone())
        .await
        .map_err(|e| anyhow!("connect to node for DKG trigger: {e}"))?;
    dkg_client
        .start_dkg(StartDkgRequest {
            ring_id: ring_id.clone(),
        })
        .await
        .map_err(|e| anyhow!("start DKG: {e}"))?;

    println!("Waiting for DKG to finalize (this can take a little while)...");
    let ring_pk =
        native_admin::wait_for_ring_pk(&client, &ring_id, &keys.trusted, Duration::from_secs(240))
            .await?;

    // Sign's permission checks key on a named key-derivation object, not
    // the ring id itself — see `native_admin::register_key_derivation`'s
    // own doc comment. Create one ready to grant/sign against.
    println!("Registering a Sign key derivation...");
    let derivation_id = native_admin::register_key_derivation(
        &client,
        &keys,
        &ring_id,
        DEFAULT_DERIVATION,
        &policy_id,
        "key",
        "sign",
    )
    .await?;
    native_admin::register_object(&client, &keys, &policy_id, "key", &derivation_id).await?;

    // A ready-made object for the PRE decrypt example — same reasoning as
    // the key derivation above: something to grant/decrypt against
    // immediately, without a separate store-secret round trip first.
    println!("Storing a sample encrypted document for the PRE example...");
    let document_id = store_sample_document(
        &nodes[0].grpc_endpoint,
        &ring_id,
        &ring_pk,
        &policy_id,
        DEFAULT_PLAINTEXT.as_bytes(),
    )
    .await?;
    native_admin::register_object(&client, &keys, &policy_id, "document", &document_id).await?;

    let trust = if with_trust {
        println!("Starting a local Trust gateway...");
        let gateway = TrustGateway::start(network.cluster(), &keys.trusted, keys.root).await;
        println!("Granting Trust's relay on-chain authority for orbis:object:store...");
        native_admin::grant_relay_scope(
            &client,
            &keys,
            &TrustGateway::relay_did(),
            DelegationScope::StoreThresholdObject,
        )
        .await?;
        Some(gateway)
    } else {
        None
    };

    print_summary(
        &nodes,
        &rpc_url,
        &policy_id,
        &ring_id,
        &ring_pk,
        &derivation_id,
        &document_id,
        &native_admin::chain_id(&keys),
        trust.as_ref().map(TrustGateway::redemption_endpoint),
    );

    println!("\nPress Ctrl-C to tear down the cluster.");
    tokio::signal::ctrl_c()
        .await
        .map_err(|e| anyhow!("wait for Ctrl-C: {e}"))?;
    println!("Shutting down...");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn print_summary(
    nodes: &[NodeInfo],
    rpc_url: &str,
    policy_id: &str,
    ring_id: &str,
    ring_pk: &str,
    derivation_id: &str,
    document_id: &str,
    chain_id: &str,
    trust_endpoint: Option<String>,
) {
    let banner = format!("{:=^70}", "");
    println!("\n{:=^70}", " Cluster ready ");
    println!();
    println!("Chain");
    println!("  RPC:            {rpc_url}");
    println!("  Policy id:      {policy_id}");
    println!("  Ring id:        {ring_id}");
    println!("  Ring pk:        {ring_pk}");
    println!(
        "  Chain id:       {chain_id}\n                  \
         (PRE's reader-key proof-of-possession transcript binds this exactly — it is \
         *not* the bare deployment number {DEPLOYMENT}; Sign doesn't care, PRE does)"
    );
    if let Some(trust_endpoint) = &trust_endpoint {
        println!(
            "  Trust endpoint: {trust_endpoint}\n                  \
             (--with-trust: a local trust-api native gateway, already pointed at this cluster)"
        );
    }
    println!();
    println!("Seeded objects");
    println!(
        "  Derivation id:  {derivation_id}\n                  \
         (Sign's own object id — grant against this, not the ring id)"
    );
    println!(
        "  Document id:    {document_id}\n                  \
         (a sample PRE document already stored and registered — plaintext {DEFAULT_PLAINTEXT:?})"
    );
    println!();
    println!("Node endpoints");
    for (i, node) in nodes.iter().enumerate() {
        println!("  node{i}: {}", node.grpc_endpoint);
    }
    println!();
    println!("Run an example app");
    if let Some(trust_endpoint) = &trust_endpoint {
        // `--orbis-endpoint` is dropped below: once `--trust-endpoint` is
        // set, Sign/PRE redemption goes there instead and the node address
        // is never read (it keeps its own default, unused) -- see each
        // app's own README "Running against a live network through Trust"
        // section. `--rpc-url`/`--policy-id`/`--ring-id`/`--ring-pk` stay:
        // admin calls (creating a derivation, registering ticket auth,
        // granting ACP) always go straight through `--rpc-url`'s
        // `VeraClient`, never through Trust.
        println!("  cargo run -p passkey-sign -- --chain-id {chain_id} --trust-endpoint {trust_endpoint}");
        println!("  cargo run -p email-decrypt -- --chain-id {chain_id} --trust-endpoint {trust_endpoint}");
        println!(
            "  cargo run -p defra-orbis-jwt -- --rpc-url {rpc_url} --policy-id {policy_id} \
             --ring-id {ring_id} --ring-pk {ring_pk} --trust-endpoint {trust_endpoint}"
        );
        println!(
            "  cargo run -p zk-ticket-jwt -- --rpc-url {rpc_url} --policy-id {policy_id} \
             --ring-id {ring_id} --ring-pk {ring_pk} --chain-id {chain_id} \
             --trust-endpoint {trust_endpoint}"
        );
    } else {
        println!(
            "  cargo run -p passkey-sign -- --orbis-endpoint {} --chain-id {chain_id}",
            nodes[0].grpc_endpoint
        );
        println!(
            "  cargo run -p email-decrypt -- --orbis-endpoint {} --chain-id {chain_id}",
            nodes[0].grpc_endpoint
        );
        println!(
            "  cargo run -p defra-orbis-jwt -- --orbis-endpoint {} --rpc-url {rpc_url} \
             --policy-id {policy_id} --ring-id {ring_id} --ring-pk {ring_pk}",
            nodes[0].grpc_endpoint
        );
        println!(
            "  cargo run -p zk-ticket-jwt -- --orbis-endpoint {} --rpc-url {rpc_url} \
             --policy-id {policy_id} --ring-id {ring_id} --ring-pk {ring_pk} \
             --chain-id {chain_id}",
            nodes[0].grpc_endpoint
        );
    }
    println!();
    println!("Try it: register a passkey, grant it access, then sign or decrypt");
    println!("  1) Open the app above and register a passkey — note the DID it prints.");
    println!("  2) Grant that DID access:");
    println!(
        "       Sign:\n         cargo run -p orbis-dev-cluster -- grant --rpc-url {rpc_url} \\
           --policy-id {policy_id} --resource key --object-id {derivation_id} \\
           --relation signer --subject-did <PASSKEY_DID>"
    );
    println!(
        "       PRE decrypt (the sample document above):\n         cargo run -p orbis-dev-cluster -- grant --rpc-url {rpc_url} \\
           --policy-id {policy_id} --resource document --object-id {document_id} \\
           --relation reader --subject-did <PASSKEY_DID>"
    );
    println!(
        "  3) Back in the browser: the \"Derivation ID\" field takes the Derivation id \
         above ({derivation_id}) — NOT the passkey's DID. The DID is already tracked \
         from step 1 and sent automatically; typing it into \"Derivation ID\" instead \
         looks up a nonexistent object and fails."
    );
    println!(
        "  Store more documents with `orbis-dev-cluster store-secret` (see --help) — \
         each one needs its own `grant` afterward, same shape as above."
    );
    if let Some(trust_endpoint) = &trust_endpoint {
        println!();
        println!("Register an object via Trust, as a real human");
        println!(
            "  This devnet's Trust relay has on-chain authority for orbis:object:store \
             (granted at startup), and Trust's own openpubkey config trusts the same \
             public Google client trust-api-client uses by default — so a real human \
             can register a document/key-derivation through Trust too, as themselves:"
        );
        println!(
            "  1) trust-api-client --api-url {trust_endpoint} auth   \
             (real interactive Google sign-in)"
        );
        println!("  2) Save a fresh request (needs jq; a used operation_id can't be reused):");
        println!(
            "       op_id=$(trust-api-client --api-url {trust_endpoint} native new-operation-id | jq -r .operation_id)"
        );
        println!(
            "       jq -n --arg id \"$op_id\" '{{operation_id: $id, object: {{kind: \"key_derivation\", \
             payload: {{ring_id: \"{ring_id}\", derivation: \"my-new-derivation\", \
             policy_id: \"{policy_id}\", resource: \"key\", permission: \"sign\"}}}}}}' \
             > store-derivation.json"
        );
        println!(
            "  3) trust-api-client --api-url {trust_endpoint} native orbis objects store-derivation.json"
        );
        println!(
            "     (grant the signed-in actor's own DID read/write on this exact \
             resource/permission first, same as the Sign/PRE grant above — \
             StoreThresholdObject itself needs no ACP grant to register, only to \
             exercise it afterward)"
        );
    }
    println!("\n{banner}");
}
