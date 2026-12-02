//! Local ring-governance approval manifests.
//!
//! An operator authorizes their node to contribute a FROST signature share
//! toward one exact, already-proposed administrative ring update by placing
//! a manifest file at `<governance_base_path>/<ring_id>/<proposal_id>.json`.
//! File *presence* is the authorization. Every reader (`load_local_approval`)
//! reads straight from disk on each call -- no cache, no watcher -- so
//! installing or removing a manifest takes effect on the very next signing
//! attempt, with no node restart. Removing one stops *future* contributions;
//! it cannot retract a signature share this node already released.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

pub const GOVERNANCE_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// A single operator's local approval for one ring-governance proposal.
///
/// `update` is kept as an untyped [`Value`] rather than a typed `RingUpdate`
/// so this module stays backend-agnostic (no native/`vera`-only dependency)
/// while still being human-readable for an operator reviewing the file
/// before placing it. Structural (not byte) equality against the signing
/// statement's own decoded update is what the signer actually checks --
/// see `sign::v0::helpers::validate_ring_state_update_statement`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernanceApprovalManifest {
    pub schema_version: u32,
    pub deployment_id: u64,
    /// Hex-encoded 32-byte deployment root.
    pub deployment_root: String,
    pub ring_id: String,
    pub expected_sequence: u64,
    /// Unix seconds; matches `RingStateUpdateStatement::expires_at`.
    pub expires_at: u64,
    pub update: Value,
}

/// `ring_id`/`proposal_id` are both canonical lowercase-hex SHA-256 ids by
/// construction (see `RingConfig::id`, and the CLI's proposal-id derivation).
/// Rejecting anything else here, before it ever reaches a path join, is what
/// keeps a caller-supplied `proposal_id` (this is reached from the publicly
/// callable `StartRingUpdate` RPC) from escaping `governance_base_path`.
fn is_canonical_hex_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Load this node's approval for one exact `(ring_id, proposal_id)`, if any.
///
/// Returns `Ok(None)` -- not an error -- when no manifest is installed, or
/// when either id isn't a canonical hex id: a missing or malformed-looking
/// request is this node abstaining, never a reportable fault by anyone.
pub fn load_local_approval(
    governance_base_path: &Path,
    ring_id: &str,
    proposal_id: &str,
) -> std::io::Result<Option<GovernanceApprovalManifest>> {
    if !is_canonical_hex_id(ring_id) || !is_canonical_hex_id(proposal_id) {
        return Ok(None);
    }
    let path = governance_base_path
        .join(ring_id)
        .join(format!("{proposal_id}.json"));
    let manifest: GovernanceApprovalManifest = match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if manifest.schema_version != GOVERNANCE_MANIFEST_SCHEMA_VERSION {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "unsupported governance manifest schema version {}",
                manifest.schema_version
            ),
        ));
    }
    Ok(Some(manifest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> GovernanceApprovalManifest {
        GovernanceApprovalManifest {
            schema_version: GOVERNANCE_MANIFEST_SCHEMA_VERSION,
            deployment_id: 9001,
            deployment_root: "00".repeat(32),
            ring_id: "a".repeat(64),
            expected_sequence: 1,
            expires_at: 1_000,
            update: serde_json::json!({"SetPssInterval": 90000}),
        }
    }

    #[test]
    fn missing_manifest_is_none_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            load_local_approval(dir.path(), &"a".repeat(64), &"b".repeat(64)).unwrap(),
            None
        );
    }

    #[test]
    fn non_canonical_ids_are_treated_as_missing() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            load_local_approval(dir.path(), "../../etc/passwd", &"b".repeat(64)).unwrap(),
            None
        );
        assert_eq!(
            load_local_approval(dir.path(), &"a".repeat(64), "not-hex").unwrap(),
            None
        );
    }

    #[test]
    fn installed_manifest_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let ring_id = "a".repeat(64);
        let proposal_id = "b".repeat(64);
        let ring_dir = dir.path().join(&ring_id);
        std::fs::create_dir_all(&ring_dir).unwrap();
        let expected = manifest();
        std::fs::write(
            ring_dir.join(format!("{proposal_id}.json")),
            serde_json::to_vec(&expected).unwrap(),
        )
        .unwrap();
        assert_eq!(
            load_local_approval(dir.path(), &ring_id, &proposal_id).unwrap(),
            Some(expected)
        );
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let ring_id = "a".repeat(64);
        let proposal_id = "b".repeat(64);
        let ring_dir = dir.path().join(&ring_id);
        std::fs::create_dir_all(&ring_dir).unwrap();
        let mut value = serde_json::to_value(manifest()).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("unexpected".into(), serde_json::json!(true));
        std::fs::write(
            ring_dir.join(format!("{proposal_id}.json")),
            serde_json::to_vec(&value).unwrap(),
        )
        .unwrap();
        assert!(load_local_approval(dir.path(), &ring_id, &proposal_id).is_err());
    }
}
