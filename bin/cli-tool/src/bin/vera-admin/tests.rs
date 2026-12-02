use super::*;
use alloy_primitives::B256;
use vera_client::ClientError;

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
fn proposal_id_is_canonical_hex_and_deterministic() {
    let id = governance_proposal_id(&manifest()).unwrap();
    assert!(is_canonical_hex_id(&id));
    assert_eq!(id, governance_proposal_id(&manifest()).unwrap());
}

#[test]
fn proposal_id_changes_with_any_defining_field() {
    let base = governance_proposal_id(&manifest()).unwrap();
    let mut changed = manifest();
    changed.expected_sequence += 1;
    assert_ne!(base, governance_proposal_id(&changed).unwrap());

    let mut changed = manifest();
    changed.expires_at += 1;
    assert_ne!(base, governance_proposal_id(&changed).unwrap());

    let mut changed = manifest();
    changed.update = serde_json::json!({"SetPssInterval": 90001});
    assert_ne!(base, governance_proposal_id(&changed).unwrap());
}

#[test]
fn install_derives_the_filename_from_content_not_the_source_filename() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = manifest();
    let manifest_path = dir.path().join("whatever-name.json");
    std::fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    let governance_base = dir.path().join("governance");

    governance_install(&manifest_path, &governance_base).unwrap();

    let expected_id = governance_proposal_id(&manifest).unwrap();
    let installed = governance_base
        .join(&manifest.ring_id)
        .join(format!("{expected_id}.json"));
    assert!(installed.exists());
    let installed: GovernanceApprovalManifest =
        serde_json::from_slice(&std::fs::read(&installed).unwrap()).unwrap();
    assert_eq!(installed.update, manifest.update);
}

#[test]
fn install_rejects_unknown_fields_and_bad_schema_version() {
    let dir = tempfile::tempdir().unwrap();
    let governance_base = dir.path().join("governance");

    let mut value = serde_json::to_value(manifest()).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert("unexpected".into(), serde_json::json!(true));
    let path = dir.path().join("unknown-field.json");
    std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(governance_install(&path, &governance_base).is_err());

    let mut bad_version = manifest();
    bad_version.schema_version = 99;
    let path = dir.path().join("bad-version.json");
    std::fs::write(&path, serde_json::to_vec(&bad_version).unwrap()).unwrap();
    assert!(governance_install(&path, &governance_base).is_err());
}

#[test]
fn submission_accepts_only_matching_id_or_exact_duplicate() {
    let id = B256::repeat_byte(7);
    assert!(accept_submission(Ok(id), id).is_ok());
    assert!(accept_submission(Ok(B256::repeat_byte(8)), id).is_err());
    assert!(accept_submission(
        Err(ClientError::Rpc {
            code: -32602,
            message: "invalid transaction: duplicate transaction".into(),
        }),
        id,
    )
    .is_ok());
    for (code, message) in [
        (-32000, "invalid transaction: duplicate transaction"),
        (-32602, "duplicate transaction"),
        (-32602, "invalid transaction: nonce too low"),
        (-32602, "invalid transaction: invalid signature"),
    ] {
        let failure = ClientError::Rpc {
            code,
            message: message.into(),
        };
        let expected = failure.to_string();
        assert_eq!(
            accept_submission(Err(failure), id).unwrap_err().to_string(),
            expected
        );
    }
    assert!(accept_submission(Err(ClientError::MissingResult), id).is_err());
}
