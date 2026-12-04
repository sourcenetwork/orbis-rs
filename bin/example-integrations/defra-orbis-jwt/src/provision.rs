//! One-time setup of the demo's DAC policy, schema, and `Account`/`Note`
//! documents against the freshly spawned defradb node — the `Account`
//! grouping object the "grant/revoke access to everything" flow (see
//! `policies/README.md`) grants and revokes on, and one `Note` document
//! under it to read as an agent.

use anyhow::{Context, Result};

use crate::defra::DefraClient;

pub const ACCOUNT_COLLECTION: &str = "Account";
pub const NOTE_COLLECTION: &str = "Note";

/// `account`/`note`, `parent->read` — the exact pattern from defradb.rs's
/// own Zanzibar docs (a file readable by its directory's readers, via
/// `TupleToUserset`): grant `reader` once on the `Account` object, and
/// every `Note` whose `parent` points at it becomes readable, with no
/// per-document grant. `update`/`delete` are declared but unused by this
/// demo — a resource linked to a collection via `@policy` must declare
/// them regardless (`go.acp.dac.link.bad-policy`).
///
/// Underneath, DAC is a plain Zanzibar tuple store: rows of
/// `(object, relation, subject)`. This policy only fixes the *rule* for
/// turning rows into a verdict (`note.read = reader + parent->read`); the
/// rows themselves are what `add_relationship`/`delete_relationship` in
/// `defra.rs` mutate. Provisioning below writes one row,
/// `(note:N, parent, account:A)`, and never touches it again. Granting
/// adds `(account:A, reader, actor:<did>)`; revoking deletes it. Checking
/// `note:N#read` for an actor evaluates: is there a `(note:N, reader,
/// actor)` row? (no — we never grant on the note itself) — if not, follow
/// `parent` to `account:A` and re-check `account:A#read` instead, i.e.
/// look for `(account:A, reader, actor)`. So one row, always on
/// `account:A`, decides readability for every `Note` pointing at it — the
/// rule never changes, only that one row does.
const POLICY_YAML: &str = r#"
name: defra-orbis-jwt-demo
resources:
  - name: account
    relations:
      - name: reader
        types: [actor]
    permissions:
      - name: read
        expr: reader
      - name: update
      - name: delete
  - name: note
    relations:
      - name: reader
        types: [actor]
      - name: parent
        types: [account]
    permissions:
      - name: read
        expr: reader + parent->read
      - name: update
      - name: delete
"#;

fn schema_sdl(policy_id: &str) -> String {
    format!(
        r#"
type {ACCOUNT_COLLECTION} @policy(id: "{policy_id}", resource: "account") {{
    name: String
}}

type {NOTE_COLLECTION} @policy(id: "{policy_id}", resource: "note") {{
    title: String
    body: String
}}
"#
    )
}

/// What the rest of the app needs after setup: the policy id (display
/// only) and the two documents the demo revolves around — the `Account`
/// object `/api/defra/grant`/`revoke` target, and the `Note` whose content
/// `/api/defra/read` actually fetches.
pub struct DefraSetup {
    pub policy_id: String,
    pub account_doc_id: String,
    pub note_doc_id: String,
}

pub async fn provision(defra: &DefraClient, owner_jwt: &str) -> Result<DefraSetup> {
    let policy_id = defra
        .add_policy(owner_jwt, POLICY_YAML)
        .await
        .context("add demo policy")?;
    defra
        .add_schema(owner_jwt, &schema_sdl(&policy_id))
        .await
        .context("add demo schema")?;
    let account_doc_id = defra
        .create_document(
            owner_jwt,
            ACCOUNT_COLLECTION,
            serde_json::json!({"name": "demo account"}),
        )
        .await
        .context("create Account document")?;
    let note_doc_id = defra
        .create_document(
            owner_jwt,
            NOTE_COLLECTION,
            serde_json::json!({
                "title": "Welcome",
                "body": "Readable by anyone the Account grants read access to.",
            }),
        )
        .await
        .context("create Note document")?;
    defra
        .add_relationship(
            owner_jwt,
            NOTE_COLLECTION,
            &note_doc_id,
            "parent",
            &format!("account:{account_doc_id}"),
        )
        .await
        .context("link Note to its parent Account")?;
    Ok(DefraSetup {
        policy_id,
        account_doc_id,
        note_doc_id,
    })
}
