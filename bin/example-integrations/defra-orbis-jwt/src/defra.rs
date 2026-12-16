//! Minimal HTTP client for the real defradb node this app spawns and
//! auto-provisions — just the handful of calls this demo needs: add a DAC
//! policy, add a schema, create a document, add/delete a document ACP
//! relationship, and read a document (optionally as an authenticated
//! identity). Everything else about running defradb (P2P, GraphQL,
//! storage) is out of scope; see `provision.rs` for what this app actually
//! provisions with these calls.

use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use serde_json::Value;

pub struct DefraClient {
    base_url: String,
    http: reqwest::Client,
}

#[derive(Deserialize)]
struct PolicyAddResponse {
    #[serde(rename = "PolicyID")]
    policy_id: String,
}

#[derive(Deserialize)]
struct RelationshipAddResponse {
    #[serde(rename = "ExistedAlready")]
    existed_already: bool,
}

#[derive(Deserialize)]
struct RelationshipDeleteResponse {
    #[serde(rename = "RecordFound")]
    record_found: bool,
}

impl DefraClient {
    pub fn new(base_url: String) -> Self {
        Self {
            base_url,
            http: reqwest::Client::new(),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}/api/v0{path}", self.base_url)
    }

    /// Polls `GET /collections` until it answers (or `timeout` elapses) —
    /// the same "is the HTTP server actually accepting connections yet"
    /// check `orbis-dev-cluster`'s own `wait_for_nodes_ready` does for
    /// orbis-node, just over a plain HTTP client instead of gRPC.
    pub async fn wait_until_ready(&self, timeout: Duration) -> Result<()> {
        tokio::time::timeout(timeout, async {
            loop {
                if self.http.get(self.url("/collections")).send().await.is_ok() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .map_err(|_| anyhow!("defradb did not become ready within {timeout:?}"))
    }

    pub async fn add_policy(&self, owner_jwt: &str, policy_yaml: &str) -> Result<String> {
        let response = self
            .http
            .post(self.url("/acp/document/policy"))
            .header("content-type", "text/plain")
            .bearer_auth(owner_jwt)
            .body(policy_yaml.to_string())
            .send()
            .await
            .context("add policy: request failed")?;
        let body: PolicyAddResponse = check_ok(response).await.context("add policy")?;
        Ok(body.policy_id)
    }

    pub async fn add_schema(&self, owner_jwt: &str, sdl: &str) -> Result<()> {
        let response = self
            .http
            .post(self.url("/collections"))
            .header("content-type", "text/plain")
            .bearer_auth(owner_jwt)
            .body(sdl.to_string())
            .send()
            .await
            .context("add schema: request failed")?;
        let _: Value = check_ok(response).await.context("add schema")?;
        Ok(())
    }

    pub async fn create_document(
        &self,
        owner_jwt: &str,
        collection: &str,
        fields: Value,
    ) -> Result<String> {
        let response = self
            .http
            .post(self.url(&format!("/collections/{collection}")))
            .bearer_auth(owner_jwt)
            .json(&fields)
            .send()
            .await
            .context("create document: request failed")?;
        let ids: Vec<String> = check_ok(response).await.context("create document")?;
        ids.into_iter()
            .next()
            .ok_or_else(|| anyhow!("create document: empty response"))
    }

    pub async fn add_relationship(
        &self,
        owner_jwt: &str,
        collection: &str,
        doc_id: &str,
        relation: &str,
        actor: &str,
    ) -> Result<bool> {
        let response = self
            .http
            .post(self.url("/acp/document/relationship"))
            .bearer_auth(owner_jwt)
            .json(&relationship_body(collection, doc_id, relation, actor))
            .send()
            .await
            .context("add relationship: request failed")?;
        let body: RelationshipAddResponse = check_ok(response).await.context("add relationship")?;
        Ok(body.existed_already)
    }

    pub async fn delete_relationship(
        &self,
        owner_jwt: &str,
        collection: &str,
        doc_id: &str,
        relation: &str,
        actor: &str,
    ) -> Result<bool> {
        let response = self
            .http
            .delete(self.url("/acp/document/relationship"))
            .bearer_auth(owner_jwt)
            .json(&relationship_body(collection, doc_id, relation, actor))
            .send()
            .await
            .context("delete relationship: request failed")?;
        let body: RelationshipDeleteResponse =
            check_ok(response).await.context("delete relationship")?;
        Ok(body.record_found)
    }

    /// Reads a document, as `jwt` if given (anonymous otherwise). Returns
    /// the raw status and body either way — an ACP denial is a normal,
    /// expected *result* this demo exists to show, not a Rust error.
    pub async fn get_document(
        &self,
        jwt: Option<&str>,
        collection: &str,
        doc_id: &str,
    ) -> Result<(u16, Value)> {
        let mut request = self
            .http
            .get(self.url(&format!("/collections/{collection}/document/{doc_id}")));
        if let Some(jwt) = jwt {
            request = request.bearer_auth(jwt);
        }
        let response = request
            .send()
            .await
            .context("read document: request failed")?;
        let status = response.status().as_u16();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        Ok((status, body))
    }
}

/// Matches `crates/surfaces/http/src/handlers/acp.rs`'s actual
/// `DocRelationshipRequest` (confirmed by reading it directly — the
/// OpenAPI spec this file otherwise follows is Go-flavored and names these
/// fields differently, `CollectionName`/`DocID`/`TargetActor`, which this
/// node's own deserializer rejects).
fn relationship_body(collection: &str, doc_id: &str, relation: &str, actor: &str) -> Value {
    serde_json::json!({
        "collection": collection,
        "docID": doc_id,
        "relation": relation,
        "actor": actor,
    })
}

async fn check_ok<T: serde::de::DeserializeOwned>(response: reqwest::Response) -> Result<T> {
    let status = response.status();
    let text = response.text().await.context("read response body")?;
    if !status.is_success() {
        return Err(anyhow!("defradb returned {status}: {text}"));
    }
    serde_json::from_str(&text).with_context(|| format!("parse response body: {text}"))
}
