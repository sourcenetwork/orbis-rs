//! Lean-generated reshare test vector loader.
//!
//! `proofs/lean/ResharingTestVector.lean` emits a JSON contract (a fixed
//! 2-of-3 -> 3-of-4 resharing example, computed from `ResharingReconstruction.lean`'s
//! own proven theorems) between two sentinel lines. We run it via
//! `lake env lean --run`, slice out the JSON, and deserialize it. A Rust test
//! then drives the real `crates/crypto` reshare code on the same vector and
//! asserts its output matches — so the Lean proof and the Rust implementation
//! are checked against one shared, concrete example, not just independently.

use serde::de::DeserializeOwned;
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::{Command, Output};

/// Why the Lean contract could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum ContractError {
    #[error("failed to spawn `lake` in {dir}: {source}")]
    Spawn { dir: String, source: std::io::Error },
    #[error(
        "`lake env lean --run ResharingTestVector.lean` failed with {status}\nstdout:\n{stdout}\nstderr:\n{stderr}"
    )]
    Generator {
        status: String,
        stdout: String,
        stderr: String,
    },
    #[error("contract BEGIN marker missing")]
    MissingBegin,
    #[error("contract END marker missing")]
    MissingEnd,
    #[error("contract END marker precedes BEGIN marker")]
    MarkersReversed,
    #[error("parsing contract json:\n{json}\n{source}")]
    Parse {
        json: String,
        source: serde_json::Error,
    },
    #[error("contract value {0:?} is not of the form key=value")]
    MalformedEntry(String),
}

pub type Result<T, E = ContractError> = std::result::Result<T, E>;

pub const BEGIN: &str = "---BEGIN ORBIS LEAN RESHARE VECTOR JSON---";
pub const END: &str = "---END ORBIS LEAN RESHARE VECTOR JSON---";

pub fn lean_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("lean")
}

/// Run the Lean generator and return its full stdout.
pub fn run_generator() -> Result<String> {
    let dir = lean_dir();
    let out = Command::new("lake")
        .args(["env", "lean", "--run", "ResharingTestVector.lean"])
        .current_dir(&dir)
        .output()
        .map_err(|source| ContractError::Spawn {
            dir: dir.display().to_string(),
            source,
        })?;
    generator_stdout(out)
}

fn generator_stdout(out: Output) -> Result<String> {
    if !out.status.success() {
        return Err(ContractError::Generator {
            status: out.status.to_string(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Slice the contract JSON out of the generator's stdout.
pub fn extract_json(stdout: &str) -> Result<&str> {
    let begin = stdout.find(BEGIN).ok_or(ContractError::MissingBegin)? + BEGIN.len();
    let end = stdout.find(END).ok_or(ContractError::MissingEnd)?;
    if end < begin {
        return Err(ContractError::MarkersReversed);
    }
    Ok(stdout[begin..end].trim())
}

/// Build, run, extract, and deserialize the Lean contract.
pub fn load_contract<T>() -> Result<T>
where
    T: DeserializeOwned,
{
    let stdout = run_generator()?;
    let json = extract_json(&stdout)?;
    serde_json::from_str(json).map_err(|source| ContractError::Parse {
        json: json.to_owned(),
        source,
    })
}

#[derive(Debug, serde::Deserialize)]
pub struct ContractSnapshot {
    pub generated_by: String,
    pub values: Vec<String>,
}

impl ContractSnapshot {
    /// Parse `values` (each a `key=value` string) into a lookup map.
    pub fn as_map(&self) -> Result<HashMap<&str, &str>> {
        self.values
            .iter()
            .map(|entry| {
                entry
                    .split_once('=')
                    .ok_or_else(|| ContractError::MalformedEntry(entry.clone()))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_json_slices_between_markers() {
        let stdout = format!("noise\n{BEGIN}\n{{\"k\":1}}\n{END}\ntrailing");
        assert_eq!(extract_json(&stdout).unwrap(), "{\"k\":1}");
    }

    #[test]
    fn extract_json_errors_without_markers() {
        assert!(extract_json("no markers here").is_err());
    }

    #[test]
    fn as_map_parses_key_value_entries() {
        let snapshot = ContractSnapshot {
            generated_by: "test".to_owned(),
            values: vec!["a=1".to_owned(), "b=2,3".to_owned()],
        };
        let map = snapshot.as_map().unwrap();
        assert_eq!(map.get("a"), Some(&"1"));
        assert_eq!(map.get("b"), Some(&"2,3"));
    }

    #[test]
    fn as_map_rejects_an_entry_with_no_equals_sign() {
        let snapshot = ContractSnapshot {
            generated_by: "test".to_owned(),
            values: vec!["no-equals-sign".to_owned()],
        };
        assert!(snapshot.as_map().is_err());
    }
}
