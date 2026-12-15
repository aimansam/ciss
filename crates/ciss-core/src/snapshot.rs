//! Binary snapshot for patch-diff analysis.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryEntry {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub format: String,
    pub arch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub tag: String,
    pub timestamp: String,
    pub directory: String,
    pub entries: Vec<BinaryEntry>,
}

pub fn hash_file(path: &Path) -> anyhow::Result<String> {
    let data = std::fs::read(path)?;
    let hash = Sha256::digest(&data);
    Ok(hash.iter().map(|b| format!("{b:02x}")).collect())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffEntry {
    pub path: String,
    pub status: DiffStatus,
    pub old_hash: Option<String>,
    pub new_hash: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiffStatus {
    Added,
    Removed,
    Modified,
    Unchanged,
}

impl std::fmt::Display for DiffStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Added => write!(f, "ADDED"),
            Self::Removed => write!(f, "REMOVED"),
            Self::Modified => write!(f, "MODIFIED"),
            Self::Unchanged => write!(f, "UNCHANGED"),
        }
    }
}

pub fn diff_snapshots(old: &Snapshot, new: &Snapshot) -> Vec<DiffEntry> {
    let old_map: HashMap<&str, &BinaryEntry> =
        old.entries.iter().map(|e| (e.path.as_str(), e)).collect();
    let new_map: HashMap<&str, &BinaryEntry> =
        new.entries.iter().map(|e| (e.path.as_str(), e)).collect();

    let mut results = Vec::new();

    for (path, new_entry) in &new_map {
        match old_map.get(path) {
            Some(old_entry) => {
                let status = if old_entry.sha256 == new_entry.sha256 {
                    DiffStatus::Unchanged
                } else {
                    DiffStatus::Modified
                };
                results.push(DiffEntry {
                    path: path.to_string(),
                    status,
                    old_hash: Some(old_entry.sha256.clone()),
                    new_hash: Some(new_entry.sha256.clone()),
                });
            }
            None => {
                results.push(DiffEntry {
                    path: path.to_string(),
                    status: DiffStatus::Added,
                    old_hash: None,
                    new_hash: Some(new_entry.sha256.clone()),
                });
            }
        }
    }

    for (path, old_entry) in &old_map {
        if !new_map.contains_key(path) {
            results.push(DiffEntry {
                path: path.to_string(),
                status: DiffStatus::Removed,
                old_hash: Some(old_entry.sha256.clone()),
                new_hash: None,
            });
        }
    }

    results.sort_by(|a, b| a.path.cmp(&b.path));
    results
}
