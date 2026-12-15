//! Unified analysis report shared across crates.

use crate::binary::Binary;
use crate::checksec::ChecksecReport;
use crate::format::BinaryFormat;
use serde::{Deserialize, Serialize};

/// Top-level machine-readable report emitted by ciss.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub path: String,
    pub format: String,
    pub arch: String,
    pub entry_point: Option<u64>,
    pub size: u64,
    pub section_count: usize,
    pub checksec: ChecksecReport,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
    /// Findings from the analysis passes (populated by ciss-analyze).
    #[serde(default)]
    pub findings: Vec<crate::finding::Finding>,
}

impl Report {
    pub fn from_binary(bin: &Binary) -> Self {
        Self {
            path: bin.path.clone(),
            format: bin.format.to_string(),
            arch: bin.arch.clone(),
            entry_point: bin.entry_point,
            size: bin.size,
            section_count: bin.section_count,
            checksec: bin.checksec.clone(),
            imports: bin.imports.clone(),
            exports: bin.exports.clone(),
            findings: vec![],
        }
    }
}

impl BinaryFormat {
    pub fn to_str(&self) -> &'static str {
        match self {
            Self::Pe => "PE",
            Self::Elf => "ELF",
            Self::MachO => "Mach-O",
            Self::Raw => "RAW",
        }
    }
}
