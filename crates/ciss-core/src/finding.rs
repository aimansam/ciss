//! A single vulnerability/observation finding produced by analysis passes.

use serde::{Deserialize, Serialize};

/// Severity levels for findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Info => "INFO",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        };
        write!(f, "{s}")
    }
}

/// A single finding from an analysis pass.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// Pass/rule identifier (e.g. "taint", "overflow", "format-string").
    pub rule: String,
    pub severity: Severity,
    /// CWE identifier when known.
    pub cwe: Option<String>,
    /// Address/offset or location descriptor.
    pub location: Option<String>,
    /// Symbol/function name when known.
    pub symbol: Option<String>,
    /// Short human-readable title.
    pub title: String,
    /// Longer description or evidence.
    pub description: String,
}

impl Finding {
    pub fn new(rule: &str, severity: Severity, title: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            rule: rule.to_string(),
            severity,
            cwe: None,
            location: None,
            symbol: None,
            title: title.into(),
            description: description.into(),
        }
    }

    pub fn with_cwe(mut self, cwe: &str) -> Self {
        self.cwe = Some(cwe.to_string());
        self
    }

    pub fn with_location(mut self, loc: impl Into<String>) -> Self {
        self.location = Some(loc.into());
        self
    }

    pub fn with_symbol(mut self, sym: impl Into<String>) -> Self {
        self.symbol = Some(sym.into());
        self
    }
}
