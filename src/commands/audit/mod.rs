//! `ciss audit` — audit Windows system state from exported data.
//!
//! Each subcommand parses JSON exported by a PowerShell one-liner on the target
//! and emits findings in the standard ciss format.

pub mod com;
pub mod pipes;
pub mod registry;
pub mod services;
pub mod tasks;
pub mod tokens;

use crate::commands::scan::{finding_to_compact, severity_char};
use crate::AiOpts;
use anyhow::Result;
use ciss::core::{Finding, Severity};
use std::collections::HashMap;

pub fn read_input(file: &str) -> Result<String> {
    if file == "-" {
        let mut buf = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)?;
        Ok(buf)
    } else {
        Ok(std::fs::read_to_string(file)?)
    }
}

pub fn emit_findings(findings: &mut Vec<Finding>, audit_type: &str, opts: &AiOpts) -> Result<()> {
    let min_sev = crate::commands::severity_from_min(opts.min_severity);
    findings.retain(|f| {
        crate::commands::severity_rank(&f.severity)
            >= crate::commands::severity_rank(&min_sev)
    });

    if opts.ai {
        findings.retain(|f| f.severity != Severity::Info);
        findings.sort_by(|a, b| {
            crate::commands::severity_rank(&b.severity)
                .cmp(&crate::commands::severity_rank(&a.severity))
        });

        let mut severity_counts: HashMap<&str, usize> = HashMap::new();
        for f in findings.iter() {
            *severity_counts.entry(severity_char(&f.severity)).or_default() += 1;
        }

        let compact: Vec<serde_json::Value> =
            findings.iter().map(finding_to_compact).collect();

        let out = serde_json::json!({
            "audit": audit_type,
            "total": findings.len(),
            "severity": severity_counts,
            "findings": compact,
        });
        println!("{}", serde_json::to_string(&out)?);
    } else {
        println!("Audit: {audit_type}");
        println!("Findings: {}\n", findings.len());
        for f in findings.iter() {
            let loc = f.location.as_deref().unwrap_or("-");
            let cwe = f.cwe.as_deref().unwrap_or("-");
            println!("[{}] {} ({})", f.severity, f.title, f.rule);
            println!("    CWE: {cwe}  loc: {loc}");
            println!("    {}", f.description);
            println!();
        }
    }
    Ok(())
}
