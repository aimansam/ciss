//! Token/privilege enumeration — what privileges the current user has.
//!
//! Expected input (PowerShell):
//!   whoami /priv /fo csv | ConvertFrom-Csv | ConvertTo-Json
//!
//! Produces JSON like:
//!   [{"Privilege Name":"SeDebugPrivilege","Description":"...","State":"Disabled"},...]

use super::{emit_findings, read_input};
use crate::AiOpts;
use anyhow::Result;
use ciss::core::{Finding, Severity};
use serde::Deserialize;

#[derive(Deserialize)]
#[allow(dead_code)]
struct PrivilegeRecord {
    #[serde(alias = "Privilege Name", alias = "privilege_name", alias = "PrivilegeName")]
    privilege_name: Option<String>,
    #[serde(alias = "Description", alias = "description")]
    description: Option<String>,
    #[serde(alias = "State", alias = "state")]
    state: Option<String>,
}

struct PrivInfo {
    name: &'static str,
    severity: Severity,
    desc: &'static str,
    cwe: &'static str,
}

const DANGEROUS_PRIVS: &[PrivInfo] = &[
    PrivInfo {
        name: "SeTcbPrivilege",
        severity: Severity::Critical,
        desc: "Act as part of the operating system — full SYSTEM-level access",
        cwe: "CWE-250",
    },
    PrivInfo {
        name: "SeDebugPrivilege",
        severity: Severity::High,
        desc: "Debug any process — read/write memory of SYSTEM processes, inject code",
        cwe: "CWE-250",
    },
    PrivInfo {
        name: "SeImpersonatePrivilege",
        severity: Severity::High,
        desc: "Impersonate tokens — potato-family attacks to SYSTEM (JuicyPotato, PrintSpoofer)",
        cwe: "CWE-250",
    },
    PrivInfo {
        name: "SeAssignPrimaryTokenPrivilege",
        severity: Severity::High,
        desc: "Assign primary token — create processes as other users",
        cwe: "CWE-250",
    },
    PrivInfo {
        name: "SeLoadDriverPrivilege",
        severity: Severity::High,
        desc: "Load kernel drivers — load vulnerable driver for kernel code execution",
        cwe: "CWE-250",
    },
    PrivInfo {
        name: "SeBackupPrivilege",
        severity: Severity::Medium,
        desc: "Read any file — bypass ACLs to read SAM/SYSTEM hives for credential extraction",
        cwe: "CWE-732",
    },
    PrivInfo {
        name: "SeRestorePrivilege",
        severity: Severity::Medium,
        desc: "Write any file — bypass ACLs to overwrite system binaries or DLLs",
        cwe: "CWE-732",
    },
    PrivInfo {
        name: "SeTakeOwnershipPrivilege",
        severity: Severity::Medium,
        desc: "Take ownership of any object — change ACLs on protected registry keys/files",
        cwe: "CWE-732",
    },
    PrivInfo {
        name: "SeCreateTokenPrivilege",
        severity: Severity::High,
        desc: "Create arbitrary tokens — forge tokens with any privileges",
        cwe: "CWE-250",
    },
    PrivInfo {
        name: "SeMachineAccountPrivilege",
        severity: Severity::Low,
        desc: "Add workstations to domain — useful for relay/delegation attacks",
        cwe: "CWE-269",
    },
    PrivInfo {
        name: "SeManageVolumePrivilege",
        severity: Severity::Medium,
        desc: "Manage volumes — arbitrary file write via volume operations",
        cwe: "CWE-732",
    },
    PrivInfo {
        name: "SeRelabelPrivilege",
        severity: Severity::Medium,
        desc: "Modify object labels — bypass mandatory integrity controls",
        cwe: "CWE-732",
    },
];

pub fn run(file: &str, opts: &AiOpts) -> Result<()> {
    let data = read_input(file)?;
    let records: Vec<PrivilegeRecord> = serde_json::from_str(&data)?;
    let mut findings = Vec::new();

    for rec in &records {
        let priv_name = match &rec.privilege_name {
            Some(n) => n,
            None => continue,
        };
        let state = rec.state.as_deref().unwrap_or("Unknown");

        if let Some(info) = DANGEROUS_PRIVS.iter().find(|p| p.name.eq_ignore_ascii_case(priv_name)) {
            let enabled = state.eq_ignore_ascii_case("enabled");
            let sev = if enabled { info.severity } else {
                // Disabled but present — still exploitable via AdjustTokenPrivileges
                match info.severity {
                    Severity::Critical => Severity::High,
                    Severity::High => Severity::Medium,
                    _ => Severity::Low,
                }
            };

            findings.push(
                Finding::new(
                    "audit-token-priv",
                    sev,
                    format!("{} ({})", priv_name, if enabled { "ENABLED" } else { "disabled" }),
                    format!(
                        "User has {}: {}. State: {}. {}",
                        priv_name,
                        info.desc,
                        state,
                        if !enabled {
                            "Can be enabled via AdjustTokenPrivileges if process has the token."
                        } else {
                            "Currently active."
                        }
                    ),
                )
                .with_cwe(info.cwe)
                .with_symbol(priv_name),
            );
        }
    }

    emit_findings(&mut findings, "tokens", opts)
}
