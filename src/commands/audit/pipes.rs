//! Named pipe enumeration — open pipes, their owners, impersonation settings.
//!
//! Expected input (PowerShell):
//!   [System.IO.Directory]::GetFiles('\\.\pipe\') | ForEach-Object {
//!     $name = $_ -replace '^\\\\.\\pipe\\',''
//!     try {
//!       $acl = Get-Acl "\\.\pipe\$name" -ErrorAction Stop
//!       [PSCustomObject]@{
//!         Name  = $name
//!         Owner = $acl.Owner
//!         SDDL  = $acl.Sddl
//!       }
//!     } catch {
//!       [PSCustomObject]@{ Name = $name; Owner = 'unknown'; SDDL = '' }
//!     }
//!   } | ConvertTo-Json

use super::{emit_findings, read_input};
use crate::AiOpts;
use anyhow::Result;
use ciss::core::{Finding, Severity};
use serde::Deserialize;

#[derive(Deserialize)]
struct PipeRecord {
    #[serde(alias = "Name")]
    name: Option<String>,
    #[serde(alias = "Owner")]
    owner: Option<String>,
    #[serde(alias = "SDDL")]
    sddl: Option<String>,
}

// Pipes known to be interesting for impersonation attacks
const INTERESTING_PIPES: &[(&str, &str)] = &[
    ("spoolss", "Print Spooler — PrintSpoofer/SpoolFool target"),
    ("efsrpc", "EFS RPC — EfsPotato/PetitPotam target"),
    ("lsarpc", "LSA RPC — authentication relay target"),
    ("samr", "SAM RPC — user enumeration"),
    ("netlogon", "Netlogon — ZeroLogon-related"),
    ("wkssvc", "Workstation service — relay target"),
    ("atsvc", "Task Scheduler — remote task creation"),
    ("browser", "Computer Browser — relay target"),
    ("srvsvc", "Server Service — PsExec-style execution"),
    ("svcctl", "Service Control Manager — remote service manipulation"),
    ("winreg", "Remote Registry — registry read/write"),
    ("msagent", "Microsoft Agent — older impersonation vector"),
];

const DANGEROUS_SIDS: &[(&str, &str)] = &[
    ("S-1-1-0", "Everyone"),
    ("S-1-5-7", "ANONYMOUS LOGON"),
    ("S-1-5-11", "Authenticated Users"),
    ("WD", "Everyone"),
    ("AN", "ANONYMOUS LOGON"),
    ("AU", "Authenticated Users"),
    ("BU", "Users"),
];

pub fn run(file: &str, opts: &AiOpts) -> Result<()> {
    let data = read_input(file)?;
    let records: Vec<PipeRecord> = serde_json::from_str(&data)?;
    let mut findings = Vec::new();

    for rec in &records {
        let name = match &rec.name {
            Some(n) => n,
            None => continue,
        };
        let owner = rec.owner.as_deref().unwrap_or("unknown");
        let sddl = rec.sddl.as_deref().unwrap_or("");
        let name_lower = name.to_ascii_lowercase();

        let is_system_owned = owner.contains("SYSTEM")
            || owner.contains("TrustedInstaller")
            || owner.contains("S-1-5-18");

        // Known interesting pipes
        for (pipe_pattern, desc) in INTERESTING_PIPES {
            if name_lower.contains(pipe_pattern) {
                findings.push(
                    Finding::new(
                        "audit-pipe-interesting",
                        Severity::Medium,
                        format!("Interesting pipe: {name}"),
                        format!(
                            "Pipe '\\\\\\\\.\\ pipe\\\\{}' is present. {}. Owner: {}",
                            name, desc, owner
                        ),
                    )
                    .with_location(name)
                    .with_symbol(name),
                );
                break;
            }
        }

        // SYSTEM-owned pipes with lax ACLs
        if is_system_owned && !sddl.is_empty() {
            for (sid, sid_name) in DANGEROUS_SIDS {
                if sddl.contains(sid) {
                    // Check for GenericAll, GenericWrite, or write-related permissions
                    // In pipe SDDLs: GA=GenericAll, GW=GenericWrite, 0x1f01ff=PIPE_ALL_ACCESS
                    let suspect_write = sddl.contains("GA")
                        || sddl.contains("GW")
                        || sddl.contains("0x1f01ff")
                        || sddl.contains("CC");  // CreateChild/Connect

                    if suspect_write {
                        findings.push(
                            Finding::new(
                                "audit-pipe-lax-acl",
                                Severity::High,
                                format!("SYSTEM pipe writable by {sid_name}: {name}"),
                                format!(
                                    "Pipe '{}' owned by {} grants write/connect to {}. \
                                     Potential impersonation target: connect and impersonate the server's token.",
                                    name, owner, sid_name
                                ),
                            )
                            .with_cwe("CWE-250")
                            .with_location(name)
                            .with_symbol(name),
                        );
                        break;
                    }
                }
            }
        }

        // Custom/non-standard SYSTEM pipes (not in known list)
        if is_system_owned {
            let is_known = INTERESTING_PIPES
                .iter()
                .any(|(p, _)| name_lower.contains(p));
            let is_standard = name_lower.starts_with("msftedit")
                || name_lower.starts_with("winsock")
                || name_lower.starts_with("ntsvcs")
                || name_lower.starts_with("protected_storage");

            if !is_known && !is_standard && !name_lower.starts_with("\\") {
                findings.push(
                    Finding::new(
                        "audit-pipe-system",
                        Severity::Low,
                        format!("SYSTEM-owned pipe: {name}"),
                        format!(
                            "Pipe '{}' is owned by {}. Investigate for impersonation potential.",
                            name, owner
                        ),
                    )
                    .with_location(name)
                    .with_symbol(name),
                );
            }
        }
    }

    emit_findings(&mut findings, "pipes", opts)
}
