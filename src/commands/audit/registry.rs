//! Registry ACL scan — check permissions on HKLM service/driver keys.
//!
//! Expected input (PowerShell):
//!   Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
//!     ForEach-Object {
//!       $acl = Get-Acl $_.PSPath
//!       [PSCustomObject]@{
//!         Key    = $_.Name
//!         SDDL   = $acl.Sddl
//!         Access = $acl.AccessToString
//!       }
//!     } | ConvertTo-Json

use super::{emit_findings, read_input};
use crate::AiOpts;
use anyhow::Result;
use ciss::core::{Finding, Severity};
use serde::Deserialize;

#[derive(Deserialize)]
struct RegRecord {
    #[serde(alias = "Key")]
    key: Option<String>,
    #[serde(alias = "SDDL")]
    sddl: Option<String>,
    #[serde(alias = "Access")]
    access: Option<String>,
}

const DANGEROUS_SIDS: &[(&str, &str)] = &[
    ("S-1-1-0", "Everyone"),
    ("S-1-5-11", "Authenticated Users"),
    ("S-1-5-32-545", "Users"),
    ("BU", "Users"),
    ("AU", "Authenticated Users"),
    ("WD", "Everyone"),
];

const WRITE_PERMS: &[&str] = &[
    "WriteKey",
    "FullControl",
    "SetValue",
    "CreateSubKey",
    "WriteDAC",
    "WriteOwner",
    "GenericWrite",
    "GenericAll",
    "KEY_WRITE",
    "KEY_ALL_ACCESS",
];

pub fn run(file: &str, opts: &AiOpts) -> Result<()> {
    let data = read_input(file)?;
    let records: Vec<RegRecord> = serde_json::from_str(&data)?;
    let mut findings = Vec::new();

    for rec in &records {
        let key = rec.key.as_deref().unwrap_or("unknown");
        let short_key = key.rsplit('\\').next().unwrap_or(key);

        // Check SDDL for dangerous SID + write permission combos
        if let Some(sddl) = &rec.sddl {
            for (sid, sid_name) in DANGEROUS_SIDS {
                if sddl.contains(sid) {
                    // Check if the ACE grants write access
                    // SDDL ACE format: (type;flags;rights;object_guid;inherit;sid)
                    // Write rights in SDDL: KW (KEY_WRITE), KA (KEY_ALL_ACCESS), GA (GENERIC_ALL), GW (GENERIC_WRITE)
                    let has_write = sddl.contains(&format!("KA;{}", sid))
                        || sddl.contains(&format!("KW;{}", sid))
                        || sddl.contains(&format!("GA;{}", sid))
                        || sddl.contains(&format!("GW;{}", sid))
                        || sddl.contains(&format!("KA;;;{}", sid))
                        || sddl.contains(&format!("KW;;;{}", sid))
                        || sddl.contains(&format!("GA;;;{}", sid))
                        || sddl.contains(&format!("GW;;;{}", sid));

                    if has_write {
                        let sev = if *sid_name == "Everyone" {
                            Severity::High
                        } else {
                            Severity::Medium
                        };
                        findings.push(
                            Finding::new(
                                "audit-reg-acl",
                                sev,
                                format!("Writable service key: {short_key}"),
                                format!(
                                    "Registry key '{}' grants write access to {}. \
                                     An attacker could modify the service's ImagePath to execute arbitrary code.",
                                    key, sid_name
                                ),
                            )
                            .with_cwe("CWE-732")
                            .with_location(key)
                            .with_symbol(short_key),
                        );
                    }
                }
            }
        }

        // Parse human-readable Access string line by line
        // Format: "BUILTIN\Users Allow  ReadKey\nBUILTIN\Administrators Allow  FullControl"
        if let Some(access) = &rec.access {
            let dangerous_principals = [
                ("everyone", "Everyone"),
                ("authenticated users", "Authenticated Users"),
                ("builtin\\users", "Users"),
            ];
            for line in access.lines() {
                let line_lower = line.to_ascii_lowercase();
                for (pattern, label) in &dangerous_principals {
                    if line_lower.contains(pattern) {
                        let has_write = WRITE_PERMS
                            .iter()
                            .any(|p| line_lower.contains(&p.to_ascii_lowercase()));
                        if has_write {
                            findings.push(
                                Finding::new(
                                    "audit-reg-acl-access",
                                    Severity::High,
                                    format!("Writable service key: {short_key}"),
                                    format!(
                                        "Registry key '{}': {} has write access: {}",
                                        key, label, line.trim()
                                    ),
                                )
                                .with_cwe("CWE-732")
                                .with_location(key)
                                .with_symbol(short_key),
                            );
                        }
                        break;
                    }
                }
            }
        }
    }

    emit_findings(&mut findings, "registry", opts)
}
