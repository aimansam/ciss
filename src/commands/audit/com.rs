//! COM object enumeration — auto-elevate CLSIDs, writable server paths.
//!
//! Expected input (PowerShell):
//!   Get-ChildItem 'HKLM:\SOFTWARE\Classes\CLSID' | ForEach-Object {
//!     $name = $_.GetValue('')
//!     $elev = $_.OpenSubKey('Elevation')
//!     $auto = $false
//!     if ($elev) { $auto = $elev.GetValue('Enabled') -eq 1 }
//!     $srv  = $_.OpenSubKey('InProcServer32')
//!     $lsrv = $_.OpenSubKey('LocalServer32')
//!     $path = ''
//!     if ($srv)  { $path = $srv.GetValue('') }
//!     elseif ($lsrv) { $path = $lsrv.GetValue('') }
//!     if ($path -or $auto) {
//!       [PSCustomObject]@{
//!         CLSID       = $_.PSChildName
//!         Name        = $name
//!         AutoElevate = $auto
//!         ServerPath  = $path
//!       }
//!     }
//!   } | ConvertTo-Json

use super::{emit_findings, read_input};
use crate::AiOpts;
use anyhow::Result;
use ciss::core::{Finding, Severity};
use serde::Deserialize;

#[derive(Deserialize)]
struct ComRecord {
    #[serde(alias = "CLSID")]
    clsid: Option<String>,
    #[serde(alias = "Name")]
    name: Option<String>,
    #[serde(alias = "AutoElevate")]
    auto_elevate: Option<bool>,
    #[serde(alias = "ServerPath")]
    server_path: Option<String>,
}

const WRITABLE_ROOTS: &[&str] = &[
    "c:\\users\\",
    "c:\\programdata\\",
    "c:\\temp\\",
    "c:\\tmp\\",
];

// Known UAC bypass CLSIDs that have been used in the wild
const KNOWN_BYPASS_CLSIDS: &[&str] = &[
    "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}", // EventVwr/MMC
    "{D2E7025F-2709-4F10-A5A4-3FCA0D2B9D00}", // sdclt
    "{BDB57FF2-79B9-4205-9447-F5FE85F37312}", // fodhelper
    "{C090A3CE-612A-4DC5-8A63-B6892F5B4078}", // computerdefaults
    "{0A29FF9E-7F9C-4437-8B11-F424491E3931}", // slui
];

pub fn run(file: &str, opts: &AiOpts) -> Result<()> {
    let data = read_input(file)?;
    let records: Vec<ComRecord> = serde_json::from_str(&data)?;
    let mut findings = Vec::new();

    for rec in &records {
        let clsid = rec.clsid.as_deref().unwrap_or("unknown");
        let name = rec.name.as_deref().unwrap_or("");
        let auto_elevate = rec.auto_elevate.unwrap_or(false);
        let server_path = rec.server_path.as_deref().unwrap_or("");
        let display = if name.is_empty() { clsid } else { name };

        // Auto-elevate COM object with writable server path
        if auto_elevate && !server_path.is_empty() {
            let path_lower = server_path.to_ascii_lowercase();
            let in_writable = WRITABLE_ROOTS.iter().any(|r| path_lower.contains(r));

            if in_writable {
                findings.push(
                    Finding::new(
                        "audit-com-autoelevate-writable",
                        Severity::Critical,
                        format!("Auto-elevate COM with writable path: {display}"),
                        format!(
                            "CLSID {} ({}) has AutoElevate=true and server in writable location: {}. \
                             Direct UAC bypass: replace the DLL/EXE and CoCreate.",
                            clsid, display, server_path
                        ),
                    )
                    .with_cwe("CWE-269")
                    .with_location(clsid)
                    .with_symbol(display),
                );
                continue;
            }
        }

        // Known UAC bypass CLSID
        let clsid_upper = clsid.to_ascii_uppercase();
        if KNOWN_BYPASS_CLSIDS.iter().any(|k| k.to_ascii_uppercase() == clsid_upper) {
            findings.push(
                Finding::new(
                    "audit-com-known-bypass",
                    Severity::High,
                    format!("Known UAC bypass CLSID: {display}"),
                    format!(
                        "CLSID {} ({}) is a known UAC bypass vector. Server: {}",
                        clsid, display, server_path
                    ),
                )
                .with_cwe("CWE-269")
                .with_location(clsid)
                .with_symbol(display),
            );
        }

        // Auto-elevate COM objects (potential bypass targets)
        if auto_elevate {
            findings.push(
                Finding::new(
                    "audit-com-autoelevate",
                    Severity::Medium,
                    format!("Auto-elevate COM object: {display}"),
                    format!(
                        "CLSID {} ({}) has AutoElevate=true. Server: {}. \
                         Investigate for DLL side-loading or environment variable abuse.",
                        clsid, display, server_path
                    ),
                )
                .with_cwe("CWE-269")
                .with_location(clsid)
                .with_symbol(display),
            );
        }

        // COM server in writable location (non-autoelevate)
        if !auto_elevate && !server_path.is_empty() {
            let path_lower = server_path.to_ascii_lowercase();
            let in_writable = WRITABLE_ROOTS.iter().any(|r| path_lower.contains(r));
            if in_writable {
                findings.push(
                    Finding::new(
                        "audit-com-writable",
                        Severity::Low,
                        format!("COM server in writable path: {display}"),
                        format!(
                            "CLSID {} ({}) has server in writable location: {}. \
                             Useful if a privileged process CoCreates this CLSID.",
                            clsid, display, server_path
                        ),
                    )
                    .with_cwe("CWE-427")
                    .with_location(clsid)
                    .with_symbol(display),
                );
            }
        }
    }

    emit_findings(&mut findings, "com", opts)
}
