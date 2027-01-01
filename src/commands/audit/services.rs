//! Service path audit — unquoted paths, writable directories, DLL search order.
//!
//! Expected input (PowerShell):
//!   Get-CimInstance Win32_Service |
//!     Select-Object Name,DisplayName,PathName,StartMode,State,StartName |
//!     ConvertTo-Json

use super::{emit_findings, read_input};
use crate::AiOpts;
use anyhow::Result;
use ciss::core::{Finding, Severity};
use serde::Deserialize;

#[derive(Deserialize)]
#[allow(dead_code)]
struct ServiceRecord {
    #[serde(alias = "Name")]
    name: Option<String>,
    #[serde(alias = "DisplayName")]
    display_name: Option<String>,
    #[serde(alias = "PathName")]
    path_name: Option<String>,
    #[serde(alias = "StartMode")]
    start_mode: Option<String>,
    #[serde(alias = "State")]
    state: Option<String>,
    #[serde(alias = "StartName")]
    start_name: Option<String>,
}

const WRITABLE_ROOTS: &[&str] = &[
    "c:\\users\\",
    "c:\\programdata\\",
    "c:\\temp\\",
    "c:\\tmp\\",
];

pub fn run(file: &str, opts: &AiOpts) -> Result<()> {
    let data = read_input(file)?;
    let records: Vec<ServiceRecord> = serde_json::from_str(&data)?;
    let mut findings = Vec::new();

    for svc in &records {
        let svc_name = svc.name.as_deref().unwrap_or("unknown");
        let path = match &svc.path_name {
            Some(p) if !p.is_empty() => p.clone(),
            _ => continue,
        };
        let run_as = svc.start_name.as_deref().unwrap_or("");
        let is_system = run_as.eq_ignore_ascii_case("localsystem")
            || run_as.eq_ignore_ascii_case("local system")
            || run_as.eq_ignore_ascii_case("nt authority\\system");

        // Unquoted service path with spaces
        if !path.starts_with('"') && !path.starts_with('\'') {
            let exe_part = path.split_once(" /")
                .or_else(|| path.split_once(" -"))
                .map(|(p, _)| p)
                .unwrap_or(&path);
            if exe_part.contains(' ') {
                let sev = if is_system { Severity::High } else { Severity::Medium };
                findings.push(
                    Finding::new(
                        "audit-svc-unquoted",
                        sev,
                        format!("Unquoted service path: {svc_name}"),
                        format!(
                            "Service '{}' has unquoted path with spaces: {}. Runs as: {}",
                            svc_name, path, run_as
                        ),
                    )
                    .with_cwe("CWE-428")
                    .with_location(&path)
                    .with_symbol(svc_name),
                );
            }
        }

        // Service binary in potentially writable directory
        let path_lower = path.to_ascii_lowercase();
        let in_writable = WRITABLE_ROOTS.iter().any(|r| path_lower.contains(r));
        if in_writable {
            let sev = if is_system { Severity::High } else { Severity::Medium };
            findings.push(
                Finding::new(
                    "audit-svc-writable-path",
                    sev,
                    format!("Service in writable location: {svc_name}"),
                    format!(
                        "Service '{}' binary is in a potentially writable directory: {}. Runs as: {}",
                        svc_name, path, run_as
                    ),
                )
                .with_cwe("CWE-276")
                .with_location(&path)
                .with_symbol(svc_name),
            );
        }

        // Non-standard service binary paths (not in System32/SysWOW64/Program Files)
        let standard = path_lower.contains("\\system32\\")
            || path_lower.contains("\\syswow64\\")
            || path_lower.contains("\\program files\\")
            || path_lower.contains("\\program files (x86)\\");
        if !standard && is_system {
            findings.push(
                Finding::new(
                    "audit-svc-nonstandard",
                    Severity::Low,
                    format!("SYSTEM service in non-standard path: {svc_name}"),
                    format!(
                        "Service '{}' runs as SYSTEM from non-standard location: {}",
                        svc_name, path
                    ),
                )
                .with_location(&path)
                .with_symbol(svc_name),
            );
        }
    }

    emit_findings(&mut findings, "services", opts)
}
