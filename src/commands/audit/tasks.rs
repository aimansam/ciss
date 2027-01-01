//! Scheduled task audit — task permissions, command paths, DLL locations.
//!
//! Expected input (PowerShell):
//!   Get-ScheduledTask | ForEach-Object {
//!     [PSCustomObject]@{
//!       TaskName = $_.TaskName
//!       TaskPath = $_.TaskPath
//!       State    = $_.State.ToString()
//!       Principal = $_.Principal.UserId
//!       RunLevel  = $_.Principal.RunLevel.ToString()
//!       Actions  = @($_.Actions | ForEach-Object {
//!         [PSCustomObject]@{
//!           Execute   = $_.Execute
//!           Arguments = $_.Arguments
//!           WorkingDirectory = $_.WorkingDirectory
//!         }
//!       })
//!     }
//!   } | ConvertTo-Json -Depth 3

use super::{emit_findings, read_input};
use crate::AiOpts;
use anyhow::Result;
use ciss::core::{Finding, Severity};
use serde::{Deserialize, Deserializer};

#[derive(Deserialize)]
#[allow(dead_code)]
struct TaskRecord {
    #[serde(alias = "TaskName")]
    task_name: Option<String>,
    #[serde(alias = "TaskPath")]
    task_path: Option<String>,
    #[serde(alias = "State")]
    state: Option<String>,
    #[serde(alias = "Principal")]
    principal: Option<String>,
    #[serde(alias = "RunLevel")]
    run_level: Option<String>,
    #[serde(alias = "Actions", deserialize_with = "deserialize_actions", default)]
    actions: Vec<TaskAction>,
}

fn deserialize_actions<'de, D>(deserializer: D) -> Result<Vec<TaskAction>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(TaskAction),
        Many(Vec<TaskAction>),
    }

    match Option::<OneOrMany>::deserialize(deserializer)? {
        Some(OneOrMany::One(a)) => Ok(vec![a]),
        Some(OneOrMany::Many(v)) => Ok(v),
        None => Ok(vec![]),
    }
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct TaskAction {
    #[serde(alias = "Execute")]
    execute: Option<String>,
    #[serde(alias = "Arguments")]
    arguments: Option<String>,
    #[serde(alias = "WorkingDirectory")]
    working_directory: Option<String>,
}

const WRITABLE_ROOTS: &[&str] = &[
    "c:\\users\\",
    "c:\\programdata\\",
    "c:\\temp\\",
    "c:\\tmp\\",
];

pub fn run(file: &str, opts: &AiOpts) -> Result<()> {
    let data = read_input(file)?;
    let records: Vec<TaskRecord> = serde_json::from_str(&data)?;
    let mut findings = Vec::new();

    for task in &records {
        let name = task.task_name.as_deref().unwrap_or("unknown");
        let path = task.task_path.as_deref().unwrap_or("");
        let full_name = format!("{}{}", path, name);
        let principal = task.principal.as_deref().unwrap_or("");
        let run_level = task.run_level.as_deref().unwrap_or("");

        let is_system = principal.eq_ignore_ascii_case("system")
            || principal.eq_ignore_ascii_case("local system")
            || principal.eq_ignore_ascii_case("nt authority\\system")
            || principal.contains("S-1-5-18");

        let is_elevated = run_level.contains("Highest")
            || run_level.contains("highest")
            || run_level.eq_ignore_ascii_case("highestavailable");

        if task.actions.is_empty() {
            continue;
        }

        for action in &task.actions {
            let exe = match &action.execute {
                Some(e) if !e.is_empty() => e,
                _ => continue,
            };

            let exe_lower = exe.to_ascii_lowercase();

            // Unquoted task executable with spaces
            if !exe.starts_with('"') && exe.contains(' ') {
                let sev = if is_system { Severity::High } else { Severity::Medium };
                findings.push(
                    Finding::new(
                        "audit-task-unquoted",
                        sev,
                        format!("Unquoted task path: {name}"),
                        format!(
                            "Task '{}' has unquoted executable with spaces: {}. Principal: {}",
                            full_name, exe, principal
                        ),
                    )
                    .with_cwe("CWE-428")
                    .with_location(&full_name)
                    .with_symbol(name),
                );
            }

            // Task executable in writable directory
            let in_writable = WRITABLE_ROOTS.iter().any(|r| exe_lower.contains(r));
            if in_writable && is_system {
                findings.push(
                    Finding::new(
                        "audit-task-writable",
                        Severity::High,
                        format!("SYSTEM task in writable path: {name}"),
                        format!(
                            "Task '{}' runs as SYSTEM with executable in writable location: {}",
                            full_name, exe
                        ),
                    )
                    .with_cwe("CWE-276")
                    .with_location(&full_name)
                    .with_symbol(name),
                );
            }

            // Working directory in writable location (DLL search order)
            if let Some(wd) = &action.working_directory {
                let wd_lower = wd.to_ascii_lowercase();
                let wd_writable = WRITABLE_ROOTS.iter().any(|r| wd_lower.contains(r));
                if wd_writable && (is_system || is_elevated) {
                    findings.push(
                        Finding::new(
                            "audit-task-writable-workdir",
                            Severity::Medium,
                            format!("Task working dir writable: {name}"),
                            format!(
                                "Task '{}' (runs as {}) has working directory in writable location: {}. \
                                 DLL search order hijacking possible.",
                                full_name, principal, wd
                            ),
                        )
                        .with_cwe("CWE-427")
                        .with_location(&full_name)
                        .with_symbol(name),
                    );
                }
            }

            // Elevated task (potential UAC bypass vector)
            if is_elevated && !is_system {
                findings.push(
                    Finding::new(
                        "audit-task-elevated",
                        Severity::Low,
                        format!("Elevated task: {name}"),
                        format!(
                            "Task '{}' runs with HighestAvailable as '{}': {}",
                            full_name, principal, exe
                        ),
                    )
                    .with_location(&full_name)
                    .with_symbol(name),
                );
            }
        }
    }

    emit_findings(&mut findings, "tasks", opts)
}
