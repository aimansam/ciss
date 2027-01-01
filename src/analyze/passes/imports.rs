//! Pass: flag dangerous imported functions.

use super::Pass;
use crate::core::{Binary, Finding, Severity};

/// Imports known to be memory-unsafe sinks.
const DANGEROUS: &[(&str, Severity, &str, &str)] = &[
    ("strcpy", Severity::High, "CWE-120", "strcpy has no bounds checking; buffer overflow risk."),
    ("strcat", Severity::High, "CWE-120", "strcat has no bounds checking; buffer overflow risk."),
    ("sprintf", Severity::High, "CWE-120", "sprintf has no bounds checking; buffer overflow risk."),
    ("vsprintf", Severity::High, "CWE-120", "vsprintf has no bounds checking; buffer overflow risk."),
    ("gets", Severity::Critical, "CWE-242", "gets is unconditionally unsafe; removed from modern libc."),
    ("scanf", Severity::Medium, "CWE-120", "scanf can overflow without width specifiers."),
    ("memcpy", Severity::Low, "CWE-119", "memcpy is safe only with correct size; verify bounds."),
    ("strncpy", Severity::Info, "CWE-120", "strncpy may not NUL-terminate; verify usage."),
    ("system", Severity::Medium, "CWE-78", "system executes a shell; command injection risk."),
    ("popen", Severity::Medium, "CWE-78", "popen executes a shell; command injection risk."),
    ("execve", Severity::Info, "CWE-78", "execve spawns a process; verify argument sanitization."),
    ("execl", Severity::Info, "CWE-78", "execl spawns a process; verify argument sanitization."),
    ("WinExec", Severity::Medium, "CWE-78", "WinExec executes a command; injection risk."),
    ("ShellExecute", Severity::Medium, "CWE-78", "ShellExecute can launch arbitrary commands."),
    ("CreateProcess", Severity::Info, "CWE-78", "CreateProcess spawns a process; verify args."),
];

pub struct ImportsPass;

impl Pass for ImportsPass {
    fn name(&self) -> &'static str {
        "imports"
    }

    fn run(&self, bin: &Binary) -> Vec<Finding> {
        let mut findings = Vec::new();

        for import in &bin.imports {
            // Import strings are "module!symbol" (PE) or bare (ELF).
            let symbol = import.split('!').last().unwrap_or(import);
            if let Some((_, sev, cwe, desc)) = DANGEROUS.iter().find(|(s, ..)| *s == symbol) {
                findings.push(
                    Finding::new("imports", *sev, format!("dangerous import: {symbol}"), *desc)
                        .with_cwe(cwe)
                        .with_symbol(import.clone()),
                );
            }
        }

        findings
    }
}
