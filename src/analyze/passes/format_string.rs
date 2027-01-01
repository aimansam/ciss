//! Pass: format string vulnerability detection via import correlation.

use super::Pass;
use crate::core::{Binary, Finding, Severity};

const PRINTF_FAMILY: &[&str] = &[
    "printf",
    "wprintf",
    "fprintf",
    "fwprintf",
    "sprintf",
    "swprintf",
    "snprintf",
    "_snprintf",
    "vprintf",
    "vfprintf",
    "vsprintf",
    "vsnprintf",
    "syslog",
    "wsprintfA",
    "wsprintfW",
    "wvsprintfA",
    "wvsprintfW",
];

const INPUT_SOURCES: &[&str] = &[
    "recv",
    "recvfrom",
    "read",
    "fread",
    "fgets",
    "ReadFile",
    "ReadFileEx",
    "WinHttpReadData",
    "InternetReadFile",
    "RegQueryValueExA",
    "RegQueryValueExW",
    "GetEnvironmentVariableA",
    "GetEnvironmentVariableW",
    "getenv",
    "WSARecv",
    "WSARecvFrom",
];

fn sym_name(import: &str) -> &str {
    import.split('!').last().unwrap_or(import)
}

pub struct FormatStringPass;

impl Pass for FormatStringPass {
    fn name(&self) -> &'static str {
        "format-string"
    }

    fn run(&self, bin: &Binary) -> Vec<Finding> {
        let mut findings = Vec::new();

        let printf_imports: Vec<&str> = bin
            .imports
            .iter()
            .filter_map(|i| {
                let name = sym_name(i);
                if PRINTF_FAMILY.contains(&name) {
                    Some(name)
                } else {
                    None
                }
            })
            .collect();

        if printf_imports.is_empty() {
            return findings;
        }

        let input_imports: Vec<&str> = bin
            .imports
            .iter()
            .filter_map(|i| {
                let name = sym_name(i);
                if INPUT_SOURCES.contains(&name) {
                    Some(name)
                } else {
                    None
                }
            })
            .collect();

        let severity = if input_imports.is_empty() {
            Severity::Low
        } else {
            Severity::High
        };

        for pf in &printf_imports {
            let desc = if input_imports.is_empty() {
                format!("Binary imports {pf}; verify format string is not user-controlled.")
            } else {
                format!(
                    "Binary imports {pf} and input sources ({}); \
                     format string vulnerability possible if input reaches format argument.",
                    input_imports
                        .iter()
                        .take(3)
                        .copied()
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };

            findings.push(
                Finding::new("format-string", severity, format!("format function: {pf}"), desc)
                    .with_cwe("CWE-134")
                    .with_symbol(pf.to_string()),
            );
        }

        findings
    }
}
