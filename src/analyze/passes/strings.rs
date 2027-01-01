//! Pass: flag suspicious strings (URLs, IPs, shell commands, creds).

use super::Pass;
use crate::core::{Binary, Finding, Severity};

pub struct StringsPass;

impl Pass for StringsPass {
    fn name(&self) -> &'static str {
        "strings"
    }

    fn run(&self, bin: &Binary) -> Vec<Finding> {
        let mut findings = Vec::new();

        for s in bin.strings(6) {
            let lower = s.to_ascii_lowercase();

            if lower.starts_with("http://") || lower.starts_with("https://") {
                findings.push(
                    Finding::new("strings", Severity::Info, "embedded URL", format!("URL: {s}"))
                        .with_location(format!("string \"{s}\"")),
                );
                continue;
            }

            if looks_like_ipv4(&s) {
                findings.push(
                    Finding::new("strings", Severity::Info, "embedded IPv4 address", format!("IP: {s}"))
                        .with_location(format!("string \"{s}\"")),
                );
                continue;
            }

            let shell_hints = ["/bin/sh", "/bin/bash", "cmd.exe", "powershell", "wget ", "curl ", "nc -"];
            if shell_hints.iter().any(|h| lower.contains(h)) {
                findings.push(
                    Finding::new("strings", Severity::Medium, "suspicious shell command", format!("string: {s}"))
                        .with_cwe("CWE-78")
                        .with_location(format!("string \"{s}\"")),
                );
                continue;
            }

            let cred_hints = ["password", "passwd", "secret", "api_key", "apikey", "token", "BEGIN RSA", "BEGIN PRIVATE"];
            if cred_hints.iter().any(|h| lower.contains(h)) {
                findings.push(
                    Finding::new("strings", Severity::Medium, "possible hardcoded credential", format!("string: {s}"))
                        .with_cwe("CWE-798")
                        .with_location(format!("string \"{s}\"")),
                );
            }
        }

        findings
    }
}

fn looks_like_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| {
        if p.is_empty() || p.len() > 3 {
            return false;
        }
        p.chars().all(|c| c.is_ascii_digit()) && p.parse::<u32>().map_or(false, |n| n <= 255)
    })
}
