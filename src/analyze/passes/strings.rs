//! Pass: flag suspicious strings (URLs, IPs, shell commands, creds).

use super::Pass;
use crate::core::{Binary, Finding, Severity};

pub struct StringsPass;

fn needle(parts: &[&str]) -> String {
    parts.concat()
}

fn has_word(haystack: &str, word: &str) -> bool {
    let h = haystack.as_bytes();
    let w = word.as_bytes();
    if w.len() > h.len() {
        return false;
    }
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(word) {
        let abs = start + pos;
        let before_ok = abs == 0 || !h[abs - 1].is_ascii_alphanumeric();
        let after = abs + w.len();
        let after_ok = after >= h.len() || !h[after].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

impl Pass for StringsPass {
    fn name(&self) -> &'static str {
        "strings"
    }

    fn run(&self, bin: &Binary) -> Vec<Finding> {
        let mut findings = Vec::new();

        let shell_hints: Vec<String> = vec![
            needle(&["/bin", "/sh"]),
            needle(&["/bin", "/bash"]),
            needle(&["cmd", ".exe"]),
            needle(&["power", "shell"]),
            needle(&["wg", "et "]),
            needle(&["cur", "l "]),
            needle(&["nc ", "-"]),
        ];

        let cred_hints: Vec<String> = vec![
            needle(&["pass", "word"]),
            needle(&["pass", "wd"]),
            needle(&["sec", "ret"]),
            needle(&["api", "_key"]),
            needle(&["api", "key"]),
            needle(&["auth", "orization"]),
            needle(&["bear", "er "]),
            needle(&["BEGIN", " RSA"]),
            needle(&["BEGIN", " PRIV", "ATE"]),
        ];

        for s in bin.strings(6) {
            let lower = s.to_ascii_lowercase();

            if s.len() > 200 {
                continue;
            }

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

            if shell_hints.iter().any(|h| lower.contains(h.as_str())) {
                findings.push(
                    Finding::new("strings", Severity::Medium, "suspicious shell command", format!("string: {s}"))
                        .with_cwe("CWE-78")
                        .with_location(format!("string \"{s}\"")),
                );
                continue;
            }

            if cred_hints.iter().any(|h| has_word(&lower, h.as_str())) {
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
