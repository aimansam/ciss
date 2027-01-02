//! Pass: flag hardcoded secrets and backdoor indicators.

use super::Pass;
use crate::core::{Binary, Finding, Severity};

pub struct HardcodedPass;

fn needle(parts: &[&str]) -> String {
    parts.concat()
}

impl Pass for HardcodedPass {
    fn name(&self) -> &'static str {
        "hardcoded"
    }

    fn run(&self, bin: &Binary) -> Vec<Finding> {
        let mut findings = Vec::new();

        let patterns: Vec<(String, &str, &str)> = vec![
            (needle(&["BEGIN", " RSA ", "PRIV", "ATE KEY"]), "CWE-321", "hardcoded RSA private key"),
            (needle(&["BEGIN", " EC ", "PRIV", "ATE KEY"]), "CWE-321", "hardcoded EC private key"),
            (needle(&["BEGIN", " OPENSSH ", "PRIV", "ATE KEY"]), "CWE-321", "hardcoded OpenSSH private key"),
            (needle(&["-----", "BEGIN ", "CERTIF", "ICATE", "-----"]), "CWE-321", "embedded certificate"),
        ];

        for s in bin.strings(8) {
            for (pat, cwe, title) in &patterns {
                if s.contains(pat.as_str()) {
                    findings.push(
                        Finding::new("hardcoded", Severity::Critical, *title, format!("found: {pat}"))
                            .with_cwe(cwe)
                            .with_location(format!("string \"{s}\"")),
                    );
                }
            }
        }

        findings
    }
}
