//! Pass: flag hardcoded secrets and backdoor indicators.

use super::Pass;
use crate::core::{Binary, Finding, Severity};

pub struct HardcodedPass;

impl Pass for HardcodedPass {
    fn name(&self) -> &'static str {
        "hardcoded"
    }

    fn run(&self, bin: &Binary) -> Vec<Finding> {
        let mut findings = Vec::new();

        let patterns: &[(&str, &str, &str)] = &[
            ("BEGIN RSA PRIVATE KEY", "CWE-321", "hardcoded RSA private key"),
            ("BEGIN EC PRIVATE KEY", "CWE-321", "hardcoded EC private key"),
            ("BEGIN OPENSSH PRIVATE KEY", "CWE-321", "hardcoded OpenSSH private key"),
            ("-----BEGIN CERTIFICATE-----", "CWE-321", "embedded certificate"),
        ];

        for s in bin.strings(8) {
            for (pat, cwe, title) in patterns {
                if s.contains(pat) {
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
