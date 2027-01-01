//! Pass: surface checksec results as findings.

use super::Pass;
use crate::core::{Binary, Finding, Severity};

pub struct ChecksecPass;

impl Pass for ChecksecPass {
    fn name(&self) -> &'static str {
        "checksec"
    }

    fn run(&self, bin: &Binary) -> Vec<Finding> {
        let mut findings = Vec::new();
        let cs = &bin.checksec;

        let mut add = |enabled: Option<bool>, sev: Severity, cwe: &str, title: &str, desc: &str| {
            if let Some(false) = enabled {
                findings.push(Finding::new("checksec", sev, title, desc).with_cwe(cwe));
            }
        };

        add(
            cs.nx,
            Severity::High,
            "CWE-119",
            "NX/DEP disabled",
            "Stack/heap is executable, enabling shellcode execution.",
        );
        add(
            cs.pie,
            Severity::Medium,
            "CWE-693",
            "PIE/ASLR disabled",
            "Binary is not position-independent, simplifying ROP/gadget reuse.",
        );
        add(
            cs.canary,
            Severity::High,
            "CWE-121",
            "Stack canary absent",
            "No stack protector detected; stack buffer overflows are not detected.",
        );
        add(
            cs.relro,
            Severity::Medium,
            "CWE-693",
            "RELRO not fully enabled",
            "GOT is writable, enabling GOT-overwrite attacks.",
        );
        add(
            cs.fortify,
            Severity::Low,
            "CWE-120",
            "FORTIFY_SOURCE absent",
            "Glibc *_chk hardened wrappers are not in use.",
        );

        findings
    }
}
