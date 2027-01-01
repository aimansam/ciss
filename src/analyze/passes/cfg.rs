//! Pass: surface missing Microsoft-specific mitigations (CFG, /GS, Authenticode).

use super::Pass;
use crate::core::format::BinaryFormat;
use crate::core::{Binary, Finding, Severity};

pub struct CfgPass;

impl Pass for CfgPass {
    fn name(&self) -> &'static str {
        "mitigations"
    }

    fn run(&self, bin: &Binary) -> Vec<Finding> {
        let mut findings = Vec::new();

        if bin.format != BinaryFormat::Pe {
            return findings;
        }

        let cs = &bin.checksec;

        if let Some(false) = cs.cfg {
            findings.push(
                Finding::new(
                    "mitigations",
                    Severity::High,
                    "CFG (Control Flow Guard) disabled",
                    "Binary lacks Control Flow Guard instrumentation, enabling control-flow hijacking.",
                )
                .with_cwe("CWE-693"),
            );
        }

        if let Some(false) = cs.authenticode {
            findings.push(
                Finding::new(
                    "mitigations",
                    Severity::Medium,
                    "No Authenticode signature",
                    "Binary is not digitally signed; could be tampered or replaced.",
                )
                .with_cwe("CWE-353"),
            );
        }

        if let Some(false) = cs.gs {
            findings.push(
                Finding::new(
                    "mitigations",
                    Severity::High,
                    "/GS buffer security check absent",
                    "No stack cookie protection detected; stack buffer overflows may be exploitable.",
                )
                .with_cwe("CWE-121"),
            );
        }

        if bin.arch == "x86" {
            if let Some(false) = cs.safe_seh {
                findings.push(
                    Finding::new(
                        "mitigations",
                        Severity::Medium,
                        "SafeSEH not enforced",
                        "32-bit binary uses SEH without NO_SEH flag; SEH overwrite attacks possible.",
                    )
                    .with_cwe("CWE-693"),
                );
            }
        }

        findings
    }
}
