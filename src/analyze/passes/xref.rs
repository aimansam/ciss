//! Pass: cross-reference dangerous import call sites.

use super::Pass;
use crate::core::xref::find_import_calls;
use crate::core::{Binary, Finding, Severity};

const DANGEROUS_IMPORTS: &[(&str, Severity)] = &[
    // C runtime
    ("strcpy", Severity::High),
    ("strcat", Severity::High),
    ("sprintf", Severity::High),
    ("vsprintf", Severity::High),
    ("gets", Severity::Critical),
    ("scanf", Severity::Medium),
    ("memcpy", Severity::Low),
    ("system", Severity::Medium),
    ("popen", Severity::Medium),
    ("WinExec", Severity::Medium),
    ("ShellExecuteA", Severity::Medium),
    ("ShellExecuteW", Severity::Medium),
    // Windows kernel — memory/process
    ("MmMapLockedPages", Severity::High),
    ("MmCopyVirtualMemory", Severity::High),
    ("KeStackAttachProcess", Severity::High),
    ("ZwOpenProcess", Severity::Medium),
    ("ZwAllocateVirtualMemory", Severity::Medium),
    ("ZwWriteVirtualMemory", Severity::High),
    // Windows kernel — deprecated/dangerous allocation
    ("ExAllocatePool", Severity::Medium),
    ("ExAllocatePoolWithTag", Severity::Low),
    ("ExAllocatePoolWithQuotaTag", Severity::Medium),
    // Windows kernel — object/registry
    ("ZwCreateKey", Severity::Low),
    ("ZwSetValueKey", Severity::Low),
    ("ObReferenceObjectByHandle", Severity::Low),
];

pub struct XrefPass;

impl Pass for XrefPass {
    fn name(&self) -> &'static str {
        "xref"
    }

    fn run(&self, bin: &Binary) -> Vec<Finding> {
        let mut findings = Vec::new();
        let call_sites = find_import_calls(bin);

        for site in &call_sites {
            let sym = site
                .import_name
                .split('!')
                .last()
                .unwrap_or(&site.import_name);
            if let Some((_, severity)) = DANGEROUS_IMPORTS.iter().find(|(name, _)| *name == sym) {
                findings.push(
                    Finding::new(
                        "xref",
                        *severity,
                        format!("call to {sym} at 0x{:x}", site.caller_addr),
                        format!(
                            "Direct call to dangerous function {}: {}",
                            site.import_name, site.instruction
                        ),
                    )
                    .with_location(format!("0x{:x}", site.caller_addr))
                    .with_symbol(site.import_name.clone()),
                );
            }
        }

        findings
    }
}
