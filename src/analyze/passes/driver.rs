//! Pass: kernel driver analysis — IOCTL surface, dangerous APIs, device exposure.

use super::Pass;
use crate::core::format::BinaryFormat;
use crate::core::{Binary, Finding, Severity};

const DRIVER_INDICATORS: &[&str] = &[
    "IoCreateDevice",
    "IoCreateSymbolicLink",
    "IoGetCurrentIrpStackLocation",
    "IoCompleteRequest",
    "WdfDriverCreate",
];

const DANGEROUS_DRIVER_APIS: &[(&str, Severity, &str, &str)] = &[
    ("ExAllocatePool", Severity::Medium, "CWE-119", "ExAllocatePool is deprecated; use ExAllocatePool2."),
    ("ExAllocatePoolWithTag", Severity::Low, "CWE-119", "Verify pool tag and size arithmetic."),
    ("MmMapIoSpace", Severity::High, "CWE-119", "Maps physical memory; potential arbitrary read/write."),
    ("MmMapLockedPages", Severity::Medium, "CWE-119", "MmMapLockedPages is deprecated; can be exploited."),
    ("ZwOpenProcess", Severity::Medium, "CWE-284", "Kernel opens process handle; verify access checks."),
    ("ZwCreateFile", Severity::Info, "CWE-284", "Kernel file access; verify path sanitization."),
    ("RtlCopyMemory", Severity::Info, "CWE-120", "Kernel memcpy; verify size bounds."),
    ("MmCopyVirtualMemory", Severity::High, "CWE-284", "Cross-process memory copy; powerful primitive."),
    ("KeStackAttachProcess", Severity::Medium, "CWE-284", "Attaches to another process address space."),
];

fn sym_name(import: &str) -> &str {
    import.split('!').last().unwrap_or(import)
}

pub struct DriverPass;

impl Pass for DriverPass {
    fn name(&self) -> &'static str {
        "driver"
    }

    fn run(&self, bin: &Binary) -> Vec<Finding> {
        let mut findings = Vec::new();

        if bin.format != BinaryFormat::Pe {
            return findings;
        }

        let is_driver = bin.path.ends_with(".sys")
            || bin
                .exports
                .iter()
                .any(|e| e == "DriverEntry" || e == "GsDriverEntry")
            || bin
                .imports
                .iter()
                .any(|i| DRIVER_INDICATORS.iter().any(|d| *d == sym_name(i)));

        if !is_driver {
            return findings;
        }

        findings.push(Finding::new(
            "driver",
            Severity::Info,
            "kernel driver detected",
            format!("Binary appears to be a kernel driver: {}", bin.path),
        ));

        for import in &bin.imports {
            let sym = sym_name(import);
            if let Some((_, sev, cwe, desc)) =
                DANGEROUS_DRIVER_APIS.iter().find(|(s, ..)| *s == sym)
            {
                findings.push(
                    Finding::new("driver", *sev, format!("driver API: {sym}"), *desc)
                        .with_cwe(cwe)
                        .with_symbol(import.clone()),
                );
            }
        }

        let strings = bin.strings(6);
        let device_names: Vec<_> = strings
            .iter()
            .filter(|s| {
                s.contains("\\Device\\")
                    || s.contains("\\DosDevices\\")
                    || s.contains("\\??\\")
            })
            .take(10)
            .cloned()
            .collect();

        if !device_names.is_empty() {
            findings.push(
                Finding::new(
                    "driver",
                    Severity::Medium,
                    "device interface exposed",
                    format!(
                        "Driver creates device objects accessible from user-mode: {}",
                        device_names.join(", ")
                    ),
                )
                .with_cwe("CWE-284"),
            );
        }

        let has_no_probe = !bin.imports.iter().any(|i| {
            let sym = sym_name(&i);
            sym == "ProbeForRead" || sym == "ProbeForWrite"
        });

        let has_device_control = bin
            .imports
            .iter()
            .any(|i| sym_name(&i) == "IoGetCurrentIrpStackLocation");

        if has_device_control && has_no_probe && !device_names.is_empty() {
            findings.push(
                Finding::new(
                    "driver",
                    Severity::High,
                    "IOCTL handler without input validation",
                    "Driver handles IOCTLs but does not import ProbeForRead/ProbeForWrite; \
                     may use METHOD_NEITHER without validating user buffers.",
                )
                .with_cwe("CWE-20"),
            );
        }

        findings
    }
}
