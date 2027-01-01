//! Pass: Windows service, COM, RPC, named pipe, and ALPC attack surface detection.

use super::Pass;
use crate::core::format::BinaryFormat;
use crate::core::{Binary, Finding, Severity};

const SERVICE_IMPORTS: &[&str] = &[
    "RegisterServiceCtrlHandlerA",
    "RegisterServiceCtrlHandlerW",
    "RegisterServiceCtrlHandlerExA",
    "RegisterServiceCtrlHandlerExW",
    "StartServiceCtrlDispatcherA",
    "StartServiceCtrlDispatcherW",
    "SetServiceStatus",
];

const COM_EXPORTS: &[&str] = &[
    "DllGetClassObject",
    "DllRegisterServer",
    "DllUnregisterServer",
    "DllCanUnloadNow",
];

const RPC_IMPORTS: &[&str] = &[
    "RpcServerRegisterIf",
    "RpcServerRegisterIf2",
    "RpcServerRegisterIf3",
    "RpcServerRegisterIfEx",
    "NdrServerCall2",
    "NdrAsyncServerCall",
    "Ndr64AsyncServerCall64",
];

const PIPE_IMPORTS: &[&str] = &[
    "CreateNamedPipeA",
    "CreateNamedPipeW",
    "ConnectNamedPipe",
];

const ALPC_IMPORTS: &[&str] = &[
    "NtAlpcCreatePort",
    "NtAlpcConnectPort",
    "NtAlpcSendWaitReceivePort",
];

pub struct ServicesPass;

impl Pass for ServicesPass {
    fn name(&self) -> &'static str {
        "services"
    }

    fn run(&self, bin: &Binary) -> Vec<Finding> {
        let mut findings = Vec::new();

        if bin.format != BinaryFormat::Pe {
            return findings;
        }

        let imports_contain = |needle: &str| {
            bin.imports.iter().any(|i| {
                let sym = i.split('!').last().unwrap_or(i);
                sym == needle
            })
        };

        let exports_contain =
            |needle: &str| bin.exports.iter().any(|e| e == needle);

        // Windows Service detection
        if SERVICE_IMPORTS.iter().any(|s| imports_contain(s)) {
            findings.push(Finding::new(
                "services",
                Severity::Info,
                "Windows service binary",
                "Binary registers as a Windows service; likely runs with elevated privileges.",
            ));
        }

        // COM server detection
        if COM_EXPORTS.iter().any(|e| exports_contain(e)) {
            findings.push(
                Finding::new(
                    "services",
                    Severity::Medium,
                    "COM server exposed",
                    "Binary exports COM server interfaces; COM objects may be \
                     instantiable cross-process for privilege escalation.",
                )
                .with_cwe("CWE-269"),
            );
        }

        // RPC server detection
        if RPC_IMPORTS.iter().any(|s| imports_contain(s)) {
            findings.push(
                Finding::new(
                    "services",
                    Severity::Medium,
                    "RPC server interface",
                    "Binary registers RPC server interfaces; exposed to remote or local callers.",
                )
                .with_cwe("CWE-284"),
            );
        }

        // Named pipe detection
        if PIPE_IMPORTS.iter().any(|s| imports_contain(s)) {
            let pipe_strings: Vec<_> = bin
                .strings(6)
                .into_iter()
                .filter(|s| s.contains("\\pipe\\") || s.contains("\\\\.\\pipe\\"))
                .take(5)
                .collect();

            let desc = if pipe_strings.is_empty() {
                "Binary creates named pipes; potential for impersonation or local privilege escalation."
                    .to_string()
            } else {
                format!("Named pipes: {}", pipe_strings.join(", "))
            };

            findings.push(
                Finding::new("services", Severity::Medium, "named pipe server", desc)
                    .with_cwe("CWE-284"),
            );
        }

        // ALPC detection
        if ALPC_IMPORTS.iter().any(|s| imports_contain(s)) {
            findings.push(
                Finding::new(
                    "services",
                    Severity::Info,
                    "ALPC port endpoint",
                    "Binary uses ALPC (Advanced Local Procedure Call) ports; local IPC attack surface.",
                )
                .with_cwe("CWE-284"),
            );
        }

        findings
    }
}
