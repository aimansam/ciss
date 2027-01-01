//! Pass: privilege escalation pattern detection.
//!
//! Detects token manipulation, impersonation, privilege adjustment, and
//! other patterns that indicate escalation surface in Windows binaries.

use super::Pass;
use crate::core::format::BinaryFormat;
use crate::core::{Binary, Finding, Severity};

pub struct ElevationPass;

#[allow(dead_code)]
struct PatternGroup {
    name: &'static str,
    severity: Severity,
    cwe: &'static str,
    title: &'static str,
    description: &'static str,
    imports: &'static [&'static str],
}

const PATTERNS: &[PatternGroup] = &[
    PatternGroup {
        name: "token-manipulation",
        severity: Severity::Medium,
        cwe: "CWE-269",
        title: "Token manipulation APIs",
        description: "Binary opens or duplicates process/thread tokens. \
                      If reachable from lower-privilege context, may enable \
                      token theft or privilege escalation.",
        imports: &[
            "OpenProcessToken",
            "OpenThreadToken",
            "DuplicateToken",
            "DuplicateTokenEx",
            "SetThreadToken",
            "CreateProcessAsUserA",
            "CreateProcessAsUserW",
            "CreateProcessWithTokenW",
            "NtOpenProcessToken",
            "NtOpenProcessTokenEx",
            "NtDuplicateToken",
        ],
    },
    PatternGroup {
        name: "privilege-adjust",
        severity: Severity::Medium,
        cwe: "CWE-250",
        title: "Privilege adjustment APIs",
        description: "Binary adjusts token privileges (SeDebug, SeImpersonate, etc.). \
                      If the binary runs elevated and an attacker can influence its \
                      behavior, they inherit the adjusted privileges.",
        imports: &[
            "AdjustTokenPrivileges",
            "NtAdjustPrivilegesToken",
            "PrivilegeCheck",
            "LookupPrivilegeValueA",
            "LookupPrivilegeValueW",
        ],
    },
    PatternGroup {
        name: "impersonation",
        severity: Severity::High,
        cwe: "CWE-269",
        title: "Impersonation APIs",
        description: "Binary performs client impersonation. If a privileged service \
                      impersonates a named-pipe client, an attacker connecting to that \
                      pipe can get the service's token (potato-style attacks).",
        imports: &[
            "ImpersonateNamedPipeClient",
            "ImpersonateLoggedOnUser",
            "ImpersonateSelf",
            "ImpersonateAnonymousToken",
            "RpcImpersonateClient",
            "CoImpersonateClient",
            "NtImpersonateThread",
            "RevertToSelf",
        ],
    },
    PatternGroup {
        name: "process-injection",
        severity: Severity::High,
        cwe: "CWE-94",
        title: "Process injection APIs",
        description: "Binary can write to or create threads in other processes. \
                      If the binary runs elevated or as SYSTEM, injection into it = EoP.",
        imports: &[
            "WriteProcessMemory",
            "NtWriteVirtualMemory",
            "CreateRemoteThread",
            "CreateRemoteThreadEx",
            "NtCreateThreadEx",
            "QueueUserAPC",
            "RtlCreateUserThread",
            "NtQueueApcThread",
            "NtQueueApcThreadEx",
        ],
    },
    PatternGroup {
        name: "dangerous-child-process",
        severity: Severity::Medium,
        cwe: "CWE-78",
        title: "Child process creation with environment control",
        description: "Binary creates child processes. If running elevated and the \
                      command line, working directory, or environment is influenced \
                      by lower-privilege input, it's an escalation vector.",
        imports: &[
            "CreateProcessA",
            "CreateProcessW",
            "ShellExecuteA",
            "ShellExecuteW",
            "ShellExecuteExA",
            "ShellExecuteExW",
            "WinExec",
            "system",
            "_wsystem",
        ],
    },
    PatternGroup {
        name: "service-control",
        severity: Severity::Medium,
        cwe: "CWE-269",
        title: "Service control APIs",
        description: "Binary manages Windows services. If service creation or config \
                      changes are influenced by unprivileged input, attackers can \
                      register malicious services.",
        imports: &[
            "CreateServiceA",
            "CreateServiceW",
            "ChangeServiceConfigA",
            "ChangeServiceConfigW",
            "ChangeServiceConfig2A",
            "ChangeServiceConfig2W",
            "StartServiceA",
            "StartServiceW",
        ],
    },
    PatternGroup {
        name: "registry-persistence",
        severity: Severity::Low,
        cwe: "CWE-284",
        title: "Registry write to persistence keys",
        description: "Binary writes to registry. Check if it writes to Run/RunOnce, \
                      service, or COM registration keys based on user-controlled input.",
        imports: &[
            "RegSetValueExA",
            "RegSetValueExW",
            "RegCreateKeyExA",
            "RegCreateKeyExW",
            "NtSetValueKey",
            "NtCreateKey",
        ],
    },
    PatternGroup {
        name: "file-operations",
        severity: Severity::Low,
        cwe: "CWE-59",
        title: "Privileged file operations (symlink attack surface)",
        description: "Binary performs file move/delete/create operations. If running \
                      privileged and operating on user-controlled paths, vulnerable \
                      to symlink/junction attacks for arbitrary file write/delete.",
        imports: &[
            "MoveFileA",
            "MoveFileW",
            "MoveFileExA",
            "MoveFileExW",
            "MoveFileWithProgressA",
            "MoveFileWithProgressW",
            "ReplaceFileA",
            "ReplaceFileW",
            "DeleteFileA",
            "DeleteFileW",
            "CreateHardLinkA",
            "CreateHardLinkW",
            "CreateSymbolicLinkA",
            "CreateSymbolicLinkW",
            "NtSetInformationFile",
            "NtCreateFile",
        ],
    },
    PatternGroup {
        name: "file-write-primitive",
        severity: Severity::Medium,
        cwe: "CWE-73",
        title: "File copy/write primitive APIs",
        description: "Binary performs file copy or direct write operations. If running \
                      as a privileged service and the destination path is derived from \
                      client input (RPC parameters, named pipe data), this enables \
                      arbitrary file write to protected locations like System32.",
        imports: &[
            "CopyFileA",
            "CopyFileW",
            "CopyFileExA",
            "CopyFileExW",
            "CopyFile2",
            "WriteFile",
            "WriteFileEx",
            "NtWriteFile",
        ],
    },
    PatternGroup {
        name: "directory-enum-privileged",
        severity: Severity::Medium,
        cwe: "CWE-59",
        title: "Directory enumeration + file operations",
        description: "Binary enumerates directories and performs file operations on \
                      enumerated entries. If running privileged and the directory is \
                      user-writable, junction attacks can redirect operations to \
                      arbitrary paths.",
        imports: &[
            "FindFirstFileA",
            "FindFirstFileW",
            "FindFirstFileExA",
            "FindFirstFileExW",
            "FindNextFileA",
            "FindNextFileW",
        ],
    },
    PatternGroup {
        name: "impersonation-revert",
        severity: Severity::High,
        cwe: "CWE-269",
        title: "Impersonation with revert-to-self pattern",
        description: "Binary imports both impersonation and RevertToSelf/SetThreadToken. \
                      If RevertToSelf is called before file operations on user-controlled \
                      paths, the operations run as SYSTEM instead of the impersonated user, \
                      enabling symlink/junction attacks.",
        imports: &[
            "RevertToSelf",
            "ImpersonateLoggedOnUser",
            "ImpersonateNamedPipeClient",
            "SetThreadToken",
        ],
    },
];

/// Interesting privilege name strings that indicate what privileges the binary manipulates.
const PRIVILEGE_STRINGS: &[(&str, &str)] = &[
    ("SeDebugPrivilege", "Debug privilege — can open any process"),
    ("SeImpersonatePrivilege", "Impersonate privilege — potato attacks"),
    ("SeAssignPrimaryTokenPrivilege", "Assign primary token — process creation as other user"),
    ("SeLoadDriverPrivilege", "Load driver — kernel code execution"),
    ("SeTakeOwnershipPrivilege", "Take ownership — ACL bypass"),
    ("SeRestorePrivilege", "Restore privilege — write to any file/registry"),
    ("SeBackupPrivilege", "Backup privilege — read any file"),
    ("SeTcbPrivilege", "TCB privilege — act as part of OS"),
    ("SeCreateTokenPrivilege", "Create token — forge arbitrary tokens"),
];

impl Pass for ElevationPass {
    fn name(&self) -> &'static str {
        "elevation"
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

        for group in PATTERNS {
            let matched: Vec<_> = group
                .imports
                .iter()
                .filter(|&&imp| imports_contain(imp))
                .copied()
                .collect();

            if !matched.is_empty() {
                findings.push(
                    Finding::new(
                        "elevation",
                        group.severity,
                        format!("{} ({})", group.title, matched.len()),
                        format!("{} APIs: {}", group.description, matched.join(", ")),
                    )
                    .with_cwe(group.cwe),
                );
            }
        }

        let bin_strings = bin.strings(10);
        let mut priv_hits = Vec::new();
        for &(priv_name, desc) in PRIVILEGE_STRINGS {
            if bin_strings.iter().any(|s| s.contains(priv_name)) {
                priv_hits.push(format!("{priv_name} ({desc})"));
            }
        }

        if !priv_hits.is_empty() {
            findings.push(
                Finding::new(
                    "elevation",
                    Severity::Medium,
                    format!("Privilege name strings ({})", priv_hits.len()),
                    format!(
                        "Binary references specific Windows privilege names, indicating \
                         it adjusts or checks these privileges: {}",
                        priv_hits.join("; ")
                    ),
                )
                .with_cwe("CWE-250"),
            );
        }

        // Unquoted service path pattern — look for strings like "C:\Program Files\..."
        // without surrounding quotes
        let unquoted_paths: Vec<_> = bin_strings
            .iter()
            .filter(|s| {
                s.contains("Program Files") && !s.starts_with('"') && s.contains(' ') && s.contains('\\')
                    && (s.ends_with(".exe") || s.ends_with(".dll") || s.ends_with(".sys"))
            })
            .take(5)
            .cloned()
            .collect();

        if !unquoted_paths.is_empty() {
            findings.push(
                Finding::new(
                    "elevation",
                    Severity::High,
                    "Unquoted service path pattern",
                    format!(
                        "Binary contains unquoted paths with spaces in directories like \
                         'Program Files'. If used as a service ImagePath, an attacker can \
                         place a binary at the truncated path (e.g., C:\\Program.exe) for \
                         EoP: {}",
                        unquoted_paths.join("; "),
                    ),
                )
                .with_cwe("CWE-428"),
            );
        }

        // Combo: RPC server + file write primitives = potential arbitrary file write
        let rpc_imports: &[&str] = &[
            "RpcServerRegisterIf",
            "RpcServerRegisterIf2",
            "RpcServerRegisterIf3",
            "RpcServerRegisterIfEx",
            "NdrServerCall2",
            "NdrAsyncServerCall",
        ];
        let file_write_imports: &[&str] = &[
            "CopyFileA", "CopyFileW", "CopyFileExA", "CopyFileExW", "CopyFile2",
            "MoveFileA", "MoveFileW", "MoveFileExA", "MoveFileExW",
            "MoveFileWithProgressA", "MoveFileWithProgressW",
            "ReplaceFileA", "ReplaceFileW",
            "CreateHardLinkA", "CreateHardLinkW",
            "CreateSymbolicLinkA", "CreateSymbolicLinkW",
            "WriteFile", "WriteFileEx", "NtWriteFile",
            "NtSetInformationFile", "NtCreateFile",
        ];
        let has_rpc = rpc_imports.iter().any(|&imp| imports_contain(imp));
        let matched_file_ops: Vec<_> = file_write_imports
            .iter()
            .filter(|&&imp| imports_contain(imp))
            .copied()
            .collect();

        if has_rpc && !matched_file_ops.is_empty() {
            findings.push(
                Finding::new(
                    "elevation",
                    Severity::High,
                    format!("RPC server with file write primitives ({})", matched_file_ops.len()),
                    format!(
                        "Binary registers RPC server interfaces AND imports file \
                         write/copy/move APIs. If any RPC method passes caller-controlled \
                         paths to these APIs, a standard user can trigger arbitrary file \
                         writes as the service account (often SYSTEM). \
                         File APIs: {}",
                        matched_file_ops.join(", "),
                    ),
                )
                .with_cwe("CWE-73"),
            );
        }

        // Combo: impersonation + file ops + directory enumeration = junction/symlink attack surface
        let has_impersonation = ["ImpersonateLoggedOnUser", "ImpersonateNamedPipeClient",
            "RpcImpersonateClient", "CoImpersonateClient"]
            .iter().any(|&imp| imports_contain(imp));
        let has_revert = imports_contain("RevertToSelf") || imports_contain("SetThreadToken");
        let has_dir_enum = ["FindFirstFileW", "FindFirstFileA", "FindFirstFileExW"]
            .iter().any(|&imp| imports_contain(imp));
        let has_file_write = ["CreateFileW", "CreateFileA", "NtCreateFile", "WriteFile",
            "CopyFileW", "CopyFileExW", "MoveFileExW", "DeleteFileW"]
            .iter().any(|&imp| imports_contain(imp));

        if has_impersonation && has_revert && has_dir_enum && has_file_write {
            findings.push(
                Finding::new(
                    "elevation",
                    Severity::High,
                    "Impersonation + file ops + dir enum combo (junction attack surface)",
                    "Binary impersonates clients AND reverts to self AND enumerates directories \
                     AND performs file operations. Classic pattern for junction/symlink attacks: \
                     if the service drops impersonation (RevertToSelf) before performing file \
                     operations on paths in user-writable directories, a standard user can \
                     plant junctions to redirect SYSTEM file operations to arbitrary paths."
                        .to_string(),
                )
                .with_cwe("CWE-59"),
            );
        }

        // DLL loading in privileged service context
        let dll_load_imports: &[&str] = &[
            "LoadLibraryA", "LoadLibraryW",
            "LoadLibraryExA", "LoadLibraryExW",
        ];
        let matched_dll_loads: Vec<_> = dll_load_imports
            .iter()
            .filter(|&&imp| imports_contain(imp))
            .copied()
            .collect();

        if has_rpc && !matched_dll_loads.is_empty() {
            let has_safe_flag = bin_strings.iter().any(|s| s.contains("LOAD_LIBRARY_SEARCH_SYSTEM32"));
            let severity = if has_safe_flag { Severity::Low } else { Severity::Medium };
            findings.push(
                Finding::new(
                    "elevation",
                    severity,
                    format!("RPC server with DLL loading ({})", matched_dll_loads.len()),
                    format!(
                        "Binary registers RPC server interfaces AND loads DLLs. \
                         If a DLL name is derived from RPC input or loaded via \
                         standard search order without LOAD_LIBRARY_SEARCH_SYSTEM32, \
                         this enables DLL planting for code execution as the service \
                         account. APIs: {}",
                        matched_dll_loads.join(", "),
                    ),
                )
                .with_cwe("CWE-427"),
            );
        }

        findings
    }
}
