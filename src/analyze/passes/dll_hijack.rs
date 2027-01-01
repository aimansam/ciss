//! Pass: DLL hijacking opportunity detection.
//!
//! Flags delay-loaded DLLs, non-KnownDLL imports, and phantom DLL patterns
//! that enable DLL search-order hijacking for privilege escalation.

use super::Pass;
use crate::core::format::BinaryFormat;
use crate::core::{Binary, Finding, Severity};

pub struct DllHijackPass;

/// Windows KnownDLLs — these are always loaded from System32, immune to hijacking.
const KNOWN_DLLS: &[&str] = &[
    "advapi32.dll",
    "clbcatq.dll",
    "combase.dll",
    "comdlg32.dll",
    "coml2.dll",
    "difxapi.dll",
    "gdi32.dll",
    "gdiplus.dll",
    "imagehlp.dll",
    "imm32.dll",
    "kernel32.dll",
    "kernelbase.dll",
    "msctf.dll",
    "msvcrt.dll",
    "normaliz.dll",
    "nsi.dll",
    "ntdll.dll",
    "ole32.dll",
    "oleaut32.dll",
    "psapi.dll",
    "rpcrt4.dll",
    "sechost.dll",
    "setupapi.dll",
    "shell32.dll",
    "shcore.dll",
    "shlwapi.dll",
    "ucrtbase.dll",
    "user32.dll",
    "win32u.dll",
    "wldap32.dll",
    "wow64.dll",
    "wow64win.dll",
    "ws2_32.dll",
];

/// DLLs that are commonly missing or phantom-loaded (known hijack targets).
const PHANTOM_DLLS: &[&str] = &[
    "version.dll",
    "userenv.dll",
    "dbghelp.dll",
    "dbgcore.dll",
    "wer.dll",
    "faultrep.dll",
    "mswsock.dll",
    "cryptsp.dll",
    "profapi.dll",
    "edputil.dll",
    "windowscodecs.dll",
    "textshaping.dll",
    "textinputframework.dll",
    "uxtheme.dll",
    "propsys.dll",
    "wintypes.dll",
    "dxgi.dll",
    "d3d11.dll",
    "dwmapi.dll",
    "dwrite.dll",
];

impl Pass for DllHijackPass {
    fn name(&self) -> &'static str {
        "dll-hijack"
    }

    fn run(&self, bin: &Binary) -> Vec<Finding> {
        let mut findings = Vec::new();

        if bin.format != BinaryFormat::Pe {
            return findings;
        }

        let data = &bin.mmap[..];

        let (import_dlls, delay_dlls) = extract_dll_names(data);

        if !delay_dlls.is_empty() {
            let non_known: Vec<_> = delay_dlls
                .iter()
                .filter(|d| !is_known_dll(d))
                .cloned()
                .collect();

            if !non_known.is_empty() {
                findings.push(
                    Finding::new(
                        "dll-hijack",
                        Severity::High,
                        format!("Delay-loaded DLLs ({})", non_known.len()),
                        format!(
                            "Delay-loaded DLLs are loaded on first use, often from the \
                             application directory before System32. If the binary runs \
                             elevated, placing a malicious DLL in its directory = code \
                             execution at that privilege level. DLLs: {}",
                            non_known.join(", ")
                        ),
                    )
                    .with_cwe("CWE-427"),
                );
            }
        }

        let phantom_hits: Vec<_> = import_dlls
            .iter()
            .chain(delay_dlls.iter())
            .filter(|d| {
                let lower = d.to_lowercase();
                PHANTOM_DLLS.iter().any(|p| lower == *p)
            })
            .cloned()
            .collect();

        if !phantom_hits.is_empty() {
            findings.push(
                Finding::new(
                    "dll-hijack",
                    Severity::Medium,
                    format!("Phantom/commonly-missing DLL imports ({})", phantom_hits.len()),
                    format!(
                        "These DLLs are known to be missing in some configurations or \
                         loaded via search order. If the binary runs privileged, they \
                         are DLL planting targets: {}",
                        phantom_hits.join(", ")
                    ),
                )
                .with_cwe("CWE-427"),
            );
        }

        let non_known_imports: Vec<_> = import_dlls
            .iter()
            .filter(|d| !is_known_dll(d))
            .filter(|d| {
                let lower = d.to_lowercase();
                !lower.starts_with("api-ms-")
                    && !lower.starts_with("ext-ms-")
                    && !lower.ends_with("_forwarder.dll")
                    && !PHANTOM_DLLS.iter().any(|p| lower == *p)
            })
            .cloned()
            .collect();

        if !non_known_imports.is_empty() {
            let count = non_known_imports.len();
            let display: Vec<_> = non_known_imports.into_iter().take(15).collect();
            let truncated = if count > 15 {
                format!(" (+{} more)", count - 15)
            } else {
                String::new()
            };
            findings.push(
                Finding::new(
                    "dll-hijack",
                    Severity::Low,
                    format!("Non-KnownDLL imports ({count})"),
                    format!(
                        "Imported DLLs not in the KnownDLLs registry key. These are \
                         resolved via DLL search order and may be hijackable if the \
                         binary runs from a writable directory: {}{}",
                        display.join(", "),
                        truncated,
                    ),
                )
                .with_cwe("CWE-427"),
            );
        }

        findings
    }
}

fn is_known_dll(name: &str) -> bool {
    let lower = name.to_lowercase();
    KNOWN_DLLS.iter().any(|k| lower == *k)
        || lower.starts_with("api-ms-")
        || lower.starts_with("ext-ms-")
}

fn extract_dll_names(data: &[u8]) -> (Vec<String>, Vec<String>) {
    let mut import_dlls = Vec::new();
    let mut delay_dlls = Vec::new();

    if data.len() < 0x40 {
        return (import_dlls, delay_dlls);
    }

    let pe_offset = match data[0x3C..0x40].try_into().ok().map(u32::from_le_bytes) {
        Some(o) => o as usize,
        None => return (import_dlls, delay_dlls),
    };

    if pe_offset + 0x18 > data.len() || &data[pe_offset..pe_offset + 4] != b"PE\0\0" {
        return (import_dlls, delay_dlls);
    }

    let opt_hdr_offset = pe_offset + 24;
    let magic = u16::from_le_bytes(
        data[opt_hdr_offset..opt_hdr_offset + 2]
            .try_into()
            .unwrap_or([0, 0]),
    );
    let is_pe32plus = magic == 0x20B;

    let num_rva_offset = if is_pe32plus {
        opt_hdr_offset + 108
    } else {
        opt_hdr_offset + 92
    };

    if num_rva_offset + 4 > data.len() {
        return (import_dlls, delay_dlls);
    }

    let num_rva =
        u32::from_le_bytes(data[num_rva_offset..num_rva_offset + 4].try_into().unwrap_or([0; 4]))
            as usize;

    let opt_hdr_size = u16::from_le_bytes(
        data[pe_offset + 20..pe_offset + 22]
            .try_into()
            .unwrap_or([0; 2]),
    ) as usize;
    let num_sections = u16::from_le_bytes(
        data[pe_offset + 6..pe_offset + 8]
            .try_into()
            .unwrap_or([0; 2]),
    ) as usize;
    let sections_offset = pe_offset + 24 + opt_hdr_size;

    let rva_to_offset = |rva: usize| -> Option<usize> {
        for i in 0..num_sections {
            let s = sections_offset + i * 40;
            if s + 40 > data.len() {
                return None;
            }
            let va =
                u32::from_le_bytes(data[s + 12..s + 16].try_into().ok()?) as usize;
            let vsize =
                u32::from_le_bytes(data[s + 8..s + 12].try_into().ok()?) as usize;
            let raw =
                u32::from_le_bytes(data[s + 20..s + 24].try_into().ok()?) as usize;
            if rva >= va && rva < va + vsize {
                return Some(raw + (rva - va));
            }
        }
        None
    };

    let data_dir_offset = num_rva_offset + 4;

    // Import directory (index 1)
    if num_rva > 1 {
        let idx = 1;
        let off = data_dir_offset + idx * 8;
        if off + 8 <= data.len() {
            let rva =
                u32::from_le_bytes(data[off..off + 4].try_into().unwrap_or([0; 4])) as usize;
            if rva != 0 {
                if let Some(dir_off) = rva_to_offset(rva) {
                    let mut desc = dir_off;
                    loop {
                        if desc + 20 > data.len() {
                            break;
                        }
                        let name_rva = u32::from_le_bytes(
                            data[desc + 12..desc + 16].try_into().unwrap_or([0; 4]),
                        ) as usize;
                        if name_rva == 0 {
                            break;
                        }
                        if let Some(name_off) = rva_to_offset(name_rva) {
                            if let Some(name) = read_cstring(data, name_off) {
                                import_dlls.push(name);
                            }
                        }
                        desc += 20;
                    }
                }
            }
        }
    }

    // Delay import directory (index 13)
    if num_rva > 13 {
        let idx = 13;
        let off = data_dir_offset + idx * 8;
        if off + 8 <= data.len() {
            let rva =
                u32::from_le_bytes(data[off..off + 4].try_into().unwrap_or([0; 4])) as usize;
            if rva != 0 {
                if let Some(dir_off) = rva_to_offset(rva) {
                    let mut desc = dir_off;
                    loop {
                        if desc + 32 > data.len() {
                            break;
                        }
                        // ImgDelayDescr.rvaDLLName is at offset 4 in the struct
                        let name_rva = u32::from_le_bytes(
                            data[desc + 4..desc + 8].try_into().unwrap_or([0; 4]),
                        ) as usize;
                        if name_rva == 0 {
                            break;
                        }
                        if let Some(name_off) = rva_to_offset(name_rva) {
                            if let Some(name) = read_cstring(data, name_off) {
                                delay_dlls.push(name);
                            }
                        }
                        desc += 32; // sizeof(ImgDelayDescr) = 32
                    }
                }
            }
        }
    }

    (import_dlls, delay_dlls)
}

fn read_cstring(data: &[u8], offset: usize) -> Option<String> {
    if offset >= data.len() {
        return None;
    }
    let end = data[offset..]
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(128.min(data.len() - offset));
    let slice = &data[offset..offset + end];
    std::str::from_utf8(slice).ok().map(|s| s.to_string())
}
