//! Pass: parse PE embedded manifest for UAC elevation, autoElevate, and uiAccess flags.

use super::Pass;
use crate::core::format::BinaryFormat;
use crate::core::{Binary, Finding, Severity};

pub struct ManifestPass;

const RT_MANIFEST: u32 = 24;

impl Pass for ManifestPass {
    fn name(&self) -> &'static str {
        "manifest"
    }

    fn run(&self, bin: &Binary) -> Vec<Finding> {
        let mut findings = Vec::new();

        if bin.format != BinaryFormat::Pe {
            return findings;
        }

        let data = &bin.mmap[..];
        let manifest_xml = match extract_manifest(data) {
            Some(xml) => xml,
            None => {
                findings.push(Finding::new(
                    "manifest",
                    Severity::Low,
                    "No embedded manifest",
                    "Binary has no RT_MANIFEST resource. May inherit parent \
                     process elevation or run with default (asInvoker) level.",
                ));
                return findings;
            }
        };

        let xml_lower = manifest_xml.to_lowercase();

        if let Some(level) = extract_requested_level(&xml_lower) {
            let (sev, desc) = match level.as_str() {
                "requireadministrator" => (
                    Severity::Info,
                    "Manifest requests requireAdministrator — always runs elevated.",
                ),
                "highestavailable" => (
                    Severity::Medium,
                    "Manifest requests highestAvailable — runs elevated for admin \
                     users without prompt. Potential UAC bypass vector if the binary \
                     can be made to load attacker-controlled code.",
                ),
                _ => (
                    Severity::Info,
                    "Manifest requests asInvoker — runs at caller's integrity level.",
                ),
            };
            findings.push(
                Finding::new("manifest", sev, format!("requestedExecutionLevel: {level}"), desc)
                    .with_cwe("CWE-269"),
            );
        }

        if xml_lower.contains("autoelevate") {
            let is_true = xml_lower.contains("<autoelevate>true</autoelevate>");
            if is_true {
                findings.push(
                    Finding::new(
                        "manifest",
                        Severity::High,
                        "autoElevate = true",
                        "Binary auto-elevates via UAC without user prompt. \
                         If this binary can be tricked into loading an attacker-controlled \
                         DLL or executing attacker-controlled arguments, it is a direct UAC bypass. \
                         High-priority target for DLL side-loading and argument injection.",
                    )
                    .with_cwe("CWE-269"),
                );
            }
        }

        if xml_lower.contains("uiaccess") {
            let has_ui_access = xml_lower.contains("uiaccess=\"true\"");
            if has_ui_access {
                findings.push(
                    Finding::new(
                        "manifest",
                        Severity::High,
                        "uiAccess = true",
                        "Binary has UI Automation access — can send input to elevated \
                         windows across integrity levels. If the binary can be hijacked \
                         (DLL side-loading, PATH abuse), attacker gains cross-IL input injection.",
                    )
                    .with_cwe("CWE-269"),
                );
            }
        }

        if xml_lower.contains("longpathaware") && xml_lower.contains("true") {
            findings.push(Finding::new(
                "manifest",
                Severity::Info,
                "longPathAware enabled",
                "Binary supports long paths (>260 chars). Long path handling \
                 can expose buffer size assumptions in older code paths.",
            ));
        }

        findings
    }
}

fn extract_manifest(data: &[u8]) -> Option<String> {
    if data.len() < 0x40 {
        return None;
    }
    let pe_offset = u32::from_le_bytes(data[0x3C..0x40].try_into().ok()?) as usize;
    if pe_offset + 0x18 > data.len() {
        return None;
    }
    if &data[pe_offset..pe_offset + 4] != b"PE\0\0" {
        return None;
    }

    let opt_hdr_offset = pe_offset + 24;
    let magic = u16::from_le_bytes(data[opt_hdr_offset..opt_hdr_offset + 2].try_into().ok()?);
    let is_pe32plus = magic == 0x20B;

    let num_rva_offset = if is_pe32plus {
        opt_hdr_offset + 108
    } else {
        opt_hdr_offset + 92
    };
    let num_rva = u32::from_le_bytes(
        data[num_rva_offset..num_rva_offset + 4].try_into().ok()?,
    ) as usize;

    if num_rva < 3 {
        return None;
    }

    let data_dir_offset = num_rva_offset + 4;
    let resource_dir_idx = 2;
    let res_rva_off = data_dir_offset + resource_dir_idx * 8;
    let res_rva =
        u32::from_le_bytes(data[res_rva_off..res_rva_off + 4].try_into().ok()?) as usize;
    let res_size =
        u32::from_le_bytes(data[res_rva_off + 4..res_rva_off + 8].try_into().ok()?) as usize;

    if res_rva == 0 || res_size == 0 {
        return None;
    }

    let opt_hdr_size =
        u16::from_le_bytes(data[pe_offset + 20..pe_offset + 22].try_into().ok()?) as usize;
    let num_sections =
        u16::from_le_bytes(data[pe_offset + 6..pe_offset + 8].try_into().ok()?) as usize;
    let sections_offset = pe_offset + 24 + opt_hdr_size;

    let rva_to_offset = |rva: usize| -> Option<usize> {
        for i in 0..num_sections {
            let s = sections_offset + i * 40;
            if s + 40 > data.len() {
                return None;
            }
            let va = u32::from_le_bytes(data[s + 12..s + 16].try_into().ok()?) as usize;
            let vsize = u32::from_le_bytes(data[s + 8..s + 12].try_into().ok()?) as usize;
            let raw = u32::from_le_bytes(data[s + 20..s + 24].try_into().ok()?) as usize;
            if rva >= va && rva < va + vsize {
                return Some(raw + (rva - va));
            }
        }
        None
    };

    let res_file_offset = rva_to_offset(res_rva)?;
    walk_resource_dir(data, res_file_offset, res_rva, RT_MANIFEST, 0, &rva_to_offset)
}

fn walk_resource_dir(
    data: &[u8],
    dir_file_offset: usize,
    res_rva: usize,
    target_type: u32,
    depth: usize,
    rva_to_offset: &dyn Fn(usize) -> Option<usize>,
) -> Option<String> {
    if depth > 3 || dir_file_offset + 16 > data.len() {
        return None;
    }

    let num_named =
        u16::from_le_bytes(data[dir_file_offset + 12..dir_file_offset + 14].try_into().ok()?)
            as usize;
    let num_id =
        u16::from_le_bytes(data[dir_file_offset + 14..dir_file_offset + 16].try_into().ok()?)
            as usize;
    let entries_offset = dir_file_offset + 16;
    let total = num_named + num_id;

    for i in 0..total {
        let entry_off = entries_offset + i * 8;
        if entry_off + 8 > data.len() {
            break;
        }
        let name_or_id =
            u32::from_le_bytes(data[entry_off..entry_off + 4].try_into().ok()?);
        let offset_to_data =
            u32::from_le_bytes(data[entry_off + 4..entry_off + 8].try_into().ok()?);

        if depth == 0 && (name_or_id & 0x7FFFFFFF) != target_type {
            continue;
        }

        if offset_to_data & 0x80000000 != 0 {
            let sub_offset = (offset_to_data & 0x7FFFFFFF) as usize;
            let res_base = rva_to_offset(res_rva)?;
            let sub_file_offset = res_base + sub_offset;
            if let Some(xml) =
                walk_resource_dir(data, sub_file_offset, res_rva, target_type, depth + 1, rva_to_offset)
            {
                return Some(xml);
            }
        } else {
            let leaf_offset_in_res = offset_to_data as usize;
            let res_base = rva_to_offset(res_rva)?;
            let leaf_file_offset = res_base + leaf_offset_in_res;
            if leaf_file_offset + 16 > data.len() {
                continue;
            }
            let data_rva = u32::from_le_bytes(
                data[leaf_file_offset..leaf_file_offset + 4].try_into().ok()?,
            ) as usize;
            let data_size = u32::from_le_bytes(
                data[leaf_file_offset + 4..leaf_file_offset + 8].try_into().ok()?,
            ) as usize;

            let file_off = rva_to_offset(data_rva)?;
            if file_off + data_size > data.len() {
                continue;
            }
            let raw = &data[file_off..file_off + data_size];
            if let Ok(s) = std::str::from_utf8(raw) {
                if s.contains("assembly") || s.contains("trustInfo") {
                    return Some(s.to_string());
                }
            }
            if data_size >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
                let chars: Vec<u16> = raw[2..]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                if let Ok(s) = String::from_utf16(&chars) {
                    if s.contains("assembly") || s.contains("trustInfo") {
                        return Some(s);
                    }
                }
            }
        }
    }
    None
}

fn extract_requested_level(xml_lower: &str) -> Option<String> {
    let marker = "requestedexecutionlevel";
    let pos = xml_lower.find(marker)?;
    let after = &xml_lower[pos..];
    let level_start = after.find("level=\"")? + 7;
    let level_end = after[level_start..].find('"')? + level_start;
    Some(after[level_start..level_end].to_string())
}
