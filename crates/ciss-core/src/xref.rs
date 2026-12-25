//! Cross-reference analysis: map call sites and operand references to imports,
//! strings, addresses, GUIDs and data pointers.

use crate::binary::Binary;
use crate::format::BinaryFormat;
use crate::function::{all_sections, executable_sections, offset_to_va, SectionInfo};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportCallSite {
    pub caller_addr: u64,
    pub import_name: String,
    pub instruction: String,
}

/// Find call sites to imported functions by scanning all executable sections for
/// call instruction byte patterns and matching targets against known import addresses.
pub fn find_import_calls(bin: &Binary) -> Vec<ImportCallSite> {
    let import_addrs = resolve_import_addresses(bin);
    if import_addrs.is_empty() {
        return vec![];
    }

    let is_64 = bin.arch == "x86_64" || bin.arch == "aarch64";
    let sections = executable_sections(bin);

    if sections.is_empty() {
        let Some((base_vaddr, file_off, file_len)) = crate::function::text_section(bin) else {
            return vec![];
        };
        let code = match bin.mmap.get(file_off..file_off + file_len) {
            Some(c) => c,
            None => return vec![],
        };
        return match bin.format {
            BinaryFormat::Elf => scan_elf_calls(code, base_vaddr, &import_addrs),
            BinaryFormat::Pe => scan_pe_calls(code, base_vaddr, &import_addrs, is_64),
            _ => vec![],
        };
    }

    let mut results = Vec::new();
    for (base_vaddr, file_off, file_len) in sections {
        let code = match bin.mmap.get(file_off..file_off + file_len) {
            Some(c) => c,
            None => continue,
        };
        let mut hits = match bin.format {
            BinaryFormat::Elf => scan_elf_calls(code, base_vaddr, &import_addrs),
            BinaryFormat::Pe => scan_pe_calls(code, base_vaddr, &import_addrs, is_64),
            _ => vec![],
        };
        results.append(&mut hits);
    }
    results
}

/// Scan ELF .text for `e8 xx xx xx xx` (call rel32) targeting PLT entries.
fn scan_elf_calls(
    code: &[u8],
    base: u64,
    import_addrs: &HashMap<u64, String>,
) -> Vec<ImportCallSite> {
    let mut results = Vec::new();
    if code.len() < 5 {
        return results;
    }

    for i in 0..code.len() - 4 {
        if code[i] == 0xe8 {
            let disp = i32::from_le_bytes([code[i + 1], code[i + 2], code[i + 3], code[i + 4]]);
            let insn_addr = base + i as u64;
            let target = (insn_addr as i64 + 5 + disp as i64) as u64;
            if let Some(name) = import_addrs.get(&target) {
                results.push(ImportCallSite {
                    caller_addr: insn_addr,
                    import_name: name.clone(),
                    instruction: format!("call 0x{target:x}"),
                });
            }
        }
    }
    results
}

/// Scan PE .text for `ff 15 xx xx xx xx` (call [rip+disp32] or call [disp32])
/// targeting IAT entries.
fn scan_pe_calls(
    code: &[u8],
    base: u64,
    import_addrs: &HashMap<u64, String>,
    is_64: bool,
) -> Vec<ImportCallSite> {
    let mut results = Vec::new();
    if code.len() < 6 {
        return results;
    }

    for i in 0..code.len() - 5 {
        if code[i] == 0xff && code[i + 1] == 0x15 {
            let raw =
                u32::from_le_bytes([code[i + 2], code[i + 3], code[i + 4], code[i + 5]]);
            let insn_addr = base + i as u64;

            let target = if is_64 {
                let disp = raw as i32;
                (insn_addr as i64 + 6 + disp as i64) as u64
            } else {
                raw as u64
            };

            if let Some(name) = import_addrs.get(&target) {
                results.push(ImportCallSite {
                    caller_addr: insn_addr,
                    import_name: name.clone(),
                    instruction: format!("call [0x{target:x}]"),
                });
            }
        }
    }
    results
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringXref {
    pub string: String,
    pub string_rva: u64,
    pub code_addr: u64,
    pub register: String,
    #[serde(default)]
    pub encoding: String,
}

/// Find code that references a given string via LEA instructions (PE).
/// Searches both UTF-16LE and ASCII encodings.
pub fn find_string_xrefs(bin: &Binary, needle: &str) -> Vec<StringXref> {
    if bin.format != BinaryFormat::Pe || needle.is_empty() {
        return vec![];
    }
    let bytes = &bin.mmap;
    let Ok(pe) = goblin::pe::PE::parse(bytes) else {
        return vec![];
    };
    if !pe.is_64 && bin.arch != "x86" {
        return vec![];
    }

    let image_base = pe.image_base as u64;

    // Gather target RVAs for both UTF-16LE and ASCII occurrences.
    let mut string_rvas: HashSet<u64> = HashSet::new();
    let mut encodings: HashMap<u64, String> = HashMap::new();

    let needle_u16: Vec<u8> = needle.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    let needle_ascii: Vec<u8> = needle.as_bytes().to_vec();

    let mut collect = |pat: &[u8], enc: &str| {
        if pat.is_empty() {
            return;
        }
        let mut pos = 0;
        while pos + pat.len() <= bytes.len() {
            if let Some(idx) = bytes[pos..].windows(pat.len()).position(|w| w == pat) {
                let file_off = pos + idx;
                if let Some(rva) = file_offset_to_rva(&pe, file_off) {
                    string_rvas.insert(rva);
                    encodings.entry(rva).or_insert_with(|| enc.to_string());
                }
                pos = pos + idx + 1;
            } else {
                break;
            }
        }
    };
    collect(&needle_u16, "utf16");
    collect(&needle_ascii, "ascii");

    if string_rvas.is_empty() {
        return vec![];
    }

    let reg_names_48 = ["rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi"];
    let reg_names_4c = ["r8","r9","r10","r11","r12","r13","r14","r15"];

    let mut results = Vec::new();

    for section in &pe.sections {
        if section.characteristics & 0x2000_0000 == 0 {
            continue;
        }
        let sec_file_off = section.pointer_to_raw_data as usize;
        let sec_file_len = section.size_of_raw_data as usize;
        let sec_rva = section.virtual_address as u64;
        let code = match bytes.get(sec_file_off..sec_file_off + sec_file_len) {
            Some(c) => c,
            None => continue,
        };

        for i in 0..code.len().saturating_sub(7) {
            let b0 = code[i];
            let b1 = code[i + 1];
            if pe.is_64 {
                if (b0 == 0x48 || b0 == 0x4c) && b1 == 0x8d {
                    let modrm = code[i + 2];
                    if (modrm & 0xc7) == 0x05 {
                        let disp = i32::from_le_bytes([code[i+3], code[i+4], code[i+5], code[i+6]]);
                        let insn_rva = sec_rva + i as u64;
                        let target_rva = ((insn_rva + 7) as i64 + disp as i64) as u64;
                        if string_rvas.contains(&target_rva) {
                            let reg_idx = ((modrm >> 3) & 7) as usize;
                            let reg = if b0 == 0x4c { reg_names_4c[reg_idx] } else { reg_names_48[reg_idx] };
                            results.push(StringXref {
                                string: needle.to_string(),
                                string_rva: target_rva,
                                code_addr: image_base + insn_rva,
                                register: reg.to_string(),
                                encoding: encodings.get(&target_rva).cloned().unwrap_or_default(),
                            });
                        }
                    }
                }
            } else if b0 == 0x8d {
                let modrm = code[i + 1];
                if (modrm & 0xc7) == 0x05 {
                    let addr = u32::from_le_bytes([code[i+2], code[i+3], code[i+4], code[i+5]]) as u64;
                    let target_rva = addr.wrapping_sub(image_base);
                    if string_rvas.contains(&target_rva) {
                        let reg_idx = ((modrm >> 3) & 7) as usize;
                        let reg = ["eax","ecx","edx","ebx","esp","ebp","esi","edi"][reg_idx];
                        results.push(StringXref {
                            string: needle.to_string(),
                            string_rva: target_rva,
                            code_addr: image_base + sec_rva + i as u64,
                            register: reg.to_string(),
                            encoding: encodings.get(&target_rva).cloned().unwrap_or_default(),
                        });
                    }
                }
            }
        }
    }

    results.sort_by_key(|x| x.code_addr);
    results
}

/// A code or data reference to an arbitrary address.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddrRef {
    /// Address of the instruction (or data slot for `data_ptr`).
    pub code_addr: u64,
    pub instruction: String,
    /// call, jmp, lea, mov, data_ptr, ...
    pub kind: String,
}

/// Find direct calls, branches, RIP-relative operand references, absolute
/// operand references and data pointers to `target`.
pub fn find_addr_refs(bin: &Binary, target: u64) -> Vec<AddrRef> {
    let mut refs: Vec<AddrRef> = Vec::new();

    // 1. Code references.
    for (sec_base, file_off, file_len) in executable_sections(bin) {
        let Some(code) = bin.mmap.get(file_off..file_off.saturating_add(file_len)) else {
            continue;
        };
        let Ok(insns) = crate::disasm::linear_disasm(code, sec_base, &bin.arch, 0) else {
            continue;
        };
        for insn in insns {
            if let Some(r) = ref_for_insn(&insn, target) {
                refs.push(r);
            }
        }
    }

    // 2. Data pointer references (vtables, function tables, callback arrays).
    let sections = all_sections(bin);
    let ptr_size = if bin.arch == "x86" || bin.arch == "arm" || bin.arch == "mips" {
        4usize
    } else {
        8usize
    };
    for s in &sections {
        if s.executable || s.raw_size < ptr_size || s.raw_off >= bin.mmap.len() {
            continue;
        }
        let start_raw = s.raw_off.saturating_sub(s.raw_off % ptr_size);
        // Align scan start to the section, stepping by pointer size.
        let mut off = start_raw;
        let end = (s.raw_off + s.raw_size).min(bin.mmap.len());
        while off + ptr_size <= end {
            let va = s.va + (off - s.raw_off) as u64;
            let val = if ptr_size == 8 {
                u64::from_le_bytes(bin.mmap[off..off + 8].try_into().unwrap())
            } else {
                u32::from_le_bytes(bin.mmap[off..off + 4].try_into().unwrap()) as u64
            };
            if val == target {
                refs.push(AddrRef {
                    code_addr: va,
                    instruction: format!("ptr -> 0x{target:x}"),
                    kind: "data_ptr".to_string(),
                });
            }
            off += ptr_size;
        }
    }

    refs.sort_by_key(|r| (r.code_addr, r.kind.clone()));
    refs.dedup_by(|a, b| a.code_addr == b.code_addr && a.kind == b.kind);
    refs
}

fn ref_for_insn(insn: &crate::disasm::Insn, target: u64) -> Option<AddrRef> {
    let m = insn.mnemonic.as_str();

    // Direct call / jump immediate.
    if m == "call" || m == "jmp" || m.starts_with('j') || m == "bl" || m == "b" {
        if let Some(t) = first_hex_token(&insn.operands) {
            if t == target {
                return Some(AddrRef {
                    code_addr: insn.address,
                    instruction: insn.text.clone(),
                    kind: if m == "call" { "call" } else { "jmp" }.to_string(),
                });
            }
        }
    }

    // RIP-relative reference.
    if let Some(t) = crate::annotate::rip_target(insn) {
        if t == target {
            return Some(AddrRef {
                code_addr: insn.address,
                instruction: insn.text.clone(),
                kind: m.to_string(),
            });
        }
    }

    // Absolute hex operand / displacement.
    for t in all_hex_tokens(&insn.operands) {
        if t == target {
            return Some(AddrRef {
                code_addr: insn.address,
                instruction: insn.text.clone(),
                kind: m.to_string(),
            });
        }
    }
    None
}

fn first_hex_token(s: &str) -> Option<u64> {
    all_hex_tokens(s).into_iter().next()
}

fn all_hex_tokens(s: &str) -> Vec<u64> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
            let mut j = i + 2;
            while j < bytes.len() && (bytes[j] as char).is_ascii_hexdigit() {
                j += 1;
            }
            if j > i + 2 {
                if let Ok(v) = u64::from_str_radix(&s[i + 2..j], 16) {
                    out.push(v);
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Parse a GUID string (with or without braces/dashes variants) to its
/// little-endian on-disk byte representation.
pub fn parse_guid_to_bytes_le(guid: &str) -> Option<[u8; 16]> {
    let s = guid.trim().trim_start_matches('{').trim_end_matches('}');
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 5 {
        return None;
    }
    if parts[0].len() != 8 || parts[1].len() != 4 || parts[2].len() != 4 || parts[3].len() != 4 || parts[4].len() != 12 {
        return None;
    }
    let d1 = u32::from_str_radix(parts[0], 16).ok()?;
    let d2 = u16::from_str_radix(parts[1], 16).ok()?;
    let d3 = u16::from_str_radix(parts[2], 16).ok()?;
    let rest = format!("{}{}", parts[3], parts[4]);
    if rest.len() != 16 {
        return None;
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    for i in 0..8 {
        out[8 + i] = u8::from_str_radix(&rest[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Find all virtual addresses where `guid` appears on disk.
pub fn find_guid_locations(bin: &Binary, guid: &str) -> Vec<u64> {
    let Some(pat) = parse_guid_to_bytes_le(guid) else {
        return vec![];
    };
    let sections = all_sections(bin);
    let bytes = &bin.mmap;
    let mut out = Vec::new();
    let mut pos = 0;
    while pos + 16 <= bytes.len() {
        if let Some(idx) = bytes[pos..].windows(16).position(|w| w == pat) {
            let file_off = pos + idx;
            if let Some(va) = offset_to_va(&sections, file_off) {
                out.push(va);
            }
            pos = pos + idx + 1;
        } else {
            break;
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// An aligned run of pointers into executable code (candidate vtable).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateVtable {
    pub addr: u64,
    pub entries: Vec<u64>,
}

/// Scan non-executable data sections for aligned runs of pointers into
/// executable sections. These are candidate C++/COM vtables.
pub fn find_vtables(bin: &Binary, min_entries: usize) -> Vec<CandidateVtable> {
    let sections = all_sections(bin);
    let exec_ranges: Vec<(u64, u64)> = sections
        .iter()
        .filter(|s| s.executable)
        .map(|s| (s.va, s.va + s.vsize.max(s.raw_size as u64)))
        .collect();
    if exec_ranges.is_empty() {
        return vec![];
    }
    let ptr_size = if bin.arch == "x86" || bin.arch == "arm" || bin.arch == "mips" {
        4usize
    } else {
        8usize
    };
    let is_code = |v: u64| exec_ranges.iter().any(|&(a, b)| v >= a && v < b);

    let mut out = Vec::new();
    for s in &sections {
        if s.executable || s.raw_size < ptr_size || s.raw_off >= bin.mmap.len() {
            continue;
        }
        // Skip relocation sections: pointer fixups are all code refs but not vtables.
        if s.name == ".reloc" || s.name == ".rela.dyn" || s.name == ".rela.plt" {
            continue;
        }
        let end = (s.raw_off + s.raw_size).min(bin.mmap.len());
        let mut off = s.raw_off - (s.raw_off % ptr_size);
        let mut run_start: Option<usize> = None;
        let mut run: Vec<u64> = Vec::new();

        while off + ptr_size <= end {
            let val = if ptr_size == 8 {
                u64::from_le_bytes(bin.mmap[off..off + 8].try_into().unwrap())
            } else {
                u32::from_le_bytes(bin.mmap[off..off + 4].try_into().unwrap()) as u64
            };
            if is_code(val) {
                if run_start.is_none() {
                    run_start = Some(off);
                }
                run.push(val);
            } else {
                if run.len() >= min_entries {
                    if let Some(rs) = run_start {
                        out.push(CandidateVtable {
                            addr: s.va + (rs - s.raw_off) as u64,
                            entries: std::mem::take(&mut run),
                        });
                    }
                }
                run.clear();
                run_start = None;
            }
            off += ptr_size;
        }
        if run.len() >= min_entries {
            if let Some(rs) = run_start {
                out.push(CandidateVtable {
                    addr: s.va + (rs - s.raw_off) as u64,
                    entries: run,
                });
            }
        }
    }
    out.sort_by_key(|v| v.addr);
    out
}

/// Find the IAT entries with their virtual addresses (for PE binaries).
pub fn iat_entries(bin: &Binary) -> Vec<(u64, String)> {
    let map = resolve_import_addresses(bin);
    let mut entries: Vec<(u64, String)> = map.into_iter().collect();
    entries.sort_by_key(|&(addr, _)| addr);
    entries
}

fn file_offset_to_rva(pe: &goblin::pe::PE, file_off: usize) -> Option<u64> {
    for section in &pe.sections {
        let raw_start = section.pointer_to_raw_data as usize;
        let raw_end = raw_start + section.size_of_raw_data as usize;
        if file_off >= raw_start && file_off < raw_end {
            return Some(section.virtual_address as u64 + (file_off - raw_start) as u64);
        }
    }
    None
}

fn pe_rva_to_offset(pe: &goblin::pe::PE, rva: u64) -> Option<usize> {
    for section in &pe.sections {
        let va = section.virtual_address as u64;
        let span = section.virtual_size.max(section.size_of_raw_data) as u64;
        if rva >= va && rva < va + span {
            let delta = (rva - va) as usize;
            if delta < section.size_of_raw_data as usize {
                return Some(section.pointer_to_raw_data as usize + delta);
            }
        }
    }
    None
}

fn read_cstr(bytes: &[u8], off: usize) -> Option<String> {
    if off >= bytes.len() {
        return None;
    }
    let end = bytes[off..]
        .iter()
        .position(|&b| b == 0)
        .map(|p| off + p)
        .unwrap_or(bytes.len());
    let s = String::from_utf8_lossy(&bytes[off..end]).to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReparseCheck {
    pub call_addr: u64,
    pub import_name: String,
    pub has_reparse_flag: bool,
    pub flags_value: Option<u32>,
    pub access_value: Option<u32>,
}

/// Analyze CreateFileW and NtCreateFile call sites for FILE_FLAG_OPEN_REPARSE_POINT /
/// FILE_OPEN_REPARSE_POINT (0x200000). Returns each call site with its safety status.
pub fn check_reparse_safety(bin: &Binary) -> Vec<ReparseCheck> {
    use crate::disasm::linear_disasm;

    let all_calls = find_import_calls(bin);
    let file_calls: Vec<_> = all_calls.iter().filter(|cs| {
        let sym = cs.import_name.split('!').last().unwrap_or(&cs.import_name);
        sym.eq_ignore_ascii_case("CreateFileW")
            || sym.eq_ignore_ascii_case("CreateFileA")
            || sym.eq_ignore_ascii_case("NtCreateFile")
    }).collect();

    if file_calls.is_empty() {
        return vec![];
    }

    let bytes = &bin.mmap;
    let sections = executable_sections(bin);

    let mut results = Vec::new();
    for cs in &file_calls {
        let mut check = ReparseCheck {
            call_addr: cs.caller_addr,
            import_name: cs.import_name.clone(),
            has_reparse_flag: false,
            flags_value: None,
            access_value: None,
        };

        for (sec_base, file_off, file_len) in &sections {
            let sec_end = *sec_base + *file_len as u64;
            if cs.caller_addr < *sec_base || cs.caller_addr >= sec_end {
                continue;
            }
            let code = match bytes.get(*file_off..*file_off + *file_len) {
                Some(c) => c,
                None => continue,
            };
            let call_off = (cs.caller_addr - sec_base) as usize;
            let scan_start = call_off.saturating_sub(160);
            let start_addr = sec_base + scan_start as u64;

            if let Ok(insns) = linear_disasm(&code[scan_start..call_off + 7], start_addr, &bin.arch, 40) {
                let call_idx = insns.iter().position(|i| i.address == cs.caller_addr);
                let start_idx = call_idx.map(|ci| ci.saturating_sub(20)).unwrap_or(0);
                let end_idx = call_idx.unwrap_or(insns.len());

                let is_ntcreate = cs.import_name.to_lowercase().contains("ntcreatefile");
                // CreateFileW: flags at [rsp+0x28]; NtCreateFile: CreateOptions at [rsp+0x40]
                let flags_offset = if is_ntcreate { "0x40" } else { "0x28" };

                for insn in &insns[start_idx..end_idx] {
                    if !insn.mnemonic.starts_with("mov") {
                        continue;
                    }
                    let parts: Vec<&str> = insn.operands.splitn(2, ", ").collect();
                    if parts.len() != 2 { continue; }
                    let dest = parts[0].trim();
                    let src = parts[1].trim();

                    let val = if src.starts_with("0x") {
                        u64::from_str_radix(src.trim_start_matches("0x"), 16).ok()
                    } else if !src.starts_with('-') && src.chars().all(|c| c.is_ascii_digit()) {
                        src.parse::<u64>().ok()
                    } else {
                        None
                    };
                    let Some(v) = val else { continue };
                    let v32 = v as u32;

                    // Check flags at the correct stack offset
                    let is_flags_dest = dest.contains(&format!("rsp + {flags_offset}"))
                        || dest.contains(&format!("rsp + {}", flags_offset.to_uppercase()))
                        || dest.contains(&format!("rsp+{flags_offset}"));

                    // Also match negative rbp offsets used for stack params
                    let is_stack_param = dest.contains("[r") || dest.contains("[rsp") || dest.contains("[rbp");

                    if is_flags_dest && v32 & 0x200000 != 0 {
                        check.has_reparse_flag = true;
                        check.flags_value = Some(v32);
                    } else if is_stack_param && v32 & 0x200000 != 0 && check.flags_value.is_none() {
                        // Heuristic: any stack write with 0x200000 in a plausible range
                        let valid_flag_bits: u32 = 0xFF_F0_0000 | 0x80;
                        if v32 & !valid_flag_bits == 0 {
                            check.has_reparse_flag = true;
                            check.flags_value = Some(v32);
                        }
                    }

                    // DesiredAccess is in edx for both CreateFileW and NtCreateFile
                    if dest == "edx" && v32 >= 0x10000 {
                        check.access_value = Some(v32);
                    }
                }
            }
            break;
        }

        results.push(check);
    }
    results
}

/// Resolve IAT (and PE delay-import) slot addresses to `dll!symbol` strings.
pub fn resolve_import_addresses(bin: &Binary) -> HashMap<u64, String> {
    let mut map = HashMap::new();
    let bytes = &bin.mmap;

    match bin.format {
        BinaryFormat::Elf => {
            if let Ok(elf) = goblin::elf::Elf::parse(bytes) {
                let plt_sh = elf.section_headers.iter().find(|s| {
                    elf.shdr_strtab
                        .get_at(s.sh_name)
                        .map_or(false, |n| n == ".plt" || n == ".plt.sec" || n == ".plt.got")
                });

                if let Some(plt) = plt_sh {
                    let plt_base = plt.sh_addr;
                    let entry_size = if plt.sh_entsize > 0 {
                        plt.sh_entsize
                    } else {
                        16
                    };

                    for (i, reloc) in elf.pltrelocs.iter().enumerate() {
                        let sym_idx = reloc.r_sym;
                        if let Some(sym) = elf.dynsyms.get(sym_idx) {
                            if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                                if !name.is_empty() {
                                    let plt_addr = plt_base + ((i as u64 + 1) * entry_size);
                                    map.insert(plt_addr, name.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
        BinaryFormat::Pe => {
            if let Ok(pe) = goblin::pe::PE::parse(bytes) {
                // Build IAT address map from import directory entries.
                // goblin's import.rva points to ILT entries, but ff 15
                // instructions target IAT entries. Walk the import
                // directory to get the actual IAT base per DLL.
                if let Some(ref idata) = pe.import_data {
                    let ptr_size: u64 = if pe.is_64 { 8 } else { 4 };
                    for desc in &idata.import_data {
                        let iat_base =
                            desc.import_directory_entry.import_address_table_rva as u64;
                        let ilt = match &desc.import_lookup_table {
                            Some(t) => t,
                            None => continue,
                        };
                        for (idx, entry) in ilt.iter().enumerate() {
                            use goblin::pe::import::SyntheticImportLookupTableEntry::*;
                            let iat_addr =
                                pe.image_base as u64 + iat_base + idx as u64 * ptr_size;
                            let name = match entry {
                                HintNameTableRVA((_hint, hne)) => {
                                    format!("{}!{}", desc.name, hne.name)
                                }
                                OrdinalNumber(ord) => {
                                    format!("{}!ord_{}", desc.name, ord)
                                }
                            };
                            map.insert(iat_addr, name);
                        }
                    }
                } else {
                    for import in &pe.imports {
                        let name = if import.name.is_empty() {
                            format!("{}!ord_{}", import.dll, import.ordinal)
                        } else {
                            format!("{}!{}", import.dll, import.name)
                        };
                        let addr = pe.image_base as u64 + import.rva as u64;
                        map.insert(addr, name);
                    }
                }

                // Delay-load import tables (goblin does not parse these).
                parse_delay_imports(bytes, &pe, &mut map);
            }
        }
        _ => {}
    }

    map
}

fn parse_delay_imports(
    bytes: &[u8],
    pe: &goblin::pe::PE,
    map: &mut HashMap<u64, String>,
) {
    let Some(oh) = pe.header.optional_header.as_ref() else {
        return;
    };
    let Some(dd) = oh.data_directories.get_delay_import_descriptor() else {
        return;
    };
    if dd.size == 0 || dd.virtual_address == 0 {
        return;
    }
    let image_base = pe.image_base as u64;
    let ptr_size: u64 = if pe.is_64 { 8 } else { 4 };
    let Some(desc_off) = pe_rva_to_offset(pe, dd.virtual_address as u64) else {
        return;
    };
    let desc_count = (dd.size as usize / 32).min(256);

    for i in 0..desc_count {
        let off = desc_off + i * 32;
        if off + 32 > bytes.len() {
            break;
        }
        let attr = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        let name_addr = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap()) as u64;
        let iat_addr = u32::from_le_bytes(bytes[off + 12..off + 16].try_into().unwrap()) as u64;
        let int_addr = u32::from_le_bytes(bytes[off + 16..off + 20].try_into().unwrap()) as u64;
        if name_addr == 0 && iat_addr == 0 && int_addr == 0 {
            break;
        }
        // Bit 0 of attributes: addresses are RVAs (typical) vs VAs.
        let to_rva = |a: u64| if attr & 1 != 0 { a } else { a.wrapping_sub(image_base) };
        let name_rva = to_rva(name_addr);
        let Some(name_off) = pe_rva_to_offset(pe, name_rva) else {
            continue;
        };
        let Some(dll) = read_cstr(bytes, name_off) else {
            continue;
        };
        let int_rva = to_rva(int_addr);
        let iat_rva = to_rva(iat_addr);
        let Some(int_off) = pe_rva_to_offset(pe, int_rva) else {
            continue;
        };
        for j in 0..512u64 {
            let entry_off = int_off + (j * ptr_size) as usize;
            if entry_off + ptr_size as usize > bytes.len() {
                break;
            }
            let thunk = if ptr_size == 8 {
                u64::from_le_bytes(bytes[entry_off..entry_off + 8].try_into().unwrap())
            } else {
                u32::from_le_bytes(bytes[entry_off..entry_off + 4].try_into().unwrap()) as u64
            };
            if thunk == 0 {
                break;
            }
            let high_bit = 1u64 << (ptr_size * 8 - 1);
            let sym = if thunk & high_bit != 0 {
                format!("ord_{}", thunk & 0xffff)
            } else {
                let hn_rva = to_rva(thunk);
                match pe_rva_to_offset(pe, hn_rva).and_then(|o| read_cstr(bytes, o + 2)) {
                    Some(n) => n,
                    None => continue,
                }
            };
            let slot_va = image_base + iat_rva + j * ptr_size;
            map.insert(slot_va, format!("{}!{}", dll, sym));
        }
    }
}

/// Find an ASCII or UTF-16 string at a virtual address (used by tests/tools).
pub fn string_at_va(bin: &Binary, va: u64) -> Option<String> {
    let sections: Vec<SectionInfo> = all_sections(bin);
    let s = sections
        .iter()
        .find(|s| va >= s.va && va < s.va + s.vsize.max(s.raw_size as u64) && s.raw_size > 0)?;
    if s.executable {
        return None;
    }
    let off = s.raw_off + (va - s.va) as usize;
    if off >= bin.mmap.len() {
        return None;
    }
    let slice = &bin.mmap[off..(off + 180).min(bin.mmap.len())];
    // ASCII first
    let ascii_len = slice
        .iter()
        .take_while(|&&b| b >= 0x20 && b < 0x7f)
        .count();
    if ascii_len >= 4 && slice.get(ascii_len) == Some(&0) {
        return Some(String::from_utf8_lossy(&slice[..ascii_len]).to_string());
    }
    // UTF-16LE
    let mut w = String::new();
    let mut i = 0;
    while i + 1 < slice.len() {
        let c = u16::from_le_bytes([slice[i], slice[i + 1]]);
        if c == 0 {
            break;
        }
        if c < 0x20 || c > 0x7e {
            return None;
        }
        w.push(c as u8 as char);
        i += 2;
    }
    if w.len() >= 4 {
        Some(w)
    } else {
        None
    }
}
