//! Cross-reference analysis: map call sites to import targets via byte-pattern scanning.

use crate::binary::Binary;
use crate::format::BinaryFormat;
use crate::function::text_section;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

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
        let Some((base_vaddr, file_off, file_len)) = text_section(bin) else {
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

/// Return all executable sections as `(base_vaddr, file_offset, file_len)`.
fn executable_sections(bin: &Binary) -> Vec<(u64, usize, usize)> {
    let bytes = &bin.mmap;
    match bin.format {
        BinaryFormat::Pe => {
            let Ok(pe) = goblin::pe::PE::parse(bytes) else {
                return vec![];
            };
            pe.sections
                .iter()
                .filter(|s| s.characteristics & 0x20000000 != 0) // IMAGE_SCN_MEM_EXECUTE
                .map(|s| {
                    (
                        pe.image_base as u64 + s.virtual_address as u64,
                        s.pointer_to_raw_data as usize,
                        s.size_of_raw_data as usize,
                    )
                })
                .collect()
        }
        BinaryFormat::Elf => {
            let Ok(elf) = goblin::elf::Elf::parse(bytes) else {
                return vec![];
            };
            elf.program_headers
                .iter()
                .filter(|ph| {
                    ph.p_type == goblin::elf::program_header::PT_LOAD
                        && ph.p_flags & goblin::elf::program_header::PF_X != 0
                })
                .map(|ph| (ph.p_vaddr, ph.p_offset as usize, ph.p_filesz as usize))
                .collect()
        }
        _ => vec![],
    }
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

fn resolve_import_addresses(bin: &Binary) -> HashMap<u64, String> {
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
            }
        }
        _ => {}
    }

    map
}
