//! Function boundary recovery: symbol table + exception directory + call-target heuristics.

use super::binary::Binary;
use super::disasm::{linear_disasm, recover_blocks, BasicBlock, Function, Insn};
use super::format::BinaryFormat;

/// Metadata for a single section/segment of the binary.
#[derive(Debug, Clone)]
pub struct SectionInfo {
    pub name: String,
    pub va: u64,
    pub vsize: u64,
    pub raw_off: usize,
    pub raw_size: usize,
    pub executable: bool,
}

/// Enumerate all sections/segments of the loaded binary.
pub fn all_sections(bin: &Binary) -> Vec<SectionInfo> {
    let bytes = &bin.mmap;
    match bin.format {
        BinaryFormat::Pe => {
            use goblin::pe::PE;
            let Ok(pe) = PE::parse(bytes) else {
                return vec![];
            };
            pe.sections
                .iter()
                .map(|s| SectionInfo {
                    name: s.name().unwrap_or("").to_string(),
                    va: pe.image_base as u64 + s.virtual_address as u64,
                    vsize: s.virtual_size as u64,
                    raw_off: s.pointer_to_raw_data as usize,
                    raw_size: s.size_of_raw_data as usize,
                    executable: s.characteristics & 0x2000_0000 != 0,
                })
                .collect()
        }
        BinaryFormat::Elf => {
            use goblin::elf::Elf;
            let Ok(elf) = Elf::parse(bytes) else {
                return vec![];
            };
            elf.section_headers
                .iter()
                .map(|s| SectionInfo {
                    name: elf.shdr_strtab.get_at(s.sh_name).unwrap_or("").to_string(),
                    va: s.sh_addr,
                    vsize: s.sh_size,
                    raw_off: s.sh_offset as usize,
                    raw_size: s.sh_size as usize,
                    executable: s.sh_flags & 0x4 != 0, // SHF_EXECINSTR
                })
                .collect()
        }
        BinaryFormat::MachO => {
            use goblin::mach::Mach;
            let Ok(mach) = Mach::parse(bytes) else {
                return vec![];
            };
            match mach {
                Mach::Binary(m) => m
                    .segments
                    .iter()
                    .map(|s| SectionInfo {
                        name: s.name().unwrap_or("").to_string(),
                        va: s.vmaddr,
                        vsize: s.vmsize,
                        raw_off: s.fileoff as usize,
                        raw_size: s.filesize as usize,
                        executable: (s.initprot
                            & goblin::mach::constants::VM_PROT_EXECUTE)
                            != 0,
                    })
                    .collect(),
                Mach::Fat(_) => vec![],
            }
        }
        BinaryFormat::Raw => vec![],
    }
}

/// Map a virtual address to a file offset using section metadata.
pub fn va_to_offset(sections: &[SectionInfo], va: u64) -> Option<usize> {
    for s in sections {
        if va >= s.va && va < s.va + s.vsize {
            let delta = (va - s.va) as usize;
            if delta < s.raw_size {
                return Some(s.raw_off + delta);
            }
        }
    }
    None
}

/// Map a file offset to a virtual address using section metadata.
pub fn offset_to_va(sections: &[SectionInfo], off: usize) -> Option<u64> {
    for s in sections {
        if off >= s.raw_off && off < s.raw_off + s.raw_size {
            let delta = (off - s.raw_off) as u64;
            if delta < s.vsize.max(1) {
                return Some(s.va + delta);
            }
        }
    }
    None
}

/// Return all executable sections as `(base_vaddr, file_offset, file_len)`.
pub fn executable_sections(bin: &Binary) -> Vec<(u64, usize, usize)> {
    all_sections(bin)
        .into_iter()
        .filter(|s| s.executable && s.raw_size > 0)
        .map(|s| (s.va, s.raw_off, s.raw_size))
        .collect()
}

/// Recover the code section's virtual address and file offset range.
///
/// Returns `(base_vaddr, file_offset, file_len)` for the primary executable
/// section, or `None` if one cannot be determined.
pub fn text_section(bin: &Binary) -> Option<(u64, usize, usize)> {
    let bytes = &bin.mmap;
    match bin.format {
        BinaryFormat::Elf => {
            use goblin::elf::Elf;
            let elf = Elf::parse(bytes).ok()?;
            let sh = elf
                .section_headers
                .iter()
                .find(|s| elf.shdr_strtab.get_at(s.sh_name).unwrap_or("") == ".text")?;
            Some((sh.sh_addr, sh.sh_offset as usize, sh.sh_size as usize))
        }
        BinaryFormat::Pe => {
            use goblin::pe::PE;
            let pe = PE::parse(bytes).ok()?;
            let sec = pe.sections.iter().find(|s| s.name().unwrap_or("") == ".text")?;
            Some((
                pe.image_base as u64 + sec.virtual_address as u64,
                sec.pointer_to_raw_data as usize,
                sec.size_of_raw_data as usize,
            ))
        }
        BinaryFormat::MachO => {
            use goblin::mach::Mach;
            let mach = Mach::parse(bytes).ok()?;
            let m = match mach {
                Mach::Binary(m) => m,
                Mach::Fat(_) => return None,
            };
            let seg = m.segments.iter().find(|s| {
                s.name().map(|n| n.contains("TEXT")).unwrap_or(false)
                    && (s.initprot & goblin::mach::constants::VM_PROT_EXECUTE) != 0
            })?;
            Some((seg.vmaddr, seg.fileoff as usize, seg.filesize as usize))
        }
        BinaryFormat::Raw => None,
    }
}

/// Find the section containing a given virtual address.
/// Returns `(section_base_vaddr, file_offset, file_len)`.
pub fn section_for_addr(bin: &Binary, addr: u64) -> Option<(u64, usize, usize)> {
    let bytes = &bin.mmap;
    match bin.format {
        BinaryFormat::Pe => {
            use goblin::pe::PE;
            let pe = PE::parse(bytes).ok()?;
            for sec in &pe.sections {
                let base = pe.image_base as u64 + sec.virtual_address as u64;
                let vsize = sec.virtual_size as u64;
                if addr >= base && addr < base + vsize {
                    return Some((
                        base,
                        sec.pointer_to_raw_data as usize,
                        sec.size_of_raw_data as usize,
                    ));
                }
            }
            None
        }
        BinaryFormat::Elf => {
            use goblin::elf::Elf;
            let elf = Elf::parse(bytes).ok()?;
            for ph in &elf.program_headers {
                if ph.p_type == goblin::elf::program_header::PT_LOAD
                    && addr >= ph.p_vaddr
                    && addr < ph.p_vaddr + ph.p_memsz
                {
                    return Some((
                        ph.p_vaddr,
                        ph.p_offset as usize,
                        ph.p_filesz as usize,
                    ));
                }
            }
            None
        }
        BinaryFormat::MachO => {
            use goblin::mach::Mach;
            let mach = Mach::parse(bytes).ok()?;
            if let Mach::Binary(m) = mach {
                for seg in m.segments.iter() {
                    if addr >= seg.vmaddr && addr < seg.vmaddr + seg.vmsize {
                        return Some((
                            seg.vmaddr,
                            seg.fileoff as usize,
                            seg.filesize as usize,
                        ));
                    }
                }
            }
            None
        }
        BinaryFormat::Raw => None,
    }
}

/// Recover a list of functions by combining symbol-table entries, the PE
/// exception directory (x86_64 `.pdata`), and recursive-descent disassembly.
pub fn recover_functions(bin: &Binary) -> Vec<Function> {
    let sections = executable_sections(bin);
    if sections.is_empty() {
        return vec![];
    }
    let bytes = &bin.mmap;

    // (start, end_hint, name)
    let mut entries: Vec<(u64, Option<u64>, String)> = Vec::new();

    for (addr, name) in symbol_functions(bin) {
        entries.push((addr, None, name));
    }

    // PE x86_64 exception directory: authoritative function table for stripped
    // binaries that have no export/import symbols.
    if bin.format == BinaryFormat::Pe {
        if let Ok(pe) = goblin::pe::PE::parse(bytes) {
            if let Some(ref ed) = pe.exception_data {
                let image_base = pe.image_base as u64;
                for rf in ed.functions().flatten() {
                    let start = image_base + rf.begin_address as u64;
                    let end = image_base + rf.end_address as u64;
                    if end > start {
                        entries.push((start, Some(end), format!("sub_{start:x}")));
                    }
                }
            }
        }
    }

    if let Some(ep) = bin.entry_point {
        if !entries.iter().any(|(a, _, _)| *a == ep) {
            entries.push((ep, None, "entry".to_string()));
        }
    }

    // Deduplicate by start address, preferring named entries.
    entries.sort_by_key(|(addr, _, _)| *addr);
    let mut deduped: Vec<(u64, Option<u64>, String)> = Vec::new();
    for (addr, end, name) in entries {
        if let Some(last) = deduped.last_mut() {
            if last.0 == addr {
                if last.2.starts_with("sub_") && !name.starts_with("sub_") {
                    last.2 = name;
                }
                if last.1.is_none() {
                    last.1 = end;
                }
                continue;
            }
        }
        deduped.push((addr, end, name));
    }

    let mut functions = Vec::new();
    for (addr, end_hint, name) in deduped {
        let Some((base_vaddr, file_off, file_len)) = sections
            .iter()
            .copied()
            .find(|(b, _, l)| addr >= *b && addr < *b + *l as u64)
        else {
            continue;
        };
        let code = match bytes.get(file_off..file_off.saturating_add(file_len)) {
            Some(c) => c,
            None => continue,
        };

        // For functions with a known range from `.pdata`, do a fast bounded
        // linear disassembly instead of exhaustive recursive descent.
        if let Some(end) = end_hint {
            let limit = end.min(base_vaddr + file_len as u64);
            let start_off = (addr - base_vaddr) as usize;
            let len = limit.saturating_sub(addr) as usize;
            if start_off >= code.len() || len == 0 {
                continue;
            }
            let sliced = &code[start_off..(start_off + len).min(code.len())];
            let insns = linear_disasm(sliced, addr, &bin.arch, 0).unwrap_or_default();
            if insns.is_empty() {
                continue;
            }
            let end_actual = insns.last().map(|i| i.address + i.bytes.len() as u64).unwrap_or(end);
            let block = BasicBlock {
                start: addr,
                end: end_actual,
                instructions: insns,
                successors: vec![],
            };
            functions.push(Function {
                name,
                start: addr,
                end: end_actual,
                blocks: vec![block],
            });
            continue;
        }

        match recover_blocks(code, base_vaddr, addr, &bin.arch, 10_000) {
            Ok(blocks) => {
                let end = blocks.iter().map(|b| b.end).max().unwrap_or(addr);
                functions.push(Function {
                    name,
                    start: addr,
                    end,
                    blocks,
                });
            }
            Err(_) => {}
        }
    }

    functions.sort_by_key(|f| f.start);
    functions
}

/// Collect `(address, name)` pairs for function-like symbols.
fn symbol_functions(bin: &Binary) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let bytes = &bin.mmap;

    match bin.format {
        BinaryFormat::Elf => {
            use goblin::elf::Elf;
            if let Ok(elf) = Elf::parse(bytes) {
                for sym in elf.syms.iter().chain(elf.dynsyms.iter()) {
                    if sym.is_function() {
                        if let Some(name) = elf.strtab.get_at(sym.st_name) {
                            if !name.is_empty() {
                                out.push((sym.st_value, name.to_string()));
                            }
                        }
                    }
                }
            }
        }
        BinaryFormat::Pe => {
            use goblin::pe::PE;
            if let Ok(pe) = PE::parse(bytes) {
                for exp in &pe.exports {
                    if let Some(name) = exp.name {
                        let addr = pe.image_base as u64 + exp.rva as u64;
                        out.push((addr, name.to_string()));
                    }
                }
            }
        }
        BinaryFormat::MachO => {
            use goblin::mach::Mach;
            if let Ok(mach) = Mach::parse(bytes) {
                if let Mach::Binary(m) = mach {
                    if let Some(syms) = m.symbols {
                        for entry in syms.iter() {
                            if let Ok((name, nlist)) = entry {
                                // N_TYPE mask (0x0e): N_SECT (0x0e) == defined
                                // function symbols.
                                if nlist.get_type() == goblin::mach::symbols::N_SECT
                                    && !name.is_empty()
                                {
                                    out.push((nlist.n_value, name.to_string()));
                                }
                            }
                        }
                    }
                }
            }
        }
        BinaryFormat::Raw => {}
    }

    out
}

/// Resolve the symbol name for an address from exports/exception table.
pub fn symbol_at(bin: &Binary, addr: u64) -> Option<String> {
    for (a, name) in symbol_functions(bin) {
        if a == addr {
            return Some(name);
        }
    }
    if bin.format == BinaryFormat::Pe {
        if let Ok(pe) = goblin::pe::PE::parse(&bin.mmap) {
            if let Some(ref ed) = pe.exception_data {
                let rva = addr.checked_sub(pe.image_base as u64)?;
                if rva <= u32::MAX as u64 {
                    if let Ok(Some(rf)) = ed.find_function(rva as u32) {
                        if rf.begin_address as u64 == rva {
                            return Some(format!("sub_{addr:x}"));
                        }
                    }
                }
            }
        }
    }
    None
}

/// Find the function interval containing `addr`, if recoverable cheaply.
pub fn function_bounds(bin: &Binary, addr: u64) -> Option<(u64, u64, String)> {
    if bin.format == BinaryFormat::Pe {
        if let Ok(pe) = goblin::pe::PE::parse(&bin.mmap) {
            if let Some(ref ed) = pe.exception_data {
                let rva = addr.checked_sub(pe.image_base as u64)?;
                if rva <= u32::MAX as u64 {
                    if let Ok(Some(rf)) = ed.find_function(rva as u32) {
                        let start = pe.image_base as u64 + rf.begin_address as u64;
                        let end = pe.image_base as u64 + rf.end_address as u64;
                        let name = symbol_at(bin, start).unwrap_or_else(|| format!("sub_{start:x}"));
                        return Some((start, end, name));
                    }
                }
            }
        }
    }
    let funcs = recover_functions(bin);
    for f in funcs {
        if addr >= f.start && addr < f.end {
            return Some((f.start, f.end, f.name));
        }
    }
    None
}

// Re-export so existing callers can keep using `Insn` from here if needed.
#[allow(dead_code)]
fn _insn_type_hint(_: Insn) {}
