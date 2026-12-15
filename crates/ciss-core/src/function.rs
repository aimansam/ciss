//! Function boundary recovery: symbol table + call-target heuristics.

use crate::binary::Binary;
use crate::disasm::{recover_blocks, Function};
use crate::format::BinaryFormat;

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

/// Recover a list of functions by combining symbol-table entries with
/// recursive-descent disassembly.
pub fn recover_functions(bin: &Binary) -> Vec<Function> {
    let Some((base_vaddr, file_off, file_len)) = text_section(bin) else {
        return vec![];
    };

    let bytes = &bin.mmap;
    let code = bytes
        .get(file_off..file_off.saturating_add(file_len))
        .unwrap_or(&[]);

    let mut entries: Vec<(u64, String)> = symbol_functions(bin, base_vaddr);

    if let Some(ep) = bin.entry_point {
        if !entries.iter().any(|(a, _)| *a == ep) {
            entries.push((ep, "entry".to_string()));
        }
    }

    let mut functions = Vec::new();
    for (addr, name) in entries {
        if addr < base_vaddr {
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

/// Collect `(address, name)` pairs for function-like symbols in the code section.
fn symbol_functions(bin: &Binary, base_vaddr: u64) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let bytes = &bin.mmap;

    match bin.format {
        BinaryFormat::Elf => {
            use goblin::elf::Elf;
            if let Ok(elf) = Elf::parse(bytes) {
                for sym in elf.syms.iter().chain(elf.dynsyms.iter()) {
                    if sym.is_function() && sym.st_value >= base_vaddr {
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
                        let addr = base_vaddr + exp.rva as u64;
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
                                    && nlist.n_value >= base_vaddr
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
