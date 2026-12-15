//! `ciss disasm` — disassemble instructions or recover functions.

use anyhow::Result;
use ciss_core::disasm::linear_disasm;
use ciss_core::function::{recover_functions, text_section};
use ciss_core::Binary;

pub fn run(file: &str, addr: Option<String>, count: usize, functions: bool) -> Result<()> {
    let bin = Binary::load(file)?;

    if functions {
        return disasm_functions(&bin);
    }

    // Determine the address to disassemble.
    let target = match addr {
        Some(a) => parse_addr(&a)?,
        None => {
            let Some((vaddr, _, _)) = text_section(&bin) else {
                anyhow::bail!("no code section found; specify --addr explicitly");
            };
            bin.entry_point.unwrap_or(vaddr)
        }
    };

    // Resolve target to file offset within the code section.
    let Some((vaddr, file_off, file_len)) = text_section(&bin) else {
        anyhow::bail!("no code section found to disassemble");
    };
    if target < vaddr {
        anyhow::bail!("address 0x{target:x} is outside the code section (starts 0x{vaddr:x})");
    }
    let offset = file_off + (target - vaddr) as usize;
    let code = &bin.mmap[offset..(file_off + file_len).min(bin.mmap.len())];

    let insns = linear_disasm(code, target, &bin.arch, count)?;

    println!("{} ({}), {} bytes", bin.path, bin.arch, bin.size);
    println!("disassembling at 0x{target:x}:\n");
    for i in &insns {
        let bytes: Vec<String> = i.bytes.iter().map(|b| format!("{b:02x}")).collect();
        println!("  {:#010x}: {:<24} {}", i.address, bytes.join(" "), i.text);
    }

    Ok(())
}

fn disasm_functions(bin: &Binary) -> Result<()> {
    let funcs = recover_functions(bin);
    println!("{} functions recovered:\n", funcs.len());

    for f in &funcs {
        println!("== {} @ 0x{:x}..0x{:x} ({} blocks) ==", f.name, f.start, f.end, f.blocks.len());
        for block in &f.blocks {
            println!("  block 0x{:x}:", block.start);
            for i in &block.instructions {
                println!("    {:#010x}: {}", i.address, i.text);
            }
            if !block.successors.is_empty() {
                let succs: Vec<String> = block.successors.iter().map(|s| format!("0x{s:x}")).collect();
                println!("    -> {}", succs.join(", "));
            }
        }
        println!();
    }

    Ok(())
}

fn parse_addr(s: &str) -> Result<u64> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Ok(u64::from_str_radix(hex, 16)?)
    } else {
        Ok(s.parse()?)
    }
}
