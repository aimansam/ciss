//! `ciss disasm` — disassemble instructions or recover functions.

use anyhow::Result;
use ciss::core::annotate::Annotator;
use ciss::core::disasm::linear_disasm;
use ciss::core::function::{recover_functions, section_for_addr, text_section};
use ciss::core::Binary;
use serde_json::json;

use crate::AiOpts;

pub fn run(
    file: &str,
    addr: Option<String>,
    count: usize,
    functions: bool,
    opts: &AiOpts,
) -> Result<()> {
    let bin = Binary::load(file)?;

    if functions {
        return disasm_functions(&bin, opts);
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

    // Resolve target to file offset — try the containing section first, fall back to .text.
    let (vaddr, file_off, file_len) = section_for_addr(&bin, target)
        .or_else(|| text_section(&bin))
        .ok_or_else(|| anyhow::anyhow!("no section found for address 0x{target:x}"))?;
    if target < vaddr || target >= vaddr + file_len as u64 {
        anyhow::bail!(
            "address 0x{target:x} is outside the resolved section (0x{vaddr:x}..0x{:x})",
            vaddr + file_len as u64
        );
    }
    let offset = file_off + (target - vaddr) as usize;
    let end = (file_off + file_len).min(bin.mmap.len());
    let code = &bin.mmap[offset..end];

    let insns = linear_disasm(code, target, &bin.arch, count)?;
    let annotator = Annotator::new(&bin);

    if opts.ai {
        let items: Vec<_> = insns
            .iter()
            .map(|i| {
                let mut obj = json!({
                    "addr": format!("0x{:x}", i.address),
                    "bytes": i.bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                    "text": i.text,
                });
                if let Some(a) = annotator.annotate(i) {
                    obj["comment"] = json!(format!("{} {}", a.kind, a.label));
                    obj["target"] = json!(format!("0x{:x}", a.target));
                    obj["kind"] = json!(a.kind);
                }
                obj
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string(&json!({
                "file": bin.path,
                "arch": bin.arch,
                "address": format!("0x{target:x}"),
                "instructions": items,
            }))?
        );
        return Ok(());
    }

    println!("{} ({}), {} bytes", bin.path, bin.arch, bin.size);
    println!("disassembling at 0x{target:x}:\n");
    for i in &insns {
        let bytes: Vec<String> = i.bytes.iter().map(|b| format!("{b:02x}")).collect();
        let comment = annotator
            .annotate(i)
            .map(|a| format!("   ; {} {}", a.kind, a.label))
            .unwrap_or_default();
        println!("  {:#010x}: {:<24} {}{}", i.address, bytes.join(" "), i.text, comment);
    }

    Ok(())
}

fn disasm_functions(bin: &Binary, opts: &AiOpts) -> Result<()> {
    let funcs = recover_functions(bin);
    if opts.ai {
        let items: Vec<_> = funcs
            .iter()
            .map(|f| {
                let insn_count: usize = f.blocks.iter().map(|b| b.instructions.len()).sum();
                json!({
                    "name": f.name,
                    "start": format!("0x{:x}", f.start),
                    "end": format!("0x{:x}", f.end),
                    "insns": insn_count,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string(&json!({
                "file": bin.path,
                "count": funcs.len(),
                "functions": items,
            }))?
        );
        return Ok(());
    }
    println!("{} functions recovered:\n", funcs.len());

    for f in &funcs {
        println!(
            "== {} @ 0x{:x}..0x{:x} ({} blocks) ==",
            f.name,
            f.start,
            f.end,
            f.blocks.len()
        );
        for block in &f.blocks {
            println!("  block 0x{:x}:", block.start);
            for i in &block.instructions {
                println!("    {:#010x}: {}", i.address, i.text);
            }
            if !block.successors.is_empty() {
                let succs: Vec<String> =
                    block.successors.iter().map(|s| format!("0x{s:x}")).collect();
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
