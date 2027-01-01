use anyhow::Result;
use ciss::core::annotate::Annotator;
use ciss::core::disasm::linear_disasm;
use ciss::core::function::executable_sections;
use ciss::core::xref;
use ciss::core::Binary;
use serde_json::json;

use crate::AiOpts;

pub fn run_iat(file: &str, opts: &AiOpts) -> Result<()> {
    let bin = Binary::load(file)?;
    let entries = xref::iat_entries(&bin);
    if opts.ai {
        let items: Vec<_> = entries
            .iter()
            .map(|(addr, name)| json!({"addr": format!("0x{addr:x}"), "name": name}))
            .collect();
        println!(
            "{}",
            serde_json::to_string(&json!({
                "file": bin.path,
                "count": entries.len(),
                "entries": items,
            }))?
        );
        return Ok(());
    }
    if entries.is_empty() {
        println!("No IAT entries found (PE binaries only).");
        return Ok(());
    }
    println!("{} IAT entries:", entries.len());
    for (addr, name) in &entries {
        println!("  0x{addr:012x}  {name}");
    }
    Ok(())
}

pub fn run_xrefs(file: &str, query: &str, context: usize, opts: &AiOpts) -> Result<()> {
    let bin = Binary::load(file)?;

    // 1. GUID query: locate the GUID bytes and all references to them.
    if xref::parse_guid_to_bytes_le(query).is_some() {
        let locations = xref::find_guid_locations(&bin, query);
        let mut all: Vec<(u64, Vec<xref::AddrRef>)> = Vec::new();
        for loc in &locations {
            let refs = xref::find_addr_refs(&bin, *loc);
            all.push((*loc, refs));
        }
        if opts.ai {
            let locs: Vec<_> = all
                .iter()
                .map(|(loc, refs)| {
                    let rs: Vec<_> = refs
                        .iter()
                        .map(|r| {
                            json!({
                                "addr": format!("0x{:x}", r.code_addr),
                                "kind": r.kind,
                                "insn": r.instruction,
                                "ctx": if context > 0 { ctx_lines(&bin, r.code_addr, context) } else { vec![] },
                            })
                        })
                        .collect();
                    json!({"va": format!("0x{loc:x}"), "refs": rs})
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "file": bin.path,
                    "query": query,
                    "kind": "guid",
                    "locations": locs,
                }))?
            );
            return Ok(());
        }
        println!("GUID xrefs for '{query}':");
        if all.is_empty() {
            println!("  (GUID bytes not found)");
        }
        for (loc, refs) in &all {
            println!("  GUID @ 0x{loc:x}: {} reference(s)", refs.len());
            for r in refs {
                println!("    0x{:012x}  [{}] {}", r.code_addr, r.kind, r.instruction);
                if context > 0 {
                    print_ctx(&bin, r.code_addr, context);
                }
            }
        }
        return Ok(());
    }

    // 2. Address query: direct calls, RIP/absolute operand references, data pointers.
    if let Some(target) = parse_hex_addr(query) {
        let refs = xref::find_addr_refs(&bin, target);
        if opts.ai {
            let rs: Vec<_> = refs
                .iter()
                .map(|r| {
                    json!({
                        "addr": format!("0x{:x}", r.code_addr),
                        "kind": r.kind,
                        "insn": r.instruction,
                        "ctx": if context > 0 { ctx_lines(&bin, r.code_addr, context) } else { vec![] },
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "file": bin.path,
                    "query": query,
                    "kind": "address",
                    "target": format!("0x{target:x}"),
                    "refs": rs,
                }))?
            );
            return Ok(());
        }
        println!("References to 0x{target:x}:");
        for r in &refs {
            println!("  0x{:012x}  [{}] {}", r.code_addr, r.kind, r.instruction);
            if context > 0 {
                print_ctx(&bin, r.code_addr, context);
            }
        }
        println!("{} reference(s)", refs.len());
        return Ok(());
    }

    // 3. Import call sites.
    let call_sites = xref::find_import_calls(&bin);
    let import_hits: Vec<_> = call_sites
        .iter()
        .filter(|cs| {
            let sym = cs.import_name.split('!').last().unwrap_or(&cs.import_name);
            sym.eq_ignore_ascii_case(query) || cs.import_name.eq_ignore_ascii_case(query)
        })
        .collect();

    if !import_hits.is_empty() {
        if opts.ai {
            let sites: Vec<_> = import_hits
                .iter()
                .map(|h| {
                    json!({
                        "addr": format!("0x{:x}", h.caller_addr),
                        "instruction": h.instruction,
                        "import": h.import_name,
                        "ctx": if context > 0 { ctx_lines(&bin, h.caller_addr, context) } else { vec![] },
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "file": bin.path,
                    "query": query,
                    "kind": "import",
                    "sites": sites,
                }))?
            );
            return Ok(());
        }
        println!("Import call sites for '{query}':");
        for hit in &import_hits {
            println!("  0x{:012x}  {} -> {}", hit.caller_addr, hit.instruction, hit.import_name);
            if context > 0 {
                print_ctx(&bin, hit.caller_addr, context);
            }
        }
        println!("{} call site(s)", import_hits.len());
        return Ok(());
    }

    // 4. String xrefs.
    let string_hits = xref::find_string_xrefs(&bin, query);
    if !string_hits.is_empty() {
        if opts.ai {
            let hs: Vec<_> = string_hits
                .iter()
                .map(|h| {
                    json!({
                        "addr": format!("0x{:x}", h.code_addr),
                        "str_rva": format!("0x{:x}", h.string_rva),
                        "reg": h.register,
                        "encoding": h.encoding,
                        "ctx": if context > 0 { ctx_lines(&bin, h.code_addr, context) } else { vec![] },
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "file": bin.path,
                    "query": query,
                    "kind": "string",
                    "xrefs": hs,
                }))?
            );
            return Ok(());
        }
        println!("String xrefs for '{query}':");
        for hit in &string_hits {
            println!(
                "  0x{:012x}  lea {}, [rip+...]  -> RVA 0x{:06x} ({})",
                hit.code_addr, hit.register, hit.string_rva, hit.encoding
            );
            if context > 0 {
                print_ctx(&bin, hit.code_addr, context);
            }
        }
        println!("{} xref(s)", string_hits.len());
        return Ok(());
    }

    if opts.ai {
        println!(
            "{}",
            serde_json::to_string(&json!({
                "file": bin.path,
                "query": query,
                "kind": "none",
                "xrefs": [],
            }))?
        );
    } else {
        println!(
            "No xrefs found for '{query}' (searched import calls, address/GUID references, and UTF-16/ASCII strings)."
        );
    }
    Ok(())
}

pub fn run_reparse(file: &str, opts: &AiOpts) -> Result<()> {
    let bin = Binary::load(file)?;
    let checks = xref::check_reparse_safety(&bin);
    let safe_count = checks.iter().filter(|c| c.has_reparse_flag).count();
    let unsafe_count = checks.iter().filter(|c| !c.has_reparse_flag).count();

    if opts.ai {
        let calls: Vec<_> = checks
            .iter()
            .map(|c| {
                json!({
                    "addr": format!("0x{:x}", c.call_addr),
                    "import": c.import_name,
                    "safe": c.has_reparse_flag,
                    "flags": c.flags_value.map(|v| format!("0x{v:08x}")),
                    "access": c.access_value.map(|v| format!("0x{v:08x}")),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string(&json!({
                "file": bin.path,
                "total": checks.len(),
                "safe": safe_count,
                "unsafe": unsafe_count,
                "calls": calls,
            }))?
        );
        return Ok(());
    }

    if checks.is_empty() {
        println!("No CreateFileW/NtCreateFile calls found.");
        return Ok(());
    }

    println!("Reparse-point safety check for {}:", file);
    println!(
        "  {} call sites total, {} SAFE (has reparse flag), {} UNSAFE (follows junctions)\n",
        checks.len(),
        safe_count,
        unsafe_count
    );

    for c in &checks {
        let sym = c.import_name.split('!').last().unwrap_or(&c.import_name);
        let safety = if c.has_reparse_flag { "SAFE" } else { "UNSAFE" };
        let color_prefix = if c.has_reparse_flag { "  " } else { "! " };
        let access_str = format_access(c.access_value);
        let flags_str = format_flags(c.flags_value);
        println!(
            "{}{:7} 0x{:012x}  {}  access={}  flags={}",
            color_prefix, safety, c.call_addr, sym, access_str, flags_str
        );
    }
    Ok(())
}

pub fn run_vtables(file: &str, min_entries: usize, opts: &AiOpts) -> Result<()> {
    let bin = Binary::load(file)?;
    let vtables = xref::find_vtables(&bin, min_entries);
    if opts.ai {
        let vs: Vec<_> = vtables
            .iter()
            .map(|v| {
                let entries: Vec<String> = v.entries.iter().map(|e| format!("0x{e:x}")).collect();
                json!({"addr": format!("0x{:x}", v.addr), "entries": entries})
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string(&json!({
                "file": bin.path,
                "count": vtables.len(),
                "vtables": vs,
            }))?
        );
        return Ok(());
    }
    println!(
        "{} candidate vtable(s) in {} (min {} entries):",
        vtables.len(),
        bin.path,
        min_entries
    );
    for v in &vtables {
        let entries: Vec<String> = v.entries.iter().map(|e| format!("0x{e:x}")).collect();
        println!("  0x{:012x}  ({} entries)  {}", v.addr, v.entries.len(), entries.join(" "));
    }
    Ok(())
}

fn parse_hex_addr(s: &str) -> Option<u64> {
    let t = s.trim();
    let hex = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))?;
    u64::from_str_radix(hex, 16).ok()
}

fn format_access(access: Option<u32>) -> String {
    match access {
        Some(v) => {
            let mut parts = Vec::new();
            if v & 0x80000000 != 0 { parts.push("GENERIC_READ"); }
            if v & 0x40000000 != 0 { parts.push("GENERIC_WRITE"); }
            if v & 0x20000000 != 0 { parts.push("GENERIC_EXECUTE"); }
            if v & 0x10000000 != 0 { parts.push("GENERIC_ALL"); }
            if v & 0x10000 != 0 { parts.push("DELETE"); }
            if v & 0x20000 != 0 { parts.push("READ_CONTROL"); }
            if parts.is_empty() {
                format!("0x{v:08x}")
            } else {
                format!("{} (0x{v:08x})", parts.join("|"))
            }
        }
        None => "unknown".to_string(),
    }
}

fn format_flags(flags: Option<u32>) -> String {
    match flags {
        Some(v) => {
            let mut parts = Vec::new();
            if v & 0x80000000 != 0 { parts.push("WRITE_THROUGH"); }
            if v & 0x40000000 != 0 { parts.push("OVERLAPPED"); }
            if v & 0x20000000 != 0 { parts.push("NO_BUFFERING"); }
            if v & 0x08000000 != 0 { parts.push("SEQUENTIAL_SCAN"); }
            if v & 0x02000000 != 0 { parts.push("BACKUP_SEMANTICS"); }
            if v & 0x00200000 != 0 { parts.push("OPEN_REPARSE_POINT"); }
            if v & 0x04000000 != 0 { parts.push("DELETE_ON_CLOSE"); }
            if parts.is_empty() {
                format!("0x{v:08x}")
            } else {
                format!("{} (0x{v:08x})", parts.join("|"))
            }
        }
        None => "none/unknown".to_string(),
    }
}

fn ctx_lines(bin: &Binary, addr: u64, count: usize) -> Vec<String> {
    let sections = executable_sections(bin);
    let Some((base, file_off, file_len)) = sections
        .iter()
        .copied()
        .find(|(b, _, l)| addr >= *b && addr < *b + *l as u64)
    else {
        return vec![];
    };
    let Some(code) = bin.mmap.get(file_off..file_off + file_len) else {
        return vec![];
    };
    let before_bytes = (count as u64) * 12;
    let start_in_sec = if addr - base > before_bytes {
        (addr - base - before_bytes) as usize
    } else {
        0
    };
    let start_addr = base + start_in_sec as u64;
    let Ok(insns) = linear_disasm(&code[start_in_sec..], start_addr, &bin.arch, count * 2 + 20) else {
        return vec![];
    };
    let target_idx = insns
        .iter()
        .position(|i| i.address == addr)
        .or_else(|| insns.iter().position(|i| i.address > addr).map(|i| i.saturating_sub(1)));
    let Some(idx) = target_idx else {
        return vec![];
    };
    let start = idx.saturating_sub(count);
    let end = (idx + count + 1).min(insns.len());
    let annotator = Annotator::new(bin);
    let mut out = Vec::new();
    for i in start..end {
        let marker = if i == idx { ">>>" } else { "   " };
        let ann = annotator
            .annotate(&insns[i])
            .map(|a| format!("  ; {} {}", a.kind, a.label))
            .unwrap_or_default();
        out.push(format!("{marker} 0x{:012x}  {}{}", insns[i].address, insns[i].text, ann));
    }
    out
}

fn print_ctx(bin: &Binary, addr: u64, count: usize) {
    let lines = ctx_lines(bin, addr, count);
    if !lines.is_empty() {
        println!("    --- context ---");
        for l in lines {
            println!("    {l}");
        }
        println!("    --- end ---");
    }
}
