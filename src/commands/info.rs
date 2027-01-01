//! `ciss info` — metadata and hardening posture.

use crate::AiOpts;
use anyhow::Result;
use ciss::core::Binary;

pub fn run(file: &str, opts: &AiOpts) -> Result<()> {
    let bin = Binary::load(file)?;

    if opts.ai {
        let out = serde_json::json!({
            "file": bin.path,
            "format": bin.format.to_string(),
            "arch": bin.arch,
            "size": bin.size,
            "entry": bin.entry_point,
            "sections": bin.section_count,
            "checksec": bin.checksec,
            "imports": bin.imports.len(),
            "exports": bin.exports.len(),
        });
        println!("{}", serde_json::to_string(&out)?);
    } else {
        println!("File:            {}", bin.path);
        println!("Format:          {}", bin.format);
        println!("Architecture:    {}", bin.arch);
        println!("Size:            {} bytes", bin.size);
        println!("Entry point:     {}", fmt_addr(bin.entry_point));
        println!("Sections:        {}", bin.section_count);
        println!();
        println!("Hardening (checksec):");
        for (name, state) in bin.checksec.lines() {
            println!("  {name:<10} {state}");
        }
        println!();
        println!("Imports: {} symbols", bin.imports.len());
        println!("Exports: {} symbols", bin.exports.len());
    }

    Ok(())
}

fn fmt_addr(addr: Option<u64>) -> String {
    addr.map(|a| format!("0x{a:x}"))
        .unwrap_or_else(|| "n/a".to_string())
}
