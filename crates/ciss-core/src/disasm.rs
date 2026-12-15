//! Disassembly and control-flow recovery via Capstone.

use crate::error::{CissError, Result};
use capstone::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// A single disassembled instruction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Insn {
    pub address: u64,
    pub mnemonic: String,
    pub operands: String,
    pub bytes: Vec<u8>,
    /// Raw text (e.g. "mov rax, rbx").
    pub text: String,
}

/// A basic block within a function's control-flow graph.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BasicBlock {
    pub start: u64,
    pub end: u64,
    pub instructions: Vec<Insn>,
    /// Successor block addresses (direct + indirect when known).
    pub successors: Vec<u64>,
}

/// A recovered function.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Function {
    pub name: String,
    pub start: u64,
    pub end: u64,
    pub blocks: Vec<BasicBlock>,
}

/// Map a ciss arch string to a Capstone engine.
pub fn engine_for_arch(arch: &str, detail: bool) -> Result<Capstone> {
    let build = |r: capstone::CsResult<Capstone>| r.map_err(|e| CissError::Capstone(e.to_string()));

    let cs = match arch {
        "x86_64" => build(
            Capstone::new()
                .x86()
                .mode(arch::x86::ArchMode::Mode64)
                .syntax(arch::x86::ArchSyntax::Intel)
                .detail(detail)
                .build(),
        )?,
        "x86" | "i386" | "i686" => build(
            Capstone::new()
                .x86()
                .mode(arch::x86::ArchMode::Mode32)
                .syntax(arch::x86::ArchSyntax::Intel)
                .detail(detail)
                .build(),
        )?,
        "aarch64" => build(
            Capstone::new()
                .arm64()
                .mode(arch::arm64::ArchMode::Arm)
                .detail(detail)
                .build(),
        )?,
        "arm" => build(
            Capstone::new()
                .arm()
                .mode(arch::arm::ArchMode::Arm)
                .detail(detail)
                .build(),
        )?,
        "mips" => build(
            Capstone::new()
                .mips()
                .mode(arch::mips::ArchMode::Mips32)
                .detail(detail)
                .build(),
        )?,
        _ => return Err(CissError::Other(format!("no disassembler for arch: {arch}"))),
    };
    Ok(cs)
}

/// Linear-sweep disassembly of a contiguous byte range.
///
/// `code` is the raw bytes, `addr` is the virtual address of the first byte.
/// `count` bounds the number of instructions emitted (0 = unlimited).
pub fn linear_disasm(code: &[u8], addr: u64, arch: &str, count: usize) -> Result<Vec<Insn>> {
    let cs = engine_for_arch(arch, false)?;
    let insns = cs
        .disasm_all(code, addr)
        .map_err(|e| CissError::Capstone(e.to_string()))?;

    let mut out = Vec::new();
    for insn in insns.iter() {
        let text = format!(
            "{} {}",
            insn.mnemonic().unwrap_or(""),
            insn.op_str().unwrap_or("")
        );
        out.push(Insn {
            address: insn.address(),
            mnemonic: insn.mnemonic().unwrap_or("").to_string(),
            operands: insn.op_str().unwrap_or("").to_string(),
            bytes: insn.bytes().to_vec(),
            text: text.trim_end().to_string(),
        });
        if count > 0 && out.len() >= count {
            break;
        }
    }

    Ok(out)
}

/// Recursive-descent disassembly producing basic blocks starting at `entry`.
///
/// Returns a flat list of blocks with successor edges resolved for direct
/// branches. Indirect branches leave successors empty.
pub fn recover_blocks(
    code: &[u8],
    base_addr: u64,
    entry: u64,
    arch: &str,
    max_insns: usize,
) -> Result<Vec<BasicBlock>> {
    let cs = engine_for_arch(arch, true)?;
    let mut blocks: Vec<BasicBlock> = Vec::new();
    let mut visited: HashSet<u64> = HashSet::new();
    let mut queue: Vec<u64> = vec![entry];

    while let Some(block_start) = queue.pop() {
        if visited.contains(&block_start) {
            continue;
        }
        visited.insert(block_start);

        let Some(offset) = offset_of(code, base_addr, block_start) else {
            continue;
        };
        if offset >= code.len() {
            continue;
        }

        let slice = &code[offset..];
        let insns = cs
            .disasm_all(slice, block_start)
            .map_err(|e| CissError::Capstone(e.to_string()))?;

        let mut block = BasicBlock {
            start: block_start,
            end: block_start,
            instructions: Vec::new(),
            successors: Vec::new(),
        };

        let mut emitted = 0usize;
        for insn in insns.iter() {
            if max_insns > 0 && emitted >= max_insns {
                break;
            }
            let addr = insn.address();
            let text = format!(
                "{} {}",
                insn.mnemonic().unwrap_or(""),
                insn.op_str().unwrap_or("")
            );
            let insn_struct = Insn {
                address: addr,
                mnemonic: insn.mnemonic().unwrap_or("").to_string(),
                operands: insn.op_str().unwrap_or("").to_string(),
                bytes: insn.bytes().to_vec(),
                text: text.trim_end().to_string(),
            };

            block.instructions.push(insn_struct);
            block.end = addr + insn.len() as u64;
            emitted += 1;

            if is_terminator(&cs, insn) {
                let mut targets = resolve_branch_targets(insn);
                block.successors.extend(targets.drain(..));
                break;
            }
        }

        for succ in &block.successors {
            if !visited.contains(succ) {
                queue.push(*succ);
            }
        }

        blocks.push(block);
    }

    blocks.sort_by_key(|b| b.start);
    Ok(blocks)
}

/// Determine whether an instruction terminates a basic block.
fn is_terminator(cs: &Capstone, insn: &capstone::Insn<'_>) -> bool {
    if let Ok(detail) = cs.insn_detail(insn) {
        for g in detail.groups() {
            let name = cs.group_name(*g).unwrap_or_default();
            if name.contains("jump") || name.contains("call") || name.contains("ret") || name.contains("int") {
                return true;
            }
        }
    }

    // Fallback: mnemonic-based heuristics.
    let m = insn.mnemonic().unwrap_or("").to_ascii_lowercase();
    matches!(
        m.as_str(),
        "ret" | "retn" | "retf" | "iret" | "jmp" | "call" | "syscall" | "sysenter"
            | "int" | "int3" | "br" | "blr" | "b" | "bl" | "bx" | "b.eq" | "b.ne"
    )
}

/// Extract direct branch/call targets by parsing hex immediates from the
/// operand string. Only applies to direct branches; indirect memory
/// references (e.g. `call qword ptr [rip + X]`) yield no target.
fn resolve_branch_targets(insn: &capstone::Insn<'_>) -> Vec<u64> {
    let mut targets = Vec::new();
    let Some(op) = insn.op_str() else {
        return targets;
    };

    // Indirect memory operands (brackets) have no statically-known target.
    if op.contains('[') {
        return targets;
    }

    // Only direct branches carry a numeric target as an operand.
    let m = insn.mnemonic().unwrap_or("").to_ascii_lowercase();
    let is_branch = m == "jmp" || m == "call" || m.starts_with('j') || m.starts_with("b") || m == "bl" || m == "blr";
    if !is_branch {
        return targets;
    }

    for tok in op.split(|c: char| c == ',' || c == ' ' || c == '\t') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            if let Ok(v) = u64::from_str_radix(hex, 16) {
                targets.push(v);
            }
        }
    }
    targets
}

/// Convert a virtual address to a file offset, assuming `base_addr` maps to
/// file offset 0 of the `code` slice.
fn offset_of(code: &[u8], base_addr: u64, addr: u64) -> Option<usize> {
    if addr < base_addr {
        return None;
    }
    let off = (addr - base_addr) as usize;
    if off < code.len() {
        Some(off)
    } else {
        None
    }
}
