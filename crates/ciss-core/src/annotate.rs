//! Instruction annotation: resolve RIP-relative operands to imports, strings,
//! symbols, or data addresses so `ciss disasm` is self-contained.

use crate::binary::Binary;
use crate::disasm::Insn;
use crate::function::{all_sections, symbol_at, va_to_offset, SectionInfo};
use crate::xref;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Annotation {
    pub target: u64,
    /// One of: "import", "string", "symbol", "code", "data".
    pub kind: String,
    pub label: String,
}

pub struct Annotator<'a> {
    bin: &'a Binary,
    imports: HashMap<u64, String>,
    sections: Vec<SectionInfo>,
    image_base: u64,
    image_end: u64,
}

impl<'a> Annotator<'a> {
    pub fn new(bin: &'a Binary) -> Self {
        let imports = xref::resolve_import_addresses(bin);
        let sections = all_sections(bin);
        let mut image_base = u64::MAX;
        let mut image_end = 0u64;
        for s in &sections {
            if s.raw_size > 0 {
                image_base = image_base.min(s.va);
                image_end = image_end.max(s.va + s.vsize.max(s.raw_size as u64));
            }
        }
        if image_base == u64::MAX {
            image_base = 0;
        }
        Self {
            bin,
            imports,
            sections,
            image_base,
            image_end,
        }
    }

    pub fn import_map(&self) -> &HashMap<u64, String> {
        &self.imports
    }

    /// Produce an annotation for an instruction, if any operand resolves.
    pub fn annotate(&self, insn: &Insn) -> Option<Annotation> {
        let mut candidates: Vec<u64> = Vec::new();

        // RIP-relative target.
        if let Some(t) = rip_target(insn) {
            candidates.push(t);
        }

        // Absolute immediates/displacements in the operand text (other than the
        // rip-relative displacement, which has already been computed).
        let mut operands = insn.operands.clone();
        if let Some((start, end)) = rip_displacement_span(&operands) {
            let mut s = String::new();
            s.push_str(&operands[..start]);
            s.push_str(&operands[end..]);
            operands = s;
        }
        for t in hex_tokens(&operands) {
            if t >= self.image_base && t < self.image_end {
                candidates.push(t);
            }
        }

        for target in candidates {
            if let Some(ann) = self.classify(target) {
                return Some(ann);
            }
        }
        None
    }

    fn classify(&self, target: u64) -> Option<Annotation> {
        if let Some(name) = self.imports.get(&target) {
            return Some(Annotation {
                target,
                kind: "import".to_string(),
                label: name.clone(),
            });
        }
        if let Some(s) = self.string_at(target) {
            return Some(Annotation {
                target,
                kind: "string".to_string(),
                label: format!("\"{}\"", s),
            });
        }
        if let Some(sym) = symbol_at(self.bin, target) {
            return Some(Annotation {
                target,
                kind: "symbol".to_string(),
                label: sym,
            });
        }
        if self.sections.iter().any(|s| {
            s.executable && target >= s.va && target < s.va + s.vsize.max(s.raw_size as u64)
        }) {
            return Some(Annotation {
                target,
                kind: "code".to_string(),
                label: format!("0x{target:x}"),
            });
        }
        if self
            .sections
            .iter()
            .any(|s| target >= s.va && target < s.va + s.vsize.max(s.raw_size as u64))
        {
            return Some(Annotation {
                target,
                kind: "data".to_string(),
                label: format!("0x{target:x}"),
            });
        }
        None
    }

    fn string_at(&self, va: u64) -> Option<String> {
        // Only read strings from non-executable sections.
        let sec = self.sections.iter().find(|s| {
            va >= s.va && va < s.va + s.vsize.max(s.raw_size as u64) && s.raw_size > 0
        })?;
        if sec.executable {
            return None;
        }
        let off = va_to_offset(&self.sections, va)?;
        let max = 196usize.min(self.bin.mmap.len().saturating_sub(off));
        let bytes = &self.bin.mmap[off..off + max];

        let ascii = printable_ascii(bytes);
        let wide = printable_wide(bytes);

        let pick = match (ascii, wide) {
            (Some(a), Some(w)) => {
                if w.len() > a.len() {
                    Some(w)
                } else {
                    Some(a)
                }
            }
            (Some(a), None) => Some(a),
            (None, Some(w)) => Some(w),
            (None, None) => None,
        }?;
        if pick.len() >= 4 {
            Some(pick)
        } else {
            None
        }
    }
}

/// Compute the RIP-relative target for an instruction.
pub fn rip_target(insn: &Insn) -> Option<u64> {
    let op = &insn.operands;
    let (disp, _span) = rip_displacement(op)?;
    let next = insn.address.wrapping_add(insn.bytes.len() as u64);
    Some(next.wrapping_add(disp as u64))
}

/// Find the rip displacement and its byte span in the operand string.
fn rip_displacement(op: &str) -> Option<(i64, (usize, usize))> {
    let idx = op.find("rip + ").or_else(|| op.find("rip - ")).or_else(|| op.find("rip+")).or_else(|| op.find("rip-"))?;
    let rest_start = idx + 3; // after "rip"
    let rest = &op[rest_start..];
    let trimmed = rest.trim_start();
    let sign_pos = rest.len() - trimmed.len();
    let sign = trimmed.chars().next()?;
    if sign != '+' && sign != '-' {
        return None;
    }
    let after_sign = trimmed[1..].trim_start();
    let hex_start_rel = rest_start + sign_pos + 1 + (trimmed[1..].len() - after_sign.len());
    if !after_sign.starts_with("0x") && !after_sign.starts_with("0X") {
        return None;
    }
    let digits_start = hex_start_rel + 2;
    let digits_len = after_sign[2..]
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .count();
    let digits = &op[digits_start..digits_start + digits_len];
    let val = i64::from_str_radix(digits, 16).ok()?;
    let disp = if sign == '-' { -val } else { val };
    // Span includes the displacement token itself (0x...).
    Some((disp, (digits_start - 2, digits_start + digits_len)))
}

/// Byte span covering the whole `rip + 0x...` displacement token.
fn rip_displacement_span(op: &str) -> Option<(usize, usize)> {
    let (_disp, (hex_start, hex_end)) = rip_displacement(op)?;
    let prefix = &op[..hex_start];
    let sign_idx = prefix.rfind("rip").map(|p| p + 3)?;
    Some((sign_idx, hex_end))
}

/// Parse all `0x...` hex tokens in a string.
fn hex_tokens(s: &str) -> Vec<u64> {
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

fn printable_ascii(bytes: &[u8]) -> Option<String> {
    let mut out = String::new();
    for &b in bytes {
        if b == 0 {
            if out.len() >= 4 {
                return Some(out);
            }
            return None;
        }
        if b >= 0x20 && b < 0x7f {
            out.push(b as char);
        } else {
            return None;
        }
        if out.len() >= 120 {
            break;
        }
    }
    if out.len() >= 4 {
        Some(out)
    } else {
        None
    }
}

fn printable_wide(bytes: &[u8]) -> Option<String> {
    let mut out = String::new();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let code = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        if code == 0 {
            if out.chars().count() >= 4 {
                return Some(out);
            }
            return None;
        }
        let c = char::from_u32(code as u32)?;
        if (c as u32) >= 0x20 && (c as u32) < 0x7f {
            out.push(c);
        } else {
            return None;
        }
        i += 2;
        if out.chars().count() >= 100 {
            break;
        }
    }
    if out.chars().count() >= 4 {
        Some(out)
    } else {
        None
    }
}
