//! Security hardening posture detection (checksec).

use serde::{Deserialize, Serialize};

/// Which security mitigations a binary has enabled.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChecksecReport {
    pub nx: Option<bool>,
    pub pie: Option<bool>,
    pub canary: Option<bool>,
    pub relro: Option<bool>,
    pub fortify: Option<bool>,
    pub rpath: Option<bool>,
    pub runpath: Option<bool>,
    pub stripped: Option<bool>,
    pub cfg: Option<bool>,
    pub gs: Option<bool>,
    pub safe_seh: Option<bool>,
    pub authenticode: Option<bool>,
}

impl ChecksecReport {
    /// Human-readable one-line summary per field.
    pub fn lines(&self) -> Vec<(String, String)> {
        let mut v = Vec::new();
        for (name, val) in [
            ("NX", self.nx),
            ("PIE", self.pie),
            ("Canary", self.canary),
            ("RELRO", self.relro),
            ("FORTIFY", self.fortify),
            ("RPATH", self.rpath),
            ("RUNPATH", self.runpath),
            ("Stripped", self.stripped),
            ("CFG", self.cfg),
            ("/GS", self.gs),
            ("SafeSEH", self.safe_seh),
            ("Authenticode", self.authenticode),
        ] {
            let s = match val {
                Some(true) => "enabled",
                Some(false) => "disabled",
                None => "unknown",
            };
            v.push((name.to_string(), s.to_string()));
        }
        v
    }
}

/// Builds a [`ChecksecReport`] from parsed structures.
pub struct Checksec;

impl Checksec {
    pub fn from_elf(elf: &goblin::elf::Elf<'_>) -> ChecksecReport {
        let mut r = ChecksecReport::default();

        r.nx = elf.program_headers.iter().find_map(|ph| {
            if ph.p_type == goblin::elf::program_header::PT_GNU_STACK {
                Some(ph.p_flags & goblin::elf::program_header::PF_X == 0)
            } else {
                None
            }
        });

        r.pie = Some(elf.header.e_type == goblin::elf::header::ET_DYN);

        r.canary = Some(
            elf.dynsyms
                .iter()
                .filter_map(|s| elf.dynstrtab.get_at(s.st_name))
                .any(|n| n == "__stack_chk_fail" || n == "__stack_chk_guard"),
        );

        let has_relro = elf
            .program_headers
            .iter()
            .any(|ph| ph.p_type == goblin::elf::program_header::PT_GNU_RELRO);
        if has_relro {
            let full = elf
                .dynamic
                .as_ref()
                .map(|d| d.info.flags_1 & goblin::elf::dynamic::DF_1_NOW != 0)
                .unwrap_or(false);
            r.relro = Some(full);
        }

        r.fortify = Some(
            elf.dynsyms
                .iter()
                .filter_map(|s| elf.dynstrtab.get_at(s.st_name))
                .any(|n| n.contains("_chk")),
        );

        if let Some(dyninfo) = &elf.dynamic {
            let has_tag = |tag: u64| {
                dyninfo
                    .dyns
                    .iter()
                    .any(|d| u64::from(d.d_tag) == tag)
            };
            r.rpath = Some(has_tag(goblin::elf::dynamic::DT_RPATH));
            r.runpath = Some(has_tag(goblin::elf::dynamic::DT_RUNPATH));
        }

        r.stripped = Some(elf.syms.is_empty());

        r
    }

    pub fn from_pe(pe: &goblin::pe::PE<'_>, bytes: &[u8]) -> ChecksecReport {
        let mut r = ChecksecReport::default();

        if let Some(oh) = pe.header.optional_header {
            let win = &oh.windows_fields;

            // NX: IMAGE_DLLCHARACTERISTICS_NX_COMPAT
            r.nx = Some(win.dll_characteristics & 0x0100 != 0);

            // PIE: IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
            r.pie = Some(win.dll_characteristics & 0x0040 != 0);

            // CFG: IMAGE_DLLCHARACTERISTICS_GUARD_CF
            r.cfg = Some(win.dll_characteristics & 0x4000 != 0);

            // SafeSEH: IMAGE_DLLCHARACTERISTICS_NO_SEH (true = SEH disabled, safer)
            r.safe_seh = Some(win.dll_characteristics & 0x0400 != 0);

            // Authenticode signature
            r.authenticode = oh
                .data_directories
                .get_certificate_table()
                .map(|d| d.size > 0);

            // /GS via load config SecurityCookie pointer
            if let Some(lc_dir) = oh.data_directories.get_load_config_table() {
                if let Some(lc_offset) = pe_rva_to_offset(pe, lc_dir.virtual_address) {
                    let is_64 = matches!(
                        pe.header.coff_header.machine,
                        goblin::pe::header::COFF_MACHINE_X86_64
                            | goblin::pe::header::COFF_MACHINE_ARM64
                    );

                    let cookie_field_offset: usize = if is_64 { 0x58 } else { 0x48 };
                    let cookie_size: usize = if is_64 { 8 } else { 4 };

                    if bytes.len() >= lc_offset + 4 {
                        let lc_size = u32::from_le_bytes([
                            bytes[lc_offset],
                            bytes[lc_offset + 1],
                            bytes[lc_offset + 2],
                            bytes[lc_offset + 3],
                        ]);

                        if (lc_size as usize) > cookie_field_offset
                            && bytes.len() >= lc_offset + cookie_field_offset + cookie_size
                        {
                            let start = lc_offset + cookie_field_offset;
                            let cookie_ptr = if is_64 {
                                u64::from_le_bytes([
                                    bytes[start],
                                    bytes[start + 1],
                                    bytes[start + 2],
                                    bytes[start + 3],
                                    bytes[start + 4],
                                    bytes[start + 5],
                                    bytes[start + 6],
                                    bytes[start + 7],
                                ])
                            } else {
                                u32::from_le_bytes([
                                    bytes[start],
                                    bytes[start + 1],
                                    bytes[start + 2],
                                    bytes[start + 3],
                                ]) as u64
                            };
                            r.gs = Some(cookie_ptr != 0);
                        }
                    }
                }
            }
        }

        r.stripped = Some(pe.header.coff_header.pointer_to_symbol_table == 0);

        r
    }

    pub fn from_macho(m: &goblin::mach::MachO<'_>) -> ChecksecReport {
        let mut r = ChecksecReport::default();

        r.pie = Some(m.header.flags & 0x0020_0000 != 0);

        let imports = m.imports().unwrap_or_default();
        r.canary = Some(imports.iter().any(|s| s.name.contains("stack_chk")));

        r.nx = None;
        r.stripped = Some(m.symbols.is_none());

        r
    }
}

fn pe_rva_to_offset(pe: &goblin::pe::PE<'_>, rva: u32) -> Option<usize> {
    for section in &pe.sections {
        let sec_va = section.virtual_address;
        let sec_vs = if section.virtual_size > 0 {
            section.virtual_size
        } else {
            section.size_of_raw_data
        };
        if rva >= sec_va && rva < sec_va.saturating_add(sec_vs) {
            return Some(section.pointer_to_raw_data.saturating_add(rva - sec_va) as usize);
        }
    }
    None
}
