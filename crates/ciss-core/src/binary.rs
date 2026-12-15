//! Binary loading and unified metadata extraction.

use crate::checksec::{Checksec, ChecksecReport};
use crate::error::{CissError, Result};
use crate::format::{detect, BinaryFormat};
use crate::strings::extract_strings;
use memmap2::Mmap;
use std::fs::File;
use std::path::Path;

/// A loaded binary with mmap-backed bytes and parsed metadata.
#[derive(Debug)]
pub struct Binary {
    pub path: String,
    pub format: BinaryFormat,
    /// Architecture string (e.g. "x86_64", "aarch64").
    pub arch: String,
    /// Entry point address (None if not determinable).
    pub entry_point: Option<u64>,
    /// Number of sections/segments.
    pub section_count: usize,
    /// Imported symbols (libc/glibc/WinAPI etc.).
    pub imports: Vec<String>,
    /// Exported symbols.
    pub exports: Vec<String>,
    /// Hardening posture.
    pub checksec: ChecksecReport,
    /// Raw file size.
    pub size: u64,
    /// mmap'd file contents.
    pub mmap: Mmap,
}

impl Binary {
    /// Load and parse a binary from `path`.
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        let file = File::open(path)?;
        let meta = file.metadata()?;
        let size = meta.len();

        // Guard against absurd mappings on 32-bit / constrained systems.
        if size > u64::from(u32::MAX) * 4 {
            return Err(CissError::TooLarge(size));
        }

        // SAFETY: the file must not be modified or truncated while mapped.
        // ciss opens files read-only and takes no write handle; this holds for
        // the lifetime of the returned Binary.
        let mmap = unsafe { Mmap::map(&file)? };

        let format = detect(&mmap);
        let (arch, entry_point, section_count, imports, exports, checksec) =
            match format {
                BinaryFormat::Pe => parse_pe(&mmap)?,
                BinaryFormat::Elf => parse_elf(&mmap)?,
                BinaryFormat::MachO => parse_macho(&mmap)?,
                BinaryFormat::Raw => {
                    (String::from("unknown"), None, 0, vec![], vec![], ChecksecReport::default())
                }
            };

        Ok(Self {
            path: path.display().to_string(),
            format,
            arch,
            entry_point,
            section_count,
            imports,
            exports,
            checksec,
            size,
            mmap,
        })
    }

    /// Extract ASCII and wide strings from the binary.
    pub fn strings(&self, min_len: usize) -> Vec<String> {
        extract_strings(&self.mmap, min_len)
    }
}

fn parse_pe(bytes: &[u8]) -> Result<(String, Option<u64>, usize, Vec<String>, Vec<String>, ChecksecReport)> {
    use goblin::pe::PE;

    let pe = PE::parse(bytes)?;
    let arch = match pe.header.coff_header.machine {
        goblin::pe::header::COFF_MACHINE_X86_64 => "x86_64",
        goblin::pe::header::COFF_MACHINE_X86 => "x86",
        goblin::pe::header::COFF_MACHINE_ARM64 => "aarch64",
        goblin::pe::header::COFF_MACHINE_ARMNT => "arm",
        _ => "unknown",
    }
    .to_string();

    let entry_point = Some(pe.image_base as u64 + pe.entry as u64);
    let section_count = pe.sections.len();

    let imports = pe
        .imports
        .iter()
        .map(|imp| format!("{}!{}", imp.dll, imp.name))
        .collect();

    let exports = pe
        .exports
        .iter()
        .filter_map(|e| e.name.map(|n| n.to_string()))
        .collect();

    // PE security posture approximations.
    let checksec = Checksec::from_pe(&pe, bytes);

    Ok((arch, entry_point, section_count, imports, exports, checksec))
}

fn parse_elf(bytes: &[u8]) -> Result<(String, Option<u64>, usize, Vec<String>, Vec<String>, ChecksecReport)> {
    use goblin::elf::Elf;

    let elf = Elf::parse(bytes)?;
    let arch = match elf.header.e_machine {
        goblin::elf::header::EM_X86_64 => "x86_64",
        goblin::elf::header::EM_386 => "x86",
        goblin::elf::header::EM_AARCH64 => "aarch64",
        goblin::elf::header::EM_ARM => "arm",
        goblin::elf::header::EM_MIPS => "mips",
        goblin::elf::header::EM_RISCV => "riscv",
        _ => "unknown",
    }
    .to_string();

    let entry_point = Some(elf.entry);
    let section_count = elf.section_headers.len();

    let imports = elf
        .dynsyms
        .iter()
        .filter(|s| s.is_import())
        .filter_map(|s| elf.dynstrtab.get_at(s.st_name).map(|n| n.to_string()))
        .collect();

    let exports = elf
        .dynsyms
        .iter()
        .filter(|s| s.st_shndx != goblin::elf::section_header::SHN_UNDEF as usize && !s.is_import())
        .filter_map(|s| elf.dynstrtab.get_at(s.st_name).map(|n| n.to_string()))
        .collect();

    let checksec = Checksec::from_elf(&elf);

    Ok((arch, entry_point, section_count, imports, exports, checksec))
}

fn parse_macho(bytes: &[u8]) -> Result<(String, Option<u64>, usize, Vec<String>, Vec<String>, ChecksecReport)> {
    use goblin::mach::Mach;

    let mach = Mach::parse(bytes)?;
    match mach {
        Mach::Binary(m) => {
            let arch = if m.is_64 { "x86_64/aarch64" } else { "x86/arm" }.to_string();
            let entry_point = Some(m.entry);
            let section_count = m.segments.iter().flat_map(|s| s.sections()).count();
            let imports = m.imports().unwrap_or_default().into_iter().map(|s| s.name.to_string()).collect();
            let exports = m.exports().unwrap_or_default().into_iter().map(|s| s.name.clone()).collect();
            let checksec = Checksec::from_macho(&m);
            Ok((arch, entry_point, section_count, imports, exports, checksec))
        }
        Mach::Fat(_) => {
            let arch = "fat".to_string();
            Ok((arch, None, 0, vec![], vec![], ChecksecReport::default()))
        }
    }
}
