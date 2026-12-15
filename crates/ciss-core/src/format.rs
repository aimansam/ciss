//! Binary format identification.

use serde::{Deserialize, Serialize};

/// The recognized executable/object container formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BinaryFormat {
    /// Portable Executable (Windows).
    Pe,
    /// ELF (Linux, *BSD, etc.).
    Elf,
    /// Mach-O (macOS, iOS).
    MachO,
    /// Raw/unidentified blob.
    Raw,
}

impl std::fmt::Display for BinaryFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pe => write!(f, "PE"),
            Self::Elf => write!(f, "ELF"),
            Self::MachO => write!(f, "Mach-O"),
            Self::Raw => write!(f, "RAW"),
        }
    }
}

/// Sniff the container format from a buffer's magic bytes.
pub fn detect(bytes: &[u8]) -> BinaryFormat {
    if bytes.len() < 4 {
        return BinaryFormat::Raw;
    }

    match &bytes[..4] {
        // PE: "MZ"
        b"MZ\x90\x00" | b"MZ\x00\x00" => BinaryFormat::Pe,
        b"MZ" if bytes.len() >= 2 => BinaryFormat::Pe,
        // ELF: 0x7f 'E' 'L' 'F'
        [0x7f, b'E', b'L', b'F'] => BinaryFormat::Elf,
        // Mach-O 32-bit LE / BE, 64-bit LE / BE
        [0xfe, 0xed, 0xfa, 0xce] => BinaryFormat::MachO,
        [0xce, 0xfa, 0xed, 0xfe] => BinaryFormat::MachO,
        [0xfe, 0xed, 0xfa, 0xcf] => BinaryFormat::MachO,
        [0xcf, 0xfa, 0xed, 0xfe] => BinaryFormat::MachO,
        // Fat Mach-O
        [0xca, 0xfe, 0xba, 0xbe] => BinaryFormat::MachO,
        [0xbe, 0xba, 0xfe, 0xca] => BinaryFormat::MachO,
        _ => BinaryFormat::Raw,
    }
}
