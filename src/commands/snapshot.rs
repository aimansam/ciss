//! `ciss snapshot` — catalog a directory of binaries for patch diffing.

use anyhow::Result;
use ciss::core::snapshot::{hash_file, BinaryEntry, Snapshot};
use ciss::core::Binary;
use std::io::Write;
use walkdir::WalkDir;

pub fn run(dir: &str, tag: &str, output: Option<String>) -> Result<()> {
    let mut entries = Vec::new();
    let mut errors = 0u32;

    for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();
        if !is_binary_ext(&ext) {
            continue;
        }

        match (Binary::load(path), hash_file(path)) {
            (Ok(bin), Ok(sha256)) => {
                entries.push(BinaryEntry {
                    path: path.display().to_string(),
                    sha256,
                    size: bin.size,
                    format: bin.format.to_string(),
                    arch: bin.arch.clone(),
                });
            }
            _ => {
                errors += 1;
            }
        }
    }

    let snapshot = Snapshot {
        tag: tag.to_string(),
        timestamp: chrono::Utc::now().to_rfc3339(),
        directory: dir.to_string(),
        entries,
    };

    let json = serde_json::to_string_pretty(&snapshot)?;

    match output {
        Some(ref p) => {
            let mut f = std::fs::File::create(p)?;
            f.write_all(json.as_bytes())?;
            eprintln!(
                "snapshot '{}': {} binaries cataloged, {} errors, wrote {}",
                tag,
                snapshot.entries.len(),
                errors,
                p
            );
        }
        None => {
            println!("{json}");
            eprintln!(
                "snapshot '{}': {} binaries cataloged, {} errors",
                tag,
                snapshot.entries.len(),
                errors
            );
        }
    }

    Ok(())
}

fn is_binary_ext(ext: &str) -> bool {
    matches!(
        ext,
        "exe" | "dll" | "sys" | "ocx" | "drv" | "cpl" | "scr" | "efi" | "so" | "dylib" | ""
    )
}
