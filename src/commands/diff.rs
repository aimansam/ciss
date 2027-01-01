//! `ciss diff` — compare two binary snapshots.

use crate::AiOpts;
use anyhow::Result;
use ciss::analyze::{Analyzer, AnalyzerConfig};
use ciss::core::snapshot::{diff_snapshots, DiffStatus, Snapshot};
use ciss::core::{Binary, Severity};

pub fn run(old_path: &str, new_path: &str, modified_only: bool, scan: bool, opts: &AiOpts) -> Result<()> {
    let old_json = std::fs::read_to_string(old_path)?;
    let new_json = std::fs::read_to_string(new_path)?;

    let old: Snapshot = serde_json::from_str(&old_json)?;
    let new: Snapshot = serde_json::from_str(&new_json)?;

    let diffs = diff_snapshots(&old, &new);

    let filtered: Vec<_> = if modified_only || opts.ai {
        diffs
            .into_iter()
            .filter(|d| d.status != DiffStatus::Unchanged)
            .collect()
    } else {
        diffs
    };

    if opts.ai {
        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut modified = Vec::new();

        for d in &filtered {
            match d.status {
                DiffStatus::Added => added.push(&d.path),
                DiffStatus::Removed => removed.push(&d.path),
                DiffStatus::Modified => modified.push(&d.path),
                DiffStatus::Unchanged => {}
            }
        }

        let mut scan_results = Vec::new();
        if scan {
            let analyzer = Analyzer::new();
            let config = AnalyzerConfig::default();
            let min_sev = crate::commands::severity_from_min(opts.min_severity);

            for d in &filtered {
                if d.status != DiffStatus::Modified && d.status != DiffStatus::Added {
                    continue;
                }
                if let Ok(bin) = Binary::load(&d.path) {
                    let mut findings = analyzer.run(&bin, &config);
                    findings.retain(|f| {
                        f.severity != Severity::Info
                            && crate::commands::severity_rank(&f.severity)
                                >= crate::commands::severity_rank(&min_sev)
                    });
                    if !findings.is_empty() {
                        let compact: Vec<serde_json::Value> = findings
                            .iter()
                            .map(crate::commands::scan::finding_to_compact)
                            .collect();
                        scan_results.push(serde_json::json!({
                            "file": d.path,
                            "findings": compact,
                        }));
                    }
                }
            }
        }

        let mut out = serde_json::json!({
            "old_tag": old.tag,
            "new_tag": new.tag,
            "added": added.len(),
            "removed": removed.len(),
            "modified": modified.len(),
            "changed_files": {
                "added": added,
                "removed": removed,
                "modified": modified,
            },
        });

        if scan {
            out["scan"] = serde_json::Value::Array(scan_results);
        }

        println!("{}", serde_json::to_string(&out)?);
    } else {
        println!("Diff: '{}' vs '{}'", old.tag, new.tag);
        println!();

        let mut added = 0u32;
        let mut removed = 0u32;
        let mut modified = 0u32;
        let mut unchanged = 0u32;

        for d in &filtered {
            match d.status {
                DiffStatus::Added => {
                    added += 1;
                    println!("  + {}", d.path);
                }
                DiffStatus::Removed => {
                    removed += 1;
                    println!("  - {}", d.path);
                }
                DiffStatus::Modified => {
                    modified += 1;
                    println!("  ~ {}", d.path);
                }
                DiffStatus::Unchanged => {
                    unchanged += 1;
                }
            }
        }

        println!();
        println!(
            "Summary: {} added, {} removed, {} modified, {} unchanged",
            added, removed, modified, unchanged
        );

        if scan {
            println!();
            println!("=== Scanning modified binaries ===");
            println!();

            let analyzer = Analyzer::new();
            let config = AnalyzerConfig::default();

            for d in &filtered {
                if d.status != DiffStatus::Modified && d.status != DiffStatus::Added {
                    continue;
                }
                match Binary::load(&d.path) {
                    Ok(bin) => {
                        let findings = analyzer.run(&bin, &config);
                        if !findings.is_empty() {
                            println!("--- {} ({} findings) ---", d.path, findings.len());
                            for f in &findings {
                                println!("  [{}] {} ({})", f.severity, f.title, f.rule);
                            }
                            println!();
                        }
                    }
                    Err(e) => {
                        eprintln!("  skip {}: {}", d.path, e);
                    }
                }
            }
        }
    }

    Ok(())
}
