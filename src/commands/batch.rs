//! `ciss batch` — scan a directory of binaries.

use crate::{AiOpts, OutputFormat};
use anyhow::Result;
use ciss::analyze::{Analyzer, AnalyzerConfig};
use ciss::core::{Binary, Report, Severity};
use std::collections::HashMap;
use std::io::Write;
use walkdir::WalkDir;

pub fn run(
    dir: &str,
    only: Option<String>,
    format: OutputFormat,
    output: Option<String>,
    dedup: bool,
    opts: &AiOpts,
) -> Result<()> {
    let analyzer = Analyzer::new();
    let only_list: Vec<String> = only
        .map(|s| s.split(',').map(|x| x.trim().to_string()).collect())
        .unwrap_or_default();
    let config = AnalyzerConfig {
        only: only_list,
        exclude: vec![],
    };

    let min_sev = crate::commands::severity_from_min(opts.min_severity);

    let mut reports: Vec<Report> = Vec::new();
    let mut errors: Vec<(String, String)> = Vec::new();
    let mut scanned = 0u32;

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

        let path_str = path.display().to_string();
        match Binary::load(path) {
            Ok(bin) => {
                let mut findings = analyzer.run(&bin, &config);
                findings.retain(|f| {
                    crate::commands::severity_rank(&f.severity)
                        >= crate::commands::severity_rank(&min_sev)
                });

                if opts.ai {
                    findings.retain(|f| f.severity != Severity::Info);
                }

                scanned += 1;

                if !findings.is_empty() {
                    let mut report = Report::from_binary(&bin);
                    report.findings = findings;
                    reports.push(report);
                }
            }
            Err(e) => {
                errors.push((path_str, e.to_string()));
            }
        }
    }

    if dedup || opts.ai {
        dedup_findings(&mut reports);
    }

    if opts.ai {
        // Sort all findings by severity desc
        for r in &mut reports {
            r.findings.sort_by(|a, b| {
                crate::commands::severity_rank(&b.severity)
                    .cmp(&crate::commands::severity_rank(&a.severity))
            });
        }

        let total_findings: usize = reports.iter().map(|r| r.findings.len()).sum();
        let mut severity_counts: HashMap<&str, usize> = HashMap::new();
        let mut type_counts: HashMap<&str, usize> = HashMap::new();
        for r in &reports {
            for f in &r.findings {
                *severity_counts
                    .entry(crate::commands::scan::severity_char(&f.severity))
                    .or_default() += 1;
                *type_counts.entry(&f.rule).or_default() += 1;
            }
        }

        let binaries: Vec<serde_json::Value> = reports
            .iter()
            .map(|r| {
                let compact: Vec<serde_json::Value> = r
                    .findings
                    .iter()
                    .map(crate::commands::scan::finding_to_compact)
                    .collect();
                serde_json::json!({
                    "file": r.path,
                    "format": r.format,
                    "arch": r.arch,
                    "findings": compact,
                })
            })
            .collect();

        let out = serde_json::json!({
            "meta": { "dir": dir, "scanned": scanned, "with_findings": reports.len() },
            "total": total_findings,
            "severity": severity_counts,
            "types": type_counts,
            "binaries": binaries,
        });

        let json = serde_json::to_string(&out)?;
        write_output(output.as_deref(), &json)?;
    } else {
        let total_findings: usize = reports.iter().map(|r| r.findings.len()).sum();

        match format {
            OutputFormat::Text => {
                println!(
                    "Scanned {} binaries, {} with findings ({} total findings)",
                    scanned,
                    reports.len(),
                    total_findings
                );
                println!();
                for report in &reports {
                    println!(
                        "--- {} ({}, {}) ---",
                        report.path, report.arch, report.format
                    );
                    for f in &report.findings {
                        let cwe = f.cwe.as_deref().unwrap_or("-");
                        println!(
                            "  [{}] {} ({}) CWE:{}",
                            f.severity, f.title, f.rule, cwe
                        );
                    }
                    println!();
                }
            }
            OutputFormat::Json | OutputFormat::Sarif => {
                let json = serde_json::to_string_pretty(&reports)?;
                write_output(output.as_deref(), &json)?;
            }
        }
    }

    if !errors.is_empty() && !opts.ai {
        eprintln!("\n{} files failed to parse:", errors.len());
        for (path, err) in errors.iter().take(10) {
            eprintln!("  {path}: {err}");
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

fn dedup_findings(reports: &mut [Report]) {
    let mut seen: HashMap<String, usize> = HashMap::new();
    for report in reports.iter_mut() {
        report.findings.retain(|f| {
            let key = format!("{}:{}:{}", f.rule, f.title, f.description);
            let count = seen.entry(key).or_insert(0);
            *count += 1;
            *count <= 1
        });
    }
}

fn write_output(path: Option<&str>, content: &str) -> Result<()> {
    match path {
        Some(p) => {
            let mut f = std::fs::File::create(p)?;
            f.write_all(content.as_bytes())?;
        }
        None => println!("{content}"),
    }
    Ok(())
}
