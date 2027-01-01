//! `ciss scan` — run analysis passes and emit findings.

use crate::{AiOpts, OutputFormat};
use anyhow::Result;
use ciss::analyze::{Analyzer, AnalyzerConfig};
use ciss::core::{Binary, Finding, Report, Severity};
use std::collections::HashMap;
use std::io::Write;

pub fn run(
    file: &str,
    only: Option<String>,
    format: OutputFormat,
    output: Option<String>,
    opts: &AiOpts,
) -> Result<()> {
    let bin = Binary::load(file)?;
    let analyzer = Analyzer::new();

    let only_list: Vec<String> = only
        .map(|s| s.split(',').map(|x| x.trim().to_string()).collect())
        .unwrap_or_default();

    let config = AnalyzerConfig {
        only: only_list,
        exclude: vec![],
    };
    let mut findings = analyzer.run(&bin, &config);

    let min_sev = crate::commands::severity_from_min(opts.min_severity);
    findings.retain(|f| crate::commands::severity_rank(&f.severity) >= crate::commands::severity_rank(&min_sev));

    if opts.ai {
        // AI mode: compact JSON, deduped, info filtered
        findings.retain(|f| f.severity != Severity::Info);
        dedup_findings(&mut findings);

        findings.sort_by(|a, b| {
            crate::commands::severity_rank(&b.severity)
                .cmp(&crate::commands::severity_rank(&a.severity))
        });

        let raw_total = findings.len();
        let mut severity_counts: HashMap<&str, usize> = HashMap::new();
        let mut type_counts: HashMap<&str, usize> = HashMap::new();
        for f in &findings {
            *severity_counts.entry(severity_char(&f.severity)).or_default() += 1;
            *type_counts.entry(&f.rule).or_default() += 1;
        }

        let compact: Vec<serde_json::Value> = findings.iter().map(finding_to_compact).collect();

        let out = serde_json::json!({
            "meta": {
                "file": bin.path,
                "format": bin.format.to_string(),
                "arch": bin.arch,
                "size": bin.size,
                "passes": 10,
            },
            "total": raw_total,
            "severity": severity_counts,
            "types": type_counts,
            "checksec": bin.checksec,
            "findings": compact,
        });

        let json = serde_json::to_string(&out)?;
        write_output(output.as_deref(), &json)?;
    } else {
        let mut report = Report::from_binary(&bin);
        report.findings = findings;

        match format {
            OutputFormat::Text => print_text(&report),
            OutputFormat::Json => {
                let json = serde_json::to_string_pretty(&report)?;
                write_output(output.as_deref(), &json)?;
            }
            OutputFormat::Sarif => {
                let sarif = to_sarif(&report);
                let json = serde_json::to_string_pretty(&sarif)?;
                write_output(output.as_deref(), &json)?;
            }
        }
    }

    Ok(())
}

pub fn finding_to_compact(f: &Finding) -> serde_json::Value {
    let mut v = serde_json::json!({
        "s": severity_char(&f.severity),
        "r": f.rule,
        "t": f.title,
        "d": f.description,
    });
    if let Some(cwe) = &f.cwe {
        v["w"] = serde_json::Value::String(cwe.clone());
    }
    if let Some(loc) = &f.location {
        v["loc"] = serde_json::Value::String(loc.clone());
    }
    if let Some(sym) = &f.symbol {
        v["sym"] = serde_json::Value::String(sym.clone());
    }
    v
}

pub fn severity_char(s: &Severity) -> &'static str {
    match s {
        Severity::Critical => "C",
        Severity::High => "H",
        Severity::Medium => "M",
        Severity::Low => "L",
        Severity::Info => "I",
    }
}

fn dedup_findings(findings: &mut Vec<Finding>) {
    let mut seen = std::collections::HashSet::new();
    findings.retain(|f| {
        let key = format!("{}:{}:{}", f.rule, f.title, f.description);
        seen.insert(key)
    });
}

fn print_text(report: &Report) {
    println!("{}  {}  ({})", report.path, report.arch, report.format);
    println!("Findings: {}", report.findings.len());
    println!();

    for f in &report.findings {
        let loc = f.location.clone().unwrap_or_else(|| "-".to_string());
        let cwe = f.cwe.clone().unwrap_or_else(|| "-".to_string());
        println!("[{}] {} ({})", f.severity, f.title, f.rule);
        println!("    CWE: {cwe}  loc: {loc}");
        println!("    {}", f.description);
        println!();
    }
}

fn to_sarif(report: &Report) -> serde_json::Value {
    let results: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|f| {
            serde_json::json!({
                "ruleId": f.rule,
                "level": match f.severity {
                    Severity::Critical | Severity::High => "error",
                    Severity::Medium => "warning",
                    Severity::Low | Severity::Info => "note",
                },
                "message": { "text": format!("{}: {}", f.title, f.description) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": report.path }
                    }
                }]
            })
        })
        .collect();

    serde_json::json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": { "driver": { "name": "ciss", "informationUri": "https://example.invalid/ciss" } },
            "results": results
        }]
    })
}

fn write_output(path: Option<&str>, content: &str) -> Result<()> {
    match path {
        Some(p) => {
            let mut f = std::fs::File::create(p)?;
            f.write_all(content.as_bytes())?;
            eprintln!("wrote {p}");
        }
        None => println!("{content}"),
    }
    Ok(())
}
