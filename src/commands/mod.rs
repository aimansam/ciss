//! CLI subcommand implementations.

pub mod audit;
pub mod batch;
pub mod diff;
pub mod disasm;
pub mod info;
pub mod passes;
pub mod report;
pub mod scan;
pub mod snapshot;
pub mod strings;
pub mod xrefs;

use crate::MinSeverity;
use ciss::core::Severity;

pub fn severity_from_min(min: MinSeverity) -> Severity {
    match min {
        MinSeverity::Info => Severity::Info,
        MinSeverity::Low => Severity::Low,
        MinSeverity::Medium => Severity::Medium,
        MinSeverity::High => Severity::High,
        MinSeverity::Critical => Severity::Critical,
    }
}

pub fn severity_rank(s: &Severity) -> u8 {
    match s {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}
