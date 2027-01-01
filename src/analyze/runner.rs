//! Analyzer: run a set of passes in parallel and aggregate findings.

use crate::core::{Binary, Finding};
use rayon::prelude::*;
use tracing::debug;

/// Configuration for an analysis run.
#[derive(Debug, Clone, Default)]
pub struct AnalyzerConfig {
    /// Restrict to these pass names (empty = all).
    pub only: Vec<String>,
    /// Exclude these pass names.
    pub exclude: Vec<String>,
}

/// Runs analysis passes over a binary.
pub struct Analyzer {
    passes: Vec<Box<dyn super::passes::Pass>>,
}

impl Default for Analyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl Analyzer {
    pub fn new() -> Self {
        Self {
            passes: super::passes::all_passes(),
        }
    }

    /// Run all selected passes in parallel, returning aggregated findings.
    pub fn run(&self, bin: &Binary, config: &AnalyzerConfig) -> Vec<Finding> {
        let selected: Vec<_> = self
            .passes
            .iter()
            .filter(|p| {
                if !config.only.is_empty() {
                    config.only.iter().any(|n| n == p.name())
                } else if config.exclude.iter().any(|n| n == p.name()) {
                    false
                } else {
                    true
                }
            })
            .collect();

        selected
            .par_iter()
            .flat_map(|p| {
                debug!("running pass: {}", p.name());
                p.run(bin)
            })
            .collect()
    }

    /// Names of all registered passes.
    pub fn pass_names(&self) -> Vec<&'static str> {
        self.passes.iter().map(|p| p.name()).collect()
    }
}
