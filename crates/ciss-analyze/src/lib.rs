//! ciss-analyze: vulnerability detection passes over parsed binaries.

pub mod passes;
pub mod runner;

pub use runner::{Analyzer, AnalyzerConfig};
