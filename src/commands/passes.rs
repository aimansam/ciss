//! `ciss passes` — list available analysis passes.

use anyhow::Result;
use ciss::analyze::Analyzer;

pub fn run() -> Result<()> {
    let analyzer = Analyzer::new();
    println!("Available analysis passes:");
    for name in analyzer.pass_names() {
        println!("  - {name}");
    }
    Ok(())
}
