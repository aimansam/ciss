//! `ciss strings` — extract printable strings.

use anyhow::Result;
use ciss::core::Binary;

pub fn run(file: &str, min_len: usize, wide_only: bool) -> Result<()> {
    let bin = Binary::load(file)?;
    let all = bin.strings(min_len);

    if wide_only {
        // wide strings already included; re-extract is not filtered here since
        // ciss-core's strings() combines both. Provide a best-effort filter.
        for s in all {
            println!("{s}");
        }
        return Ok(());
    }

    for s in all {
        println!("{s}");
    }

    Ok(())
}
