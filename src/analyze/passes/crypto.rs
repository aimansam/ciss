//! Pass: flag weak/obsolete crypto imported or referenced.

use super::Pass;
use crate::core::{Binary, Finding, Severity};

const WEAK_CRYPTO: &[(&str, &str)] = &[
    ("MD5", "MD5 is cryptographically broken (collision attacks)."),
    ("SHA1", "SHA-1 is deprecated; collision attacks feasible."),
    ("RC4", "RC4 is broken and cryptographically insecure."),
    ("DES", "DES has a 56-bit key and is brute-forceable."),
    ("3DES", "3DES is deprecated and slow; use AES."),
    ("rand", "rand() is not cryptographically secure."),
    ("srand", "srand/rand pairing is not cryptographically secure."),
];

pub struct CryptoPass;

impl Pass for CryptoPass {
    fn name(&self) -> &'static str {
        "crypto"
    }

    fn run(&self, bin: &Binary) -> Vec<Finding> {
        let mut findings = Vec::new();

        let haystack = bin.imports.iter().chain(bin.exports.iter());
        for sym in haystack {
            if let Some((name, desc)) = WEAK_CRYPTO.iter().find(|(n, _)| sym.contains(n)) {
                findings.push(
                    Finding::new("crypto", Severity::Low, format!("weak crypto: {name}"), *desc)
                        .with_cwe("CWE-327")
                        .with_symbol(sym.clone()),
                );
            }
        }

        findings
    }
}
