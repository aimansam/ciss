//! Analysis passes. Each pass implements `Pass` and returns `Vec<Finding>`.

use crate::core::{Binary, Finding};

/// A single analysis pass.
pub trait Pass: Send + Sync {
    /// Unique rule name.
    fn name(&self) -> &'static str;
    /// Run the pass against a parsed binary.
    fn run(&self, bin: &Binary) -> Vec<Finding>;
}

pub mod cfg;
pub mod checksec;
pub mod crypto;
pub mod dll_hijack;
pub mod driver;
pub mod elevation;
pub mod format_string;
pub mod hardcoded;
pub mod imports;
pub mod manifest;
pub mod services;
pub mod strings;
pub mod xref;

/// Instantiate all built-in passes in a deterministic order.
pub fn all_passes() -> Vec<Box<dyn Pass>> {
    vec![
        Box::new(checksec::ChecksecPass),
        Box::new(imports::ImportsPass),
        Box::new(crypto::CryptoPass),
        Box::new(strings::StringsPass),
        Box::new(hardcoded::HardcodedPass),
        Box::new(cfg::CfgPass),
        Box::new(driver::DriverPass),
        Box::new(services::ServicesPass),
        Box::new(format_string::FormatStringPass),
        Box::new(xref::XrefPass),
        Box::new(manifest::ManifestPass),
        Box::new(dll_hijack::DllHijackPass),
        Box::new(elevation::ElevationPass),
    ]
}
