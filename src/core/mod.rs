//! ciss-core: binary loading, format detection, and structural parsing.

pub mod annotate;
pub mod binary;
pub mod checksec;
pub mod disasm;
pub mod error;
pub mod finding;
pub mod format;
pub mod function;
pub mod report;
pub mod snapshot;
pub mod strings;
pub mod xref;

pub use binary::Binary;
pub use error::CissError;
pub use finding::{Finding, Severity};
pub use format::BinaryFormat;
pub use report::Report;
