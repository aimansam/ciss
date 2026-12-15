//! Error types for ciss-core.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CissError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("goblin parse error: {0}")]
    Goblin(#[from] goblin::error::Error),

    #[error("capstone error: {0}")]
    Capstone(String),

    #[error("{0}")]
    Other(String),

    #[error("unsupported or unknown binary format (magic: {0:?})")]
    UnknownFormat([u8; 4]),

    #[error("invalid path: {0}")]
    InvalidPath(String),

    #[error("file too large to map: {0}")]
    TooLarge(u64),
}

pub type Result<T> = std::result::Result<T, CissError>;
