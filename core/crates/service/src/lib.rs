//! Core contract crate for futileviewer (M0).
//!
//! Exposes the stable [`Service`] trait, DTOs, and error types shared by the
//! Tauri IPC adapter, the optional HTTP adapter, and the CLI. No format
//! parsing or SQL generation lives here.

pub mod dto;
pub mod error;
pub mod service;

pub use dto::*;
pub use error::ServiceError;
pub use futileviewer_model::{
    ByteSpan, Confidence, DeletedStatus, EncryptionHint, FormatDetectionResult, FormatMetadata,
    FormatParser, PageAccess, PageData, PageSummary, ParserCapabilities, Record, RecordValue,
    TimestampCandidate,
};
pub use futileviewer_timestamp::EpochInfo;
pub use service::{Service, TombstoneLiveRow};

#[cfg(test)]
mod tests;
