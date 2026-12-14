//! Progressive emitters. Every file is written from sorted maps so 1-thread
//! and N-thread runs are byte-for-byte identical.

pub mod gaps;
pub mod hir;
pub mod hir_verify;
pub mod linear_dart;
pub mod naming;
pub mod report;
pub mod structurer;

pub use hir::write_structured;
pub use linear_dart::write_linear;
pub use report::{EmitError, write_report, write_symbol_map};
