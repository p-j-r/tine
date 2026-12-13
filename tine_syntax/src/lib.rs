//! `tine_syntax` — Lossless parsing and structured AST lowering for Tine (Rust Edition 2024).
//!
//! Completely encapsulates `ra_ap_syntax` so downstream crates depend only on the
//! serde-serializable AST in [`ast`], exact byte [`Span`]s, [`SourceMap`], and [`SyntaxError`].

pub mod ast;
pub mod error;
mod lower;
pub mod span;

use serde::{Deserialize, Serialize};

pub use error::SyntaxError;
pub use lower::{parse_expr, parse_expr_list, parse_pat, parse_ty};
pub use span::{LineCol, SourceMap, Span};

/// Result of parsing a complete Tine source file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParseOutput {
    pub program: ast::Program,
    pub source_map: SourceMap,
    pub errors: Vec<SyntaxError>,
}

impl ParseOutput {
    /// Returns `true` if any lexing, parsing, or validation errors occurred.
    #[inline]
    pub fn has_errors(&self) -> bool {
        !self.errors.is_empty()
    }
}

/// Parses a complete Tine/Rust source file using Edition 2024.
pub fn parse(src: &str) -> ParseOutput {
    lower::parse(src)
}
