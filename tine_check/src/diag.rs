use serde::{Deserialize, Serialize};
use std::fmt;
use tine_syntax::{SourceMap, Span};

/// A compiler diagnostic emitted by `tine_check`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Diagnostic {
    pub code: String,
    pub message: String,
    pub span: Span,
    pub help: Option<String>,
}

impl Diagnostic {
    /// Creates a new diagnostic without a help note.
    pub fn new(code: impl Into<String>, message: impl Into<String>, span: Span) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            span,
            help: None,
        }
    }

    /// Attaches an actionable `help:` note to this diagnostic.
    pub fn with_help(mut self, help: impl Into<String>) -> Self {
        self.help = Some(help.into());
        self
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "error[{}]: {}", self.code, self.message)?;
        if let Some(help) = &self.help {
            write!(f, "\n  = help: {help}")?;
        }
        Ok(())
    }
}

/// Deterministically sorts diagnostics by `(span.start, span.end, code, message)`
/// and removes exact duplicates.
pub fn sort_diagnostics(diags: &mut Vec<Diagnostic>) {
    diags.sort_by(|a, b| {
        (a.span.start, a.span.end, a.code.as_str(), a.message.as_str()).cmp(&(
            b.span.start,
            b.span.end,
            b.code.as_str(),
            b.message.as_str(),
        ))
    });
    diags.dedup();
}

/// Suppresses follow-on `T0101` (`cannot find ...`) diagnostics whose span overlaps
/// an earlier `T0005` (forbidden `std`/`tine_std` path) diagnostic.
pub fn suppress_t0101_on_t0005_spans(diags: &mut Vec<Diagnostic>) {
    let t0005_spans: Vec<Span> = diags
        .iter()
        .filter(|d| d.code == "T0005")
        .map(|d| d.span)
        .collect();
    if t0005_spans.is_empty() {
        return;
    }
    diags.retain(|d| {
        if d.code != "T0101" {
            return true;
        }
        !t0005_spans.iter().any(|&s| {
            d.span == s
                || (!d.span.is_empty()
                    && !s.is_empty()
                    && d.span.start < s.end
                    && s.start < d.span.end)
        })
    });
}

/// Renders a single diagnostic in compact `rustc`-style format.
pub fn render_diagnostic(diag: &Diagnostic, file_name: &str, source_map: &SourceMap) -> String {
    let (start_lc, end_lc) = source_map.span_lines(diag.span);
    let line_str = start_lc.line.to_string();
    let width = line_str.len().max(1);
    let pad = " ".repeat(width);

    let mut out = String::new();
    out.push_str(&format!("error[{}]: {}\n", diag.code, diag.message));
    out.push_str(&format!("{pad}--> {file_name}:{start_lc}\n"));
    out.push_str(&format!("{pad} |\n"));

    if let Some(line_text) = source_map.line_text(start_lc.line) {
        out.push_str(&format!("{line_str:>width$} | {line_text}\n"));
        let line_chars: Vec<char> = line_text.chars().collect();
        let start_col_idx = (start_lc.col as usize).saturating_sub(1).min(line_chars.len());
        let end_col_idx = if end_lc.line == start_lc.line {
            (end_lc.col as usize)
                .saturating_sub(1)
                .min(line_chars.len())
                .max(start_col_idx)
        } else {
            line_chars.len()
        };
        let caret_count = end_col_idx.saturating_sub(start_col_idx).max(1);

        let mut marker_prefix = String::with_capacity(start_col_idx);
        for &ch in &line_chars[..start_col_idx] {
            if ch == '\t' {
                marker_prefix.push('\t');
            } else {
                marker_prefix.push(' ');
            }
        }
        let carets = "^".repeat(caret_count);
        out.push_str(&format!("{pad} | {marker_prefix}{carets}\n"));
    }

    if let Some(help) = &diag.help {
        out.push_str(&format!("{pad} = help: {help}\n"));
    }

    out
}

/// Renders a slice of diagnostics deterministically in `rustc`-style compact format.
pub fn render_diagnostics(diags: &[Diagnostic], file_name: &str, source_map: &SourceMap) -> String {
    let mut sorted = diags.to_vec();
    sort_diagnostics(&mut sorted);
    let mut out = String::new();
    for (idx, d) in sorted.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&render_diagnostic(d, file_name, source_map));
    }
    out
}
