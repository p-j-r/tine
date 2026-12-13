use serde::{Deserialize, Serialize};
use std::fmt;

/// A half-open byte range `[start, end)` in a source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Span {
    pub start: u32,
    pub end: u32,
}

impl Span {
    /// Creates a new byte-offset span `[start, end)`.
    #[inline]
    pub const fn new(start: u32, end: u32) -> Self {
        Self { start, end }
    }

    /// Creates an empty dummy span at offset `0`.
    #[inline]
    pub const fn dummy() -> Self {
        Self { start: 0, end: 0 }
    }

    /// Returns the length of the span in bytes.
    #[inline]
    pub const fn len(&self) -> u32 {
        self.end.saturating_sub(self.start)
    }

    /// Returns `true` if `start >= end`.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.start >= self.end
    }

    /// Returns the smallest span covering both `self` and `other`.
    #[inline]
    pub fn merge(self, other: Span) -> Span {
        Span {
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        }
    }

    /// Returns `true` if `offset` lies within `[start, end)`.
    #[inline]
    pub const fn contains(self, offset: u32) -> bool {
        offset >= self.start && offset < self.end
    }

    /// Extracts the source slice for this span, clamping cleanly to valid UTF-8 boundaries.
    pub fn slice<'a>(&self, src: &'a str) -> &'a str {
        let len = src.len();
        let mut s = (self.start as usize).min(len);
        let mut e = (self.end as usize).min(len);
        if s > e {
            std::mem::swap(&mut s, &mut e);
        }
        while s > 0 && !src.is_char_boundary(s) {
            s -= 1;
        }
        while e < len && !src.is_char_boundary(e) {
            e += 1;
        }
        &src[s..e]
    }
}

impl fmt::Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}..{}", self.start, self.end)
    }
}

/// 1-based line and column location in a source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LineCol {
    /// 1-based line number.
    pub line: u32,
    /// 1-based Unicode scalar column within the line.
    pub col: u32,
}

impl fmt::Display for LineCol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.col)
    }
}

/// Maps byte offsets (`Span`) to 1-based line/column positions and source snippets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceMap {
    source: String,
    line_starts: Vec<u32>,
}

impl SourceMap {
    /// Builds a `SourceMap` for the given source text.
    pub fn new(source: impl Into<String>) -> Self {
        let source = source.into();
        let mut line_starts = vec![0u32];
        for (idx, byte) in source.bytes().enumerate() {
            if byte == b'\n' {
                let next = (idx + 1).min(u32::MAX as usize) as u32;
                line_starts.push(next);
            }
        }
        Self { source, line_starts }
    }

    /// Returns the complete source text.
    #[inline]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Returns the total number of lines in the source text.
    #[inline]
    pub fn line_count(&self) -> usize {
        self.line_starts.len()
    }

    /// Converts a byte offset into a 1-based [`LineCol`].
    pub fn line_col(&self, byte_offset: u32) -> LineCol {
        let clamped = (byte_offset as usize).min(self.source.len());
        let mut safe_offset = clamped;
        while safe_offset > 0 && !self.source.is_char_boundary(safe_offset) {
            safe_offset -= 1;
        }
        let target = safe_offset as u32;
        let line_idx = match self.line_starts.binary_search(&target) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let line_start = self.line_starts[line_idx] as usize;
        let col = self.source[line_start..safe_offset].chars().count() + 1;
        LineCol {
            line: (line_idx + 1) as u32,
            col: col as u32,
        }
    }

    /// Returns `(start, end)` 1-based [`LineCol`] positions for a `Span`.
    pub fn span_lines(&self, span: Span) -> (LineCol, LineCol) {
        (self.line_col(span.start), self.line_col(span.end))
    }

    /// Returns the source text of a 1-based line number (without trailing `\r\n` or `\n`).
    pub fn line_text(&self, line: u32) -> Option<&str> {
        if line == 0 {
            return None;
        }
        let idx = (line - 1) as usize;
        let start = *self.line_starts.get(idx)? as usize;
        let end = self
            .line_starts
            .get(idx + 1)
            .map(|&n| n as usize)
            .unwrap_or(self.source.len());
        let mut raw = &self.source[start..end];
        if let Some(stripped) = raw.strip_suffix('\n') {
            raw = stripped;
        }
        if let Some(stripped) = raw.strip_suffix('\r') {
            raw = stripped;
        }
        Some(raw)
    }

    /// Extracts the source snippet covered by `span` (clamped safely to UTF-8 boundaries).
    #[inline]
    pub fn snippet(&self, span: Span) -> &str {
        span.slice(&self.source)
    }

    /// Returns `(line_number, line_text)` for the starting line of `span`.
    pub fn line_for_span(&self, span: Span) -> Option<(u32, &str)> {
        let lc = self.line_col(span.start);
        self.line_text(lc.line).map(|txt| (lc.line, txt))
    }
}
