use std::collections::BTreeSet;
use tine_syntax::Span;
use tine_syntax::ast::FormatArg;

use crate::diag::Diagnostic;
use crate::hir::{CheckedFormatTemplate, FormatMode, FormatSegment, FormatSpec};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatPlaceholderTarget {
    Positional(usize),
    NamedOrCapture(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPlaceholder {
    pub target: FormatPlaceholderTarget,
    pub spec: FormatSpec,
}

#[derive(Debug, Clone)]
pub struct ParsedFormat {
    pub template: CheckedFormatTemplate,
    pub placeholders: Vec<ParsedPlaceholder>,
    /// Unique captured variable names in exact slot order starting at `explicit_args.len()`.
    pub captures: Vec<String>,
}

/// Parses a Rust format template string and validates positional/named argument usage.
pub fn parse_format_template(
    raw: &str,
    template_span: Span,
    explicit_args: &[FormatArg],
    diags: &mut Vec<Diagnostic>,
) -> Option<ParsedFormat> {
    let mut segments = Vec::new();
    let mut placeholders = Vec::new();
    let mut lit_buf = String::new();
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    let mut next_pos = 0usize;

    let mut pos_count = 0usize;
    let mut saw_named = false;
    let mut named_positions = std::collections::BTreeMap::new();
    for (idx, arg) in explicit_args.iter().enumerate() {
        if let Some(name) = &arg.name {
            saw_named = true;
            named_positions.insert(name.clone(), idx);
        } else {
            if saw_named {
                diags.push(
                    Diagnostic::new(
                        "T0111",
                        "positional format arguments cannot follow named arguments",
                        arg.span,
                    )
                    .with_help("place all positional arguments before named `name = expr` arguments"),
                );
                return None;
            }
            pos_count += 1;
        }
    }

    let mut used_explicit = BTreeSet::new();

    // Map placeholders to final argument indices:
    // First `explicit_args.len()` slots are explicit args, followed by unique captured variable names.
    let mut capture_indices: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    let mut captures = Vec::new();
    let mut next_capture_slot = explicit_args.len();

    while i < chars.len() {
        match chars[i] {
            '{' => {
                if i + 1 < chars.len() && chars[i + 1] == '{' {
                    lit_buf.push('{');
                    i += 2;
                    continue;
                }
                if !lit_buf.is_empty() {
                    segments.push(FormatSegment::Literal(std::mem::take(&mut lit_buf)));
                }
                i += 1;
                let start = i;
                while i < chars.len() && chars[i] != '}' {
                    if chars[i] == '{' {
                        diags.push(
                            Diagnostic::new(
                                "T0110",
                                "invalid nested `{` inside format placeholder",
                                template_span,
                            )
                            .with_help("escape literal braces as `{{` and `}}`"),
                        );
                        return None;
                    }
                    i += 1;
                }
                if i >= chars.len() {
                    diags.push(
                        Diagnostic::new(
                            "T0110",
                            "unclosed `{` in format string",
                            template_span,
                        )
                        .with_help("close the placeholder with `}` or escape a literal brace as `{{`"),
                    );
                    return None;
                }
                let inside: String = chars[start..i].iter().collect();
                i += 1; // skip '}'

                let (arg_part, spec_part) = match inside.split_once(':') {
                    Some((a, s)) => (a, s),
                    None => (inside.as_str(), ""),
                };

                let spec = parse_format_spec(spec_part, template_span, diags)?;

                let (target, arg_index) = if arg_part.is_empty() {
                    let idx = next_pos;
                    next_pos += 1;
                    if idx >= pos_count {
                        diags.push(
                            Diagnostic::new(
                                "T0111",
                                format!(
                                    "format string expects at least {} positional argument(s), found {}",
                                    idx + 1,
                                    pos_count
                                ),
                                template_span,
                            )
                            .with_help("add the missing argument or use an inline `{var}` capture"),
                        );
                        return None;
                    }
                    used_explicit.insert(idx);
                    (FormatPlaceholderTarget::Positional(idx), idx)
                } else if arg_part.chars().all(|c| c.is_ascii_digit()) {
                    let Ok(idx) = arg_part.parse::<usize>() else {
                        diags.push(Diagnostic::new(
                            "T0110",
                            format!("invalid positional format index `{arg_part}`"),
                            template_span,
                        ));
                        return None;
                    };
                    if idx >= pos_count {
                        diags.push(
                            Diagnostic::new(
                                "T0111",
                                format!(
                                    "invalid reference to positional argument {idx} (only {pos_count} positional arguments provided)"
                                ),
                                template_span,
                            )
                            .with_help("adjust the positional index or provide enough arguments"),
                        );
                        return None;
                    }
                    used_explicit.insert(idx);
                    (FormatPlaceholderTarget::Positional(idx), idx)
                } else if is_valid_ident(arg_part) {
                    if let Some(&idx) = named_positions.get(arg_part) {
                        used_explicit.insert(idx);
                        (
                            FormatPlaceholderTarget::NamedOrCapture(arg_part.to_string()),
                            idx,
                        )
                    } else {
                        let slot = *capture_indices
                            .entry(arg_part.to_string())
                            .or_insert_with(|| {
                                let s = next_capture_slot;
                                next_capture_slot += 1;
                                captures.push(arg_part.to_string());
                                s
                            });
                        (
                            FormatPlaceholderTarget::NamedOrCapture(arg_part.to_string()),
                            slot,
                        )
                    }
                } else {
                    diags.push(
                        Diagnostic::new(
                            "T0110",
                            format!("invalid format placeholder `{arg_part}`"),
                            template_span,
                        )
                        .with_help("use `{}`, `{0}`, `{var}`, or `{var:?}`"),
                    );
                    return None;
                };

                segments.push(FormatSegment::Placeholder {
                    arg_index,
                    spec: spec.clone(),
                });
                placeholders.push(ParsedPlaceholder { target, spec });
            }
            '}' => {
                if i + 1 < chars.len() && chars[i + 1] == '}' {
                    lit_buf.push('}');
                    i += 2;
                    continue;
                }
                diags.push(
                    Diagnostic::new(
                        "T0110",
                        "unmatched `}` in format string",
                        template_span,
                    )
                    .with_help("escape literal closing braces as `}}`"),
                );
                return None;
            }
            ch => {
                lit_buf.push(ch);
                i += 1;
            }
        }
    }

    if !lit_buf.is_empty() {
        segments.push(FormatSegment::Literal(lit_buf));
    }

    for (idx, arg) in explicit_args.iter().enumerate() {
        if !used_explicit.contains(&idx) {
            diags.push(
                Diagnostic::new(
                    "T0111",
                    "argument never used in format string",
                    arg.span,
                )
                .with_help("add `{}` or remove the unused argument"),
            );
        }
    }

    Some(ParsedFormat {
        template: CheckedFormatTemplate {
            raw: raw.to_string(),
            segments,
        },
        placeholders,
        captures,
    })
}

fn parse_format_spec(
    raw_spec: &str,
    span: Span,
    diags: &mut Vec<Diagnostic>,
) -> Option<FormatSpec> {
    if raw_spec.is_empty() {
        return Some(FormatSpec {
            mode: FormatMode::Display,
            raw_spec: String::new(),
        });
    }
    if raw_spec.contains('$') || raw_spec.contains(".*") {
        diags.push(
            Diagnostic::new(
                "T0110",
                format!("dynamic width/precision format spec `:{raw_spec}` is not supported"),
                span,
            )
            .with_help("use constant width/precision such as `:.2` or `:04`"),
        );
        return None;
    }

    // Rust format_spec grammar: `[[fill]align][sign]['#']['0'][width]['.' precision]type`
    let chars: Vec<char> = raw_spec.chars().collect();
    let mut idx = 0usize;
    if chars
        .get(idx + 1)
        .is_some_and(|c| matches!(c, '<' | '^' | '>'))
    {
        idx += 2;
    } else if chars
        .get(idx)
        .is_some_and(|c| matches!(c, '<' | '^' | '>'))
    {
        idx += 1;
    }
    if chars.get(idx).is_some_and(|c| matches!(c, '+' | '-')) {
        idx += 1;
    }
    let mut alternate = false;
    if chars.get(idx) == Some(&'#') {
        alternate = true;
        idx += 1;
    }
    if chars.get(idx) == Some(&'0') {
        idx += 1;
    }
    while chars.get(idx).is_some_and(char::is_ascii_digit) {
        idx += 1;
    }
    if chars.get(idx) == Some(&'.') {
        idx += 1;
        if !chars.get(idx).is_some_and(char::is_ascii_digit) {
            diags.push(Diagnostic::new(
                "T0110",
                format!("invalid precision in format spec `:{raw_spec}`"),
                span,
            ));
            return None;
        }
        while chars.get(idx).is_some_and(char::is_ascii_digit) {
            idx += 1;
        }
    }

    let rest: String = chars[idx..].iter().collect();
    let mode = match rest.as_str() {
        "" => FormatMode::Display,
        "?" => {
            if alternate {
                FormatMode::DebugPretty
            } else {
                FormatMode::Debug
            }
        }
        "x?" | "X?" => FormatMode::Debug,
        "x" => FormatMode::LowerHex,
        "X" => FormatMode::UpperHex,
        "b" => FormatMode::Binary,
        "o" => FormatMode::Octal,
        "e" => FormatMode::LowerExp,
        "E" => FormatMode::UpperExp,
        "p" => {
            diags.push(
                Diagnostic::new(
                    "T0110",
                    format!("pointer format spec `:{raw_spec}` is forbidden in Tine"),
                    span,
                )
                .with_help("memory addresses are non-deterministic in Tine"),
            );
            return None;
        }
        _ => {
            diags.push(Diagnostic::new(
                "T0110",
                format!("invalid or unsupported format spec `:{raw_spec}`"),
                span,
            ));
            return None;
        }
    };
    Some(FormatSpec {
        mode,
        raw_spec: raw_spec.to_string(),
    })
}

fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}
