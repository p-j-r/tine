//! Typed `eh-tine` protocol grants, resource limits, diagnostics, and request messages.

use std::collections::BTreeMap;
use std::path::PathBuf;

use globset::{GlobBuilder, GlobMatcher};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::profile::CapProfile;
use crate::wot::{
    default_protected_vc_paths, is_protected_vc_path_with, normalize_relative_path,
};

/// Default deterministic clock seed (epoch milliseconds) when none is configured.
pub const DEFAULT_CLOCK_SEED: u64 = 1_700_000_000_000;
/// Default deterministic PRNG seed when none is configured.
pub const DEFAULT_RAND_SEED: u64 = 0x7469_6e65_7261_6e64;

/// Current manifest schema version emitted by overlay manifests.
pub const OVERLAY_MANIFEST_VERSION: u16 = 1;
/// Default maximum total dirty payload bytes held in an overlay (`16 MiB`).
pub const DEFAULT_MAX_OVERLAY_BYTES: u64 = 16 * 1024 * 1024;
/// Default maximum number of dirty/tombstone entries tracked in an overlay.
pub const DEFAULT_MAX_OVERLAY_ENTRIES: usize = 4_096;

fn default_clock_seed() -> u64 {
    DEFAULT_CLOCK_SEED
}

fn default_rand_seed() -> u64 {
    DEFAULT_RAND_SEED
}

fn default_max_overlay_bytes() -> u64 {
    DEFAULT_MAX_OVERLAY_BYTES
}

fn default_max_overlay_entries() -> usize {
    DEFAULT_MAX_OVERLAY_ENTRIES
}

fn default_true() -> bool {
    true
}

/// Single path entry recorded in an [`OverlayManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OverlayEntry {
    File { hash: String, len: u64 },
    Dir,
    Tombstone,
}

/// Compact, host-side overlay manifest referencing external content-addressed blobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayManifest {
    pub version: u16,
    pub base_tree_hash: String,
    pub total_bytes: u64,
    pub entries: BTreeMap<String, OverlayEntry>,
}

/// Host grant configuration enabling CoW overlay backing for `cx.work`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayGrantConfig {
    #[serde(default)]
    pub base_dir: Option<PathBuf>,
    #[serde(default = "default_max_overlay_bytes")]
    pub max_bytes: u64,
    #[serde(default = "default_max_overlay_entries")]
    pub max_entries: usize,
    #[serde(default = "default_true")]
    pub verify_base_hash: bool,
    #[serde(default)]
    pub allow_vcs_metadata: bool,
}

impl Default for OverlayGrantConfig {
    fn default() -> Self {
        Self {
            base_dir: None,
            max_bytes: DEFAULT_MAX_OVERLAY_BYTES,
            max_entries: DEFAULT_MAX_OVERLAY_ENTRIES,
            verify_base_hash: true,
            allow_vcs_metadata: false,
        }
    }
}

/// Attenuation grant configuration for `cx.vc` (`eh_grant.vc`: `repos`, `ro`, `rw`, `deny`,
/// `protected_paths`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcGrantConfig {
    #[serde(default)]
    pub repos: Vec<String>,
    #[serde(default)]
    pub ro: Vec<String>,
    #[serde(default)]
    pub rw: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default = "default_protected_vc_paths")]
    pub protected_paths: Vec<String>,
}

impl Default for VcGrantConfig {
    fn default() -> Self {
        Self {
            repos: Vec::new(),
            ro: Vec::new(),
            rw: Vec::new(),
            deny: Vec::new(),
            protected_paths: default_protected_vc_paths(),
        }
    }
}

impl VcGrantConfig {
    fn norm_prefix(raw: &str) -> Result<String, String> {
        normalize_relative_path(raw)
    }

    fn prefix_covers(prefix: &str, candidate: &str) -> bool {
        let Ok(np) = Self::norm_prefix(prefix) else {
            return false;
        };
        let Ok(nc) = Self::norm_prefix(candidate) else {
            return false;
        };
        if np == "." {
            return true;
        }
        nc == np || nc.starts_with(&format!("{np}/"))
    }

    fn is_denied(&self, norm_path: &str) -> bool {
        self.deny
            .iter()
            .any(|d| Self::prefix_covers(d, norm_path))
    }

    fn check_read_path(&self, raw: &str) -> Result<(), String> {
        let norm = Self::norm_prefix(raw)?;
        if self.is_denied(&norm) {
            return Err(format!("vc path `{norm}` is denied by grant"));
        }
        if self
            .ro
            .iter()
            .chain(self.rw.iter())
            .any(|p| Self::prefix_covers(p, &norm))
        {
            Ok(())
        } else {
            Err(format!("vc path `{norm}` is outside read grant"))
        }
    }

    fn check_write_path(&self, raw: &str) -> Result<(), String> {
        let norm = Self::norm_prefix(raw)?;
        if is_protected_vc_path_with(&norm, &self.protected_paths) {
            return Err(format!(
                "protected path `{norm}` cannot be modified via cx.vc"
            ));
        }
        if self.is_denied(&norm) {
            return Err(format!("vc path `{norm}` is denied by grant"));
        }
        if self.rw.iter().any(|p| Self::prefix_covers(p, &norm)) {
            Ok(())
        } else {
            Err(format!("vc path `{norm}` is outside write grant"))
        }
    }

    /// Attenuates `self` down to a narrower `child` grant, rejecting any widening.
    pub fn attenuate(&self, child: &VcGrantConfig) -> Result<VcGrantConfig, String> {
        let repos = if child.repos.is_empty() {
            self.repos.clone()
        } else {
            if !self.repos.is_empty() {
                for r in &child.repos {
                    if !self.repos.contains(r) {
                        return Err(format!(
                            "cannot widen vc grant to repository `{r}`"
                        ));
                    }
                }
            }
            child.repos.clone()
        };

        let mut protected_paths =
            Vec::with_capacity(self.protected_paths.len() + child.protected_paths.len());
        for p in self
            .protected_paths
            .iter()
            .chain(child.protected_paths.iter())
        {
            if !protected_paths.contains(p) {
                protected_paths.push(p.clone());
            }
        }

        let mut rw = Vec::with_capacity(child.rw.len());
        for p in &child.rw {
            let norm = Self::norm_prefix(p)?;
            if is_protected_vc_path_with(&norm, &protected_paths) {
                return Err(format!(
                    "cannot grant write access to protected path `{norm}`"
                ));
            }
            if self.is_denied(&norm) {
                return Err(format!("cannot grant denied path `{norm}`"));
            }
            if !self.rw.iter().any(|parent_p| Self::prefix_covers(parent_p, &norm)) {
                return Err(format!(
                    "cannot widen vc write grant beyond parent rw: `{norm}`"
                ));
            }
            rw.push(norm);
        }

        let mut ro = Vec::with_capacity(child.ro.len());
        for p in &child.ro {
            let norm = Self::norm_prefix(p)?;
            if self.is_denied(&norm) {
                return Err(format!("cannot grant denied path `{norm}`"));
            }
            if !self
                .ro
                .iter()
                .chain(self.rw.iter())
                .any(|parent_p| Self::prefix_covers(parent_p, &norm))
            {
                return Err(format!(
                    "cannot widen vc read grant beyond parent ro/rw: `{norm}`"
                ));
            }
            ro.push(norm);
        }

        let mut deny = Vec::new();
        for d in self.deny.iter().chain(child.deny.iter()) {
            let norm = Self::norm_prefix(d)?;
            if !deny.contains(&norm) {
                deny.push(norm);
            }
        }

        Ok(VcGrantConfig {
            repos,
            ro,
            rw,
            deny,
            protected_paths,
        })
    }

    /// Authorizes a single `cx.vc` method invocation against this host grant before
    /// forwarding it to the brain.
    pub fn authorize(&self, method: &str, args: &JsonValue) -> Result<(), String> {
        if !self.repos.is_empty() {
            let repo = args
                .get("repo")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing or non-string `repo` in vc call".to_string())?;
            if !self.repos.iter().any(|r| r == repo) {
                return Err(format!("vc repository `{repo}` is not in grant repos"));
            }
        }

        let root = args.get("root").and_then(|v| v.as_str()).unwrap_or(".");
        match method {
            "repo" | "at" => Ok(()),
            "subdir" | "read" | "list" | "stat" | "blame" => {
                let p = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| format!("missing `path` in vc.{method}"))?;
                self.check_read_path(p)
            }
            "log" => {
                if let Some(p) = args.get("path").and_then(|v| v.as_str()) {
                    self.check_read_path(p)
                } else {
                    self.check_read_path(root)
                }
            }
            "search" => {
                if let Some(arr) = args.get("paths").and_then(|v| v.as_array())
                    && !arr.is_empty()
                {
                    for item in arr {
                        let p = item
                            .as_str()
                            .ok_or_else(|| "non-string entry in vc.search paths".to_string())?;
                        self.check_read_path(p)?;
                    }
                    Ok(())
                } else {
                    self.check_read_path(root)
                }
            }
            "diff" => self.check_read_path(root),
            "findings" | "status" | "check" => {
                let norm_root = Self::norm_prefix(root)?;
                if norm_root != "." {
                    self.check_read_path(&norm_root)
                } else if self.is_denied(".") {
                    Err("vc root is denied by grant".to_string())
                } else if self.ro.is_empty() && self.rw.is_empty() {
                    Err("vc grant has no readable or writable prefixes".to_string())
                } else {
                    Ok(())
                }
            }
            "commit" => {
                if args.get("writable").and_then(|v| v.as_bool()) == Some(false) {
                    return Err("cannot commit using a read-only vc handle".to_string());
                }
                let edits = args
                    .get("edits")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| "missing `edits` array in vc.commit".to_string())?;
                if edits.is_empty() {
                    return self.check_write_path(root);
                }
                for edit in edits {
                    let p = edit
                        .get("path")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| "missing `path` in vc.commit edit".to_string())?;
                    self.check_write_path(p)?;
                }
                Ok(())
            }
            "submit" => {
                if args.get("writable").and_then(|v| v.as_bool()) == Some(false) {
                    return Err("cannot submit using a read-only vc handle".to_string());
                }
                let norm_root = Self::norm_prefix(root)?;
                if norm_root != "." {
                    self.check_write_path(&norm_root)
                } else if self.is_denied(".") {
                    Err("vc root is denied by grant".to_string())
                } else if self.rw.is_empty() {
                    Err("vc grant has no writable prefixes for submit".to_string())
                } else {
                    Ok(())
                }
            }
            _ => Err(format!("unknown vc method `{method}`")),
        }
    }
}

/// Local filesystem attenuation grant configuration (`grant.fs`: `ro`, `rw`, `deny`).
///
/// Rules are normalized POSIX-style relative paths or globs (`""`/`"."` denote the root):
/// - `deny` always takes precedence over both `ro` and `rw`.
/// - `ro` and `rw` both grant read access; when both `ro` and `rw` are empty, reads and
///   writes are permitted everywhere not matched by `deny` (subject to handle writability).
/// - When either `ro` or `rw` is non-empty, writes are permitted only for paths matched by `rw`
///   and not matched by `deny`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FsGrantConfig {
    #[serde(default)]
    pub ro: Vec<String>,
    #[serde(default)]
    pub rw: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

const MAX_BRACE_EXPANSIONS: usize = 64;

fn is_glob_pattern(s: &str) -> bool {
    s.contains('*') || s.contains('?') || s.contains('[') || s.contains(']') || s.contains('{') || s.contains('}')
}

fn find_top_level_brace(pat: &str) -> Result<Option<(usize, usize, Vec<usize>)>, String> {
    let bytes = pat.as_bytes();
    let mut i = 0;
    let mut in_class = false;
    let mut class_start = 0;
    let mut depth: usize = 0;
    let mut open_idx: Option<usize> = None;
    let mut commas = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if in_class {
            if b == b']' {
                let is_first_after_open = i == class_start + 1
                    || (i == class_start + 2 && matches!(bytes[class_start + 1], b'!' | b'^'));
                if !is_first_after_open {
                    in_class = false;
                }
            }
            i += 1;
            continue;
        }
        match b {
            b'[' => {
                in_class = true;
                class_start = i;
            }
            b'{' => {
                if depth == 0 {
                    open_idx = Some(i);
                }
                depth += 1;
            }
            b',' if depth == 1 => {
                commas.push(i);
            }
            b'}' => {
                if depth == 0 {
                    return Err(format!("unmatched `}}` in fs glob pattern `{pat}`"));
                }
                depth -= 1;
                if depth == 0 {
                    let start = open_idx.expect("open_idx set when depth > 0");
                    return Ok(Some((start, i, commas)));
                }
            }
            _ => {}
        }
        i += 1;
    }

    if depth > 0 {
        return Err(format!("unclosed `{{` in fs glob pattern `{pat}`"));
    }
    Ok(None)
}

fn expand_braces(norm_rule: &str, max_patterns: usize) -> Result<Vec<String>, String> {
    let mut pending = vec![norm_rule.to_string()];
    let mut out = Vec::new();
    while let Some(cur) = pending.pop() {
        let Some((open, close, commas)) = find_top_level_brace(&cur)? else {
            if out.len() >= max_patterns {
                return Err(format!(
                    "fs glob pattern `{norm_rule}` exceeds maximum brace expansion limit ({max_patterns})"
                ));
            }
            out.push(cur);
            continue;
        };
        let prefix = &cur[..open];
        let suffix = &cur[close + 1..];
        let alt_count = commas.len() + 1;
        if out.len() + pending.len() + alt_count > max_patterns {
            return Err(format!(
                "fs glob pattern `{norm_rule}` exceeds maximum brace expansion limit ({max_patterns})"
            ));
        }
        let mut branches = Vec::with_capacity(alt_count);
        let mut prev = open + 1;
        for comma in commas {
            branches.push(&cur[prev..comma]);
            prev = comma + 1;
        }
        branches.push(&cur[prev..close]);
        for branch in branches.into_iter().rev() {
            pending.push(format!("{prefix}{branch}{suffix}"));
        }
    }
    Ok(out)
}

fn split_glob_segments(norm: &str) -> Vec<&str> {
    let mut segs = Vec::new();
    let mut depth: usize = 0;
    let mut start = 0;
    for (idx, ch) in norm.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            '/' if depth == 0 => {
                segs.push(&norm[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start <= norm.len() {
        segs.push(&norm[start..]);
    }
    segs
}

fn literal_segment_prefix(norm_rule: &str) -> Option<String> {
    if norm_rule.is_empty() {
        return Some(String::new());
    }
    let mut lit_segs = Vec::new();
    for seg in split_glob_segments(norm_rule) {
        if is_glob_pattern(seg) {
            break;
        }
        lit_segs.push(seg);
    }
    if lit_segs.is_empty() {
        None
    } else {
        Some(lit_segs.join("/"))
    }
}

fn strip_trailing_glob_all_raw(norm_rule: &str) -> Option<&str> {
    let mut s = norm_rule.strip_suffix("/*").unwrap_or(norm_rule);
    let mut stripped_globstar = false;
    while let Some(prefix) = s.strip_suffix("/**") {
        s = prefix;
        stripped_globstar = true;
    }
    if stripped_globstar && !s.is_empty() {
        Some(s)
    } else {
        None
    }
}

fn strip_trailing_glob_all(norm_rule: &str) -> Option<&str> {
    strip_trailing_glob_all_raw(norm_rule).filter(|p| !is_glob_pattern(p))
}

fn strip_global_ext_suffix(norm_rule: &str) -> Option<(&str, bool)> {
    if let Some(rest) = norm_rule.strip_prefix("**/*")
        && !rest.is_empty()
        && !rest.contains('/')
        && !is_glob_pattern(rest)
    {
        return Some((rest, true));
    }
    if let Some(rest) = norm_rule.strip_prefix('*')
        && !rest.is_empty()
        && !rest.contains('/')
        && !is_glob_pattern(rest)
    {
        return Some((rest, false));
    }
    None
}

fn strip_prefix_ext_glob(norm_rule: &str) -> Option<(&str, &str, bool)> {
    if let Some((prefix, suffix)) = norm_rule.split_once("/**/*")
        && !prefix.is_empty()
        && !is_glob_pattern(prefix)
        && !suffix.is_empty()
        && !suffix.contains('/')
        && !is_glob_pattern(suffix)
    {
        return Some((prefix, suffix, true));
    }
    if let Some((prefix, suffix)) = norm_rule.split_once("/*")
        && !prefix.is_empty()
        && !is_glob_pattern(prefix)
        && !suffix.is_empty()
        && !suffix.contains('/')
        && !is_glob_pattern(suffix)
    {
        return Some((prefix, suffix, false));
    }
    None
}

fn prefix_covers_norm(prefix: &str, candidate: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    candidate == prefix
        || (!candidate.is_empty() && candidate.starts_with(&format!("{prefix}/")))
}

fn compile_fs_rules(rules: &[String]) -> Result<Vec<CompiledFsRule>, String> {
    let mut out = Vec::with_capacity(rules.len());
    for raw in rules {
        let norm = FsGrantConfig::normalize_rule(raw)?;
        let expanded = expand_braces(&norm, MAX_BRACE_EXPANSIONS)?;
        for branch in expanded {
            let branch_norm = FsGrantConfig::normalize_rule(&branch)?;
            out.push(CompiledFsRule::compile(branch_norm)?);
        }
    }
    Ok(out)
}

fn is_single_segment_rule(norm_rule: &str) -> bool {
    !norm_rule.is_empty() && !norm_rule.contains('/') && norm_rule != "**"
}

fn rule_covers(parent: &str, child: &str) -> bool {
    if parent.is_empty() || parent == child {
        return true;
    }
    if child.is_empty() {
        return matches!(parent, "**" | "**/*");
    }
    if !is_glob_pattern(parent) {
        if !is_glob_pattern(child) {
            return prefix_covers_norm(parent, child);
        }
        return literal_segment_prefix(child)
            .is_some_and(|cl| prefix_covers_norm(parent, &cl));
    }

    if matches!(parent, "**" | "**/*") {
        return true;
    }
    if parent == "*" {
        return is_single_segment_rule(child);
    }

    if let Some(parent_prefix) = strip_trailing_glob_all(parent) {
        return child.starts_with(&format!("{parent_prefix}/"));
    }

    if let Some(parent_prefix) = parent.strip_suffix("/*")
        && !parent_prefix.is_empty()
        && !is_glob_pattern(parent_prefix)
        && is_glob_pattern(child)
        && let Some(rest) = child.strip_prefix(&format!("{parent_prefix}/"))
        && is_single_segment_rule(rest)
    {
        return true;
    }

    if let Some((parent_prefix, ext, recursive)) = strip_prefix_ext_glob(parent)
        && let Some(rest) = child.strip_prefix(&format!("{parent_prefix}/"))
        && rest.ends_with(ext)
        && (recursive || is_single_segment_rule(rest))
    {
        return true;
    }

    if let Some((ext, recursive)) = strip_global_ext_suffix(parent)
        && child.ends_with(ext)
        && (recursive || is_single_segment_rule(child))
    {
        return true;
    }

    false
}

fn rule_literal_ancestors_hit_deny(deny: &CompiledFsRule, child_rule: &str) -> bool {
    let prefix_owned;
    let target = if !is_glob_pattern(child_rule) {
        child_rule
    } else if let Some(prefix) = literal_segment_prefix(child_rule) {
        prefix_owned = prefix;
        &prefix_owned
    } else {
        return false;
    };
    if target.is_empty() {
        return deny.matches("");
    }
    let mut cur = String::new();
    for seg in target.split('/') {
        if !cur.is_empty() {
            cur.push('/');
        }
        cur.push_str(seg);
        if deny.matches(&cur) {
            return true;
        }
    }
    false
}

fn rule_hits_deny(compiled_deny: &[CompiledFsRule], child_rule: &str) -> bool {
    compiled_deny.iter().any(|d| {
        rule_covers(d.norm(), child_rule)
            || rule_literal_ancestors_hit_deny(d, child_rule)
            || d.covers_subtree(child_rule)
    })
}

fn has_leading_wildcard(norm_rule: &str) -> bool {
    norm_rule.split('/').next().is_some_and(is_glob_pattern)
}

#[derive(Debug, Clone)]
enum SegmentMatcher {
    GlobStar,
    Literal(String),
    SingleGlob(GlobMatcher),
}

#[derive(Debug, Clone)]
enum CompiledFsRule {
    Literal(String),
    Glob {
        norm: String,
        matcher: GlobMatcher,
        segments: Vec<SegmentMatcher>,
    },
}

impl CompiledFsRule {
    fn compile(norm: String) -> Result<Self, String> {
        if !is_glob_pattern(&norm) {
            return Ok(Self::Literal(norm));
        }
        let matcher = GlobBuilder::new(&norm)
            .literal_separator(true)
            .build()
            .map_err(|e| format!("invalid fs glob pattern `{norm}`: {e}"))?
            .compile_matcher();
        let mut segments = Vec::new();
        for seg in norm.split('/') {
            if seg == "**" {
                segments.push(SegmentMatcher::GlobStar);
            } else if is_glob_pattern(seg) {
                let seg_matcher = GlobBuilder::new(seg)
                    .literal_separator(true)
                    .build()
                    .map_err(|e| format!("invalid fs glob segment `{seg}` in `{norm}`: {e}"))?
                    .compile_matcher();
                segments.push(SegmentMatcher::SingleGlob(seg_matcher));
            } else {
                segments.push(SegmentMatcher::Literal(seg.to_string()));
            }
        }
        Ok(Self::Glob {
            norm,
            matcher,
            segments,
        })
    }

    fn norm(&self) -> &str {
        match self {
            Self::Literal(s) | Self::Glob { norm: s, .. } => s,
        }
    }

    fn matches(&self, norm_path: &str) -> bool {
        match self {
            Self::Literal(p) => prefix_covers_norm(p, norm_path),
            Self::Glob { matcher, .. } => matcher.is_match(norm_path),
        }
    }

    fn covers_subtree(&self, norm_dir: &str) -> bool {
        match self {
            Self::Literal(p) => prefix_covers_norm(p, norm_dir),
            Self::Glob { norm, matcher, .. } => {
                if matcher.is_match(norm_dir) || matches!(norm.as_str(), "**" | "**/*") {
                    return true;
                }
                if let Some(prefix) = strip_trailing_glob_all(norm) {
                    return prefix_covers_norm(prefix, norm_dir);
                }
                if let Some(glob_prefix) = strip_trailing_glob_all_raw(norm)
                    && let Ok(glob) = GlobBuilder::new(glob_prefix).literal_separator(true).build()
                {
                    let prefix_matcher = glob.compile_matcher();
                    if !norm_dir.is_empty() {
                        let mut cur = String::new();
                        for seg in norm_dir.split('/') {
                            if !cur.is_empty() {
                                cur.push('/');
                            }
                            cur.push_str(seg);
                            if prefix_matcher.is_match(&cur) {
                                return true;
                            }
                        }
                    }
                }
                false
            }
        }
    }

    fn can_dir_match(&self, norm_dir: &str) -> bool {
        if norm_dir.is_empty() {
            return true;
        }
        match self {
            Self::Literal(p) => {
                prefix_covers_norm(p, norm_dir)
                    || p.starts_with(&format!("{norm_dir}/"))
            }
            Self::Glob {
                matcher, segments, ..
            } => {
                if matcher.is_match(norm_dir) {
                    return true;
                }
                let dsegs: Vec<&str> = norm_dir.split('/').collect();
                let m = dsegs.len();
                let mut dp = vec![false; m + 1];
                dp[0] = true;
                for rseg in segments {
                    let mut next = vec![false; m + 1];
                    match rseg {
                        SegmentMatcher::GlobStar => {
                            let mut seen = false;
                            for j in 0..=m {
                                if dp[j] {
                                    seen = true;
                                }
                                next[j] = seen;
                            }
                        }
                        SegmentMatcher::Literal(lit) => {
                            for j in 0..m {
                                if dp[j] && dsegs[j] == lit {
                                    next[j + 1] = true;
                                }
                            }
                        }
                        SegmentMatcher::SingleGlob(seg_matcher) => {
                            for j in 0..m {
                                if dp[j] && seg_matcher.is_match(dsegs[j]) {
                                    next[j + 1] = true;
                                }
                            }
                        }
                    }
                    dp = next;
                    if dp[m] {
                        return true;
                    }
                }
                false
            }
        }
    }
}

/// Precompiled matcher for [`FsGrantConfig`], enforcing `deny` > `rw` / `ro` path semantics.
#[derive(Debug, Clone)]
pub struct CompiledFsGrant {
    config: FsGrantConfig,
    ro: Vec<CompiledFsRule>,
    rw: Vec<CompiledFsRule>,
    deny: Vec<CompiledFsRule>,
}

impl CompiledFsGrant {
    /// Returns the underlying normalized [`FsGrantConfig`].
    pub fn config(&self) -> &FsGrantConfig {
        &self.config
    }

    /// Returns `true` when both `ro` and `rw` are empty (deny-only filter).
    pub fn is_unrestricted(&self) -> bool {
        self.ro.is_empty() && self.rw.is_empty()
    }

    /// Returns `true` when `norm_path` or any of its ancestor directories matches a `deny` rule.
    pub fn is_denied(&self, norm_path: &str) -> bool {
        if self.deny.is_empty() {
            return false;
        }
        if norm_path.is_empty() {
            return self.deny.iter().any(|d| d.matches(""));
        }
        let mut cur = String::new();
        for seg in norm_path.split('/') {
            if !cur.is_empty() {
                cur.push('/');
            }
            cur.push_str(seg);
            if self.deny.iter().any(|d| d.matches(&cur)) {
                return true;
            }
        }
        false
    }

    /// Returns `true` when `norm_dir` itself is denied or a `deny` rule covers the entire
    /// `norm_dir` subtree (such as `deny: ["secret/**"]` on `subdir("secret")`).
    pub fn is_subtree_denied(&self, norm_dir: &str) -> bool {
        self.is_denied(norm_dir) || self.deny.iter().any(|d| d.covers_subtree(norm_dir))
    }

    /// Returns `true` if `norm_path` is readable under this grant (`deny` always wins).
    pub fn allows_read(&self, norm_path: &str) -> bool {
        if self.is_denied(norm_path) {
            return false;
        }
        if self.is_unrestricted() {
            return true;
        }
        self.ro
            .iter()
            .chain(self.rw.iter())
            .any(|r| r.matches(norm_path))
    }

    /// Returns `true` if `norm_path` is writable under this grant (`deny` always wins).
    pub fn allows_write(&self, norm_path: &str) -> bool {
        if self.is_denied(norm_path) {
            return false;
        }
        if self.is_unrestricted() {
            return true;
        }
        self.rw.iter().any(|r| r.matches(norm_path))
    }

    /// Returns `true` if `norm_dir` can be traversed or queried as a directory (`subdir`,
    /// `read_dir`, `glob` root).
    pub fn allows_subdir(&self, norm_dir: &str) -> bool {
        if self.is_subtree_denied(norm_dir) {
            return false;
        }
        if self.is_unrestricted() {
            return true;
        }
        self.ro
            .iter()
            .chain(self.rw.iter())
            .any(|r| r.can_dir_match(norm_dir))
    }

    /// Returns `true` if `norm_dir` or any path beneath it may be writable.
    pub fn allows_write_in_subtree(&self, norm_dir: &str) -> bool {
        if self.is_subtree_denied(norm_dir) {
            return false;
        }
        if self.is_unrestricted() {
            return true;
        }
        self.rw.iter().any(|r| r.can_dir_match(norm_dir))
    }

    /// Returns `true` if any `deny` rule may affect paths inside `norm_dir` (including
    /// leading-wildcard denies or glob denies that can match under `norm_dir/...`).
    pub fn has_deny_inside_dir(&self, norm_dir: &str) -> bool {
        if self.is_subtree_denied(norm_dir) {
            return true;
        }
        self.deny
            .iter()
            .any(|d| has_leading_wildcard(d.norm()) || d.can_dir_match(norm_dir))
    }
}

impl FsGrantConfig {
    /// Normalizes a relative `fs` path or glob rule (`""` / `"."` / `"./"` -> `""`),
    /// trimming leading `./` and trailing `/`, collapsing redundant `/` and `.` segments,
    /// and rejecting `..`, leading `/`, `\`, drive prefixes (`C:...`), and NUL bytes.
    pub fn normalize_rule(raw: &str) -> Result<String, String> {
        if raw.contains('\0') {
            return Err("fs path/rule contains NUL byte".to_string());
        }
        if raw.contains('\\') {
            return Err(format!(
                "backslashes are forbidden in fs path/rule: `{raw}`"
            ));
        }
        if raw.starts_with('/') {
            return Err(format!(
                "absolute paths are forbidden in fs path/rule: `{raw}`"
            ));
        }
        let bytes = raw.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err(format!(
                "drive-prefixed paths are forbidden in fs path/rule: `{raw}`"
            ));
        }
        let mut parts: Vec<&str> = Vec::new();
        for seg in raw.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    return Err(format!(
                        "path traversal `..` is forbidden in fs path/rule: `{raw}`"
                    ));
                }
                other => parts.push(other),
            }
        }
        Ok(parts.join("/"))
    }

    /// Validates and compiles this [`FsGrantConfig`] into a [`CompiledFsGrant`].
    pub fn compile(&self) -> Result<CompiledFsGrant, String> {
        let ro_rules = compile_fs_rules(&self.ro)?;
        let rw_rules = compile_fs_rules(&self.rw)?;
        let deny_rules = compile_fs_rules(&self.deny)?;
        let config = FsGrantConfig {
            ro: ro_rules.iter().map(|r| r.norm().to_string()).collect(),
            rw: rw_rules.iter().map(|r| r.norm().to_string()).collect(),
            deny: deny_rules.iter().map(|r| r.norm().to_string()).collect(),
        };
        Ok(CompiledFsGrant {
            config,
            ro: ro_rules,
            rw: rw_rules,
            deny: deny_rules,
        })
    }

    /// Validates all `ro`, `rw`, and `deny` rules in this grant.
    pub fn validate(&self) -> Result<(), String> {
        let _ = self.compile()?;
        Ok(())
    }

    /// Attenuates `self` down to a narrower `child` grant, rejecting any widening.
    ///
    /// - Any `child.rw` rule must be covered by parent `rw` (unless parent has both `ro` and
    ///   `rw` empty, in which case parent permitted all non-denied paths) and must not hit
    ///   `self.deny`.
    /// - Any `child.ro` rule must be covered by parent `ro` or `rw` (unless both parent `ro`
    ///   and `rw` are empty) and must not hit `self.deny`.
    /// - When `child` leaves both `ro` and `rw` empty, parent `ro` and `rw` are inherited so
    ///   adding `deny` rules cannot widen a restricted parent.
    /// - `self.deny` and `child.deny` are always unioned so a child can never drop a deny rule.
    pub fn attenuate(&self, child: &FsGrantConfig) -> Result<FsGrantConfig, String> {
        let parent_compiled = self.compile()?;
        let child_compiled = child.compile()?;

        let parent_unrestricted = parent_compiled.is_unrestricted();

        let (ro, rw) = if child_compiled.ro.is_empty() && child_compiled.rw.is_empty() {
            (
                parent_compiled.config.ro.clone(),
                parent_compiled.config.rw.clone(),
            )
        } else {
            for r in &child_compiled.config.rw {
                if rule_hits_deny(&parent_compiled.deny, r) {
                    return Err(format!("cannot grant denied path in fs.rw: `{r}`"));
                }
                if !parent_unrestricted
                    && !parent_compiled
                        .config
                        .rw
                        .iter()
                        .any(|parent_r| rule_covers(parent_r, r))
                {
                    return Err(format!(
                        "cannot widen fs write grant beyond parent rw: `{r}`"
                    ));
                }
            }

            for r in &child_compiled.config.ro {
                if rule_hits_deny(&parent_compiled.deny, r) {
                    return Err(format!("cannot grant denied path in fs.ro: `{r}`"));
                }
                if !parent_unrestricted
                    && !parent_compiled
                        .config
                        .ro
                        .iter()
                        .chain(parent_compiled.config.rw.iter())
                        .any(|parent_r| rule_covers(parent_r, r))
                {
                    return Err(format!(
                        "cannot widen fs read grant beyond parent ro/rw: `{r}`"
                    ));
                }
            }

            (child_compiled.config.ro, child_compiled.config.rw)
        };

        let mut deny = Vec::with_capacity(
            parent_compiled.config.deny.len() + child_compiled.config.deny.len(),
        );
        for d in parent_compiled
            .config
            .deny
            .into_iter()
            .chain(child_compiled.config.deny)
        {
            if !deny.contains(&d) {
                deny.push(d);
            }
        }

        Ok(FsGrantConfig { ro, rw, deny })
    }
}

/// Grant configuration parsed from `start` / `restore` frames (Appendix A.3 / A.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantConfig {
    #[serde(default)]
    pub profile: Option<CapProfile>,
    #[serde(default, alias = "fs_ro")]
    pub repo_dir: Option<PathBuf>,
    #[serde(default, alias = "fs_rw")]
    pub work_dir: Option<PathBuf>,
    #[serde(default)]
    pub work_overlay: Option<OverlayGrantConfig>,
    #[serde(default)]
    pub allow_exec: bool,
    #[serde(default = "default_true")]
    pub allow_agents: bool,
    #[serde(default = "default_true")]
    pub allow_judge: bool,
    #[serde(default = "default_true")]
    pub allow_transcript: bool,
    #[serde(default = "default_true")]
    pub allow_clock: bool,
    #[serde(default = "default_true")]
    pub allow_rand: bool,
    #[serde(default = "default_true")]
    pub allow_vc: bool,
    #[serde(default)]
    pub vc: Option<VcGrantConfig>,
    #[serde(default)]
    pub fs: Option<FsGrantConfig>,
}

impl Default for GrantConfig {
    fn default() -> Self {
        Self {
            profile: None,
            repo_dir: None,
            work_dir: None,
            work_overlay: None,
            allow_exec: false,
            allow_agents: true,
            allow_judge: true,
            allow_transcript: true,
            allow_clock: true,
            allow_rand: true,
            allow_vc: true,
            vc: None,
            fs: None,
        }
    }
}

impl GrantConfig {
    /// Computes the effective [`CapProfile`] combining the explicit/default profile with
    /// `repo_dir` auto-enabling and boolean `allow_*` flags.
    pub fn effective_profile(&self) -> CapProfile {
        let mut p = self.profile.unwrap_or_default();
        if self.repo_dir.is_some() {
            p = p.with(CapProfile::REPO);
        }
        if !self.allow_vc {
            p = p.without(CapProfile::VC | CapProfile::VC_WRITE);
        }
        if !self.allow_agents {
            p = p.without(CapProfile::AGENTS);
        }
        if !self.allow_judge {
            p = p.without(CapProfile::JUDGE);
        }
        if !self.allow_transcript {
            p = p.without(CapProfile::TRANSCRIPT);
        }
        if !self.allow_clock {
            p = p.without(CapProfile::CLOCK);
        }
        if !self.allow_rand {
            p = p.without(CapProfile::RAND);
        }
        p
    }

    /// Attenuates `self` down to a narrower `child` grant, rejecting capability widening.
    pub fn attenuate(&self, child: &GrantConfig) -> Result<GrantConfig, String> {
        let parent_eff = self.effective_profile();
        let child_eff = child.effective_profile();
        if (child_eff.bits() & !parent_eff.bits()) != 0 {
            return Err(format!(
                "cannot widen capability profile `{parent_eff}` to `{child_eff}`"
            ));
        }

        if child.allow_exec && !self.allow_exec {
            return Err("cannot widen allow_exec from false to true".to_string());
        }
        if child.repo_dir.is_some() && self.repo_dir.as_ref() != child.repo_dir.as_ref() {
            return Err("cannot widen or redirect repo_dir grant".to_string());
        }
        if child.work_dir.is_some() && self.work_dir.as_ref() != child.work_dir.as_ref() {
            return Err("cannot widen or redirect work_dir grant".to_string());
        }

        let work_overlay = match (&self.work_overlay, &child.work_overlay) {
            (None, None) => None,
            (None, Some(_)) => {
                return Err("cannot widen or enable work_overlay when parent grant has none".to_string());
            }
            (Some(p_ov), None) => Some(p_ov.clone()),
            (Some(p_ov), Some(c_ov)) => {
                if c_ov.max_bytes > p_ov.max_bytes {
                    return Err("cannot widen work_overlay max_bytes".to_string());
                }
                if c_ov.max_entries > p_ov.max_entries {
                    return Err("cannot widen work_overlay max_entries".to_string());
                }
                if p_ov.verify_base_hash && !c_ov.verify_base_hash {
                    return Err("cannot disable work_overlay verify_base_hash".to_string());
                }
                if c_ov.base_dir.is_some() && p_ov.base_dir != c_ov.base_dir {
                    return Err("cannot redirect work_overlay base_dir".to_string());
                }
                if !p_ov.allow_vcs_metadata && c_ov.allow_vcs_metadata {
                    return Err("cannot widen work_overlay allow_vcs_metadata".to_string());
                }
                Some(OverlayGrantConfig {
                    base_dir: c_ov.base_dir.clone().or_else(|| p_ov.base_dir.clone()),
                    max_bytes: p_ov.max_bytes.min(c_ov.max_bytes),
                    max_entries: p_ov.max_entries.min(c_ov.max_entries),
                    verify_base_hash: p_ov.verify_base_hash || c_ov.verify_base_hash,
                    allow_vcs_metadata: p_ov.allow_vcs_metadata && c_ov.allow_vcs_metadata,
                })
            }
        };

        let fs = match (&self.fs, &child.fs) {
            (Some(p), Some(c)) => Some(p.attenuate(c)?),
            (Some(p), None) => Some(p.clone()),
            (None, Some(c)) => Some(FsGrantConfig::default().attenuate(c)?),
            (None, None) => None,
        };

        let vc = match (&self.vc, &child.vc) {
            (Some(p), Some(c)) => Some(p.attenuate(c)?),
            (Some(p), None) => Some(p.clone()),
            (None, Some(c)) => {
                let default_parent = VcGrantConfig {
                    repos: Vec::new(),
                    ro: if parent_eff.has(CapProfile::VC) {
                        vec![".".to_string()]
                    } else {
                        Vec::new()
                    },
                    rw: if parent_eff.allows_vc_write() {
                        vec![".".to_string()]
                    } else {
                        Vec::new()
                    },
                    deny: Vec::new(),
                    protected_paths: default_protected_vc_paths(),
                };
                Some(default_parent.attenuate(c)?)
            }
            (None, None) => None,
        };

        Ok(GrantConfig {
            profile: Some(child_eff),
            repo_dir: child.repo_dir.clone(),
            work_dir: child.work_dir.clone(),
            work_overlay,
            allow_exec: child.allow_exec && self.allow_exec,
            allow_agents: child.allow_agents && self.allow_agents,
            allow_judge: child.allow_judge && self.allow_judge,
            allow_transcript: child.allow_transcript && self.allow_transcript,
            allow_clock: child.allow_clock && self.allow_clock,
            allow_rand: child.allow_rand && self.allow_rand,
            allow_vc: child.allow_vc && self.allow_vc,
            vc,
            fs,
        })
    }
}

/// Resource limits parsed from `start` / `restore` frames with defaults matching `VmLimits`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostLimits {
    #[serde(alias = "fuel_limit")]
    pub max_fuel: u64,
    #[serde(alias = "mem_bytes")]
    pub max_memory_bytes: u64,
    pub max_recursion_depth: usize,
    pub max_output_bytes: usize,
    pub default_max_host_calls: u64,
    pub max_host_calls_per_cap: BTreeMap<String, u64>,
    #[serde(alias = "timeout_ms")]
    pub max_time_ms: Option<u64>,
}

impl Default for HostLimits {
    fn default() -> Self {
        Self {
            max_fuel: 100_000_000,
            max_memory_bytes: 64 * 1024 * 1024,
            max_recursion_depth: 512,
            max_output_bytes: 4 * 1024 * 1024,
            default_max_host_calls: 10_000,
            max_host_calls_per_cap: BTreeMap::new(),
            max_time_ms: None,
        }
    }
}

fn default_error_severity() -> String {
    "error".to_string()
}

/// Byte-offset and 1-based line/column span for a structured diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticSpan {
    pub start: usize,
    pub end: usize,
    pub start_line: u32,
    pub start_col: u32,
    pub end_line: u32,
    pub end_col: u32,
}

/// Structured check diagnostic emitted in `checked.errors`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckDiagnostic {
    #[serde(default = "default_error_severity")]
    pub severity: String,
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub span: Option<DiagnosticSpan>,
    #[serde(default)]
    pub line: u32,
    #[serde(default)]
    pub col: u32,
    pub snippet: String,
    #[serde(default)]
    pub help: Option<String>,
    #[serde(default)]
    pub suggestion: Option<String>,
}

/// Request payload for `op: "check"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckReq {
    #[serde(default)]
    pub id: Option<JsonValue>,
    pub source: String,
    #[serde(default = "default_true")]
    pub require_entrypoint: bool,
    #[serde(default)]
    pub profile: Option<CapProfile>,
}

/// Request payload for `op: "start"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StartReq {
    pub session_id: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub bytecode_hash: Option<String>,
    #[serde(default)]
    pub bytecode_in_payload: bool,
    #[serde(default)]
    pub grant: GrantConfig,
    #[serde(default)]
    pub limits: HostLimits,
    #[serde(default = "default_clock_seed")]
    pub clock_seed: u64,
    #[serde(default = "default_rand_seed")]
    pub rand_seed: u64,
    #[serde(default = "default_true")]
    pub require_entrypoint: bool,
    #[serde(default)]
    pub record_replay_log: Option<bool>,
    #[serde(default)]
    pub replay_log: Option<JsonValue>,
}

/// Request payload for `op: "resume"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResumeReq {
    pub session_id: String,
    pub reply: ResumeReplyMsg,
}

/// Reply sub-object carried in `resume` requests.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResumeReplyMsg {
    pub ok: bool,
    #[serde(default)]
    pub value: Option<JsonValue>,
    #[serde(default)]
    pub error: Option<JsonValue>,
}

/// Request payload for `op: "snapshot"` and `op: "stop"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionIdReq {
    pub session_id: String,
}

/// Request payload for `op: "restore"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RestoreReq {
    pub session_id: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub bytecode_hash: Option<String>,
    #[serde(default)]
    pub bytecode_len: Option<usize>,
    #[serde(default)]
    pub grant: GrantConfig,
    #[serde(default)]
    pub limits: HostLimits,
    #[serde(default = "default_clock_seed")]
    pub clock_seed: u64,
    #[serde(default = "default_rand_seed")]
    pub rand_seed: u64,
    #[serde(default)]
    pub clock_ms: Option<u64>,
    #[serde(default)]
    pub rng_state: Option<JsonValue>,
    #[serde(default)]
    pub replay_log: Option<JsonValue>,
    #[serde(default = "default_true")]
    pub require_entrypoint: bool,
    #[serde(default = "default_true")]
    pub allow_migrate: bool,
    #[serde(default)]
    pub work_overlay: Option<OverlayManifest>,
    #[serde(default)]
    pub record_replay_log: Option<bool>,
}

/// Request payload for `op: "overlay_commit"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayCommitReq {
    pub manifest: OverlayManifest,
    pub target_dir: PathBuf,
    #[serde(default)]
    pub allow_vcs_metadata: bool,
}

/// Reply payload for `op: "module_reply"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleReplyMsg {
    pub name: String,
    #[serde(default)]
    pub found: Option<bool>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub blake3_hash: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::{CompiledFsRule, expand_braces, rule_covers, strip_trailing_glob_all};

    #[test]
    fn fs_glob_internal_helpers_work_uniformly() {
        assert_eq!(strip_trailing_glob_all("dir/**/*"), Some("dir"));
        assert_eq!(strip_trailing_glob_all("dir/**"), Some("dir"));
        assert_eq!(strip_trailing_glob_all("dir/**/**"), Some("dir"));
        assert_eq!(strip_trailing_glob_all("dir/**/**/*"), Some("dir"));
        assert_eq!(strip_trailing_glob_all("a/b/**/*"), Some("a/b"));
        assert_eq!(strip_trailing_glob_all("dir/*"), None);
        assert_eq!(strip_trailing_glob_all("**/*"), None);
        assert_eq!(strip_trailing_glob_all("**"), None);
        assert_eq!(strip_trailing_glob_all("*/**/*"), None);

        assert_eq!(expand_braces("{a/b,c}", 64).unwrap(), vec!["a/b", "c"]);
        assert_eq!(
            expand_braces("src/{a/b,c}/*.rs", 64).unwrap(),
            vec!["src/a/b/*.rs", "src/c/*.rs"]
        );

        let dir_globstar = CompiledFsRule::compile("dir/**".to_string()).unwrap();
        assert!(!dir_globstar.matches("dir"));
        assert!(dir_globstar.matches("dir/a"));
        assert!(dir_globstar.matches("dir/a/b"));
        assert!(dir_globstar.can_dir_match("dir"));
        assert!(dir_globstar.covers_subtree("dir"));

        let leading_globstar = CompiledFsRule::compile("**/a".to_string()).unwrap();
        assert!(leading_globstar.matches("a"));
        assert!(leading_globstar.matches("x/y/a"));
        assert!(leading_globstar.can_dir_match("x/y"));

        let mid_globstar = CompiledFsRule::compile("a/**/b".to_string()).unwrap();
        assert!(mid_globstar.matches("a/b"));
        assert!(mid_globstar.matches("a/x/y/b"));
        assert!(mid_globstar.can_dir_match("a/x"));

        let seg_globstar = CompiledFsRule::compile("src/a**b".to_string()).unwrap();
        assert!(seg_globstar.matches("src/axxb"));
        assert!(!seg_globstar.matches("src/a/x/b"));

        assert!(rule_covers("dir/**/*", "dir/sub/a.rs"));
        assert!(rule_covers("dir/**/*", "dir/sub"));
        assert!(!rule_covers("dir/**/*", "dir"));
        assert!(!rule_covers("dir/**", "dir"));
        assert!(rule_covers("dir/**", "dir/sub"));
        assert!(rule_covers("*", "foo.txt"));
        assert!(rule_covers("*", "*.rs"));
        assert!(!rule_covers("*", "src/foo.txt"));
        assert!(!rule_covers("*", "**"));
        assert!(!rule_covers("*", "**/*"));
        assert!(rule_covers("**", "src/a/b.rs"));
        assert!(rule_covers("**/*", "src/a/b.rs"));
        assert!(rule_covers("src/**/*.rs", "src/main.rs"));
        assert!(rule_covers("src/*.rs", "src/main.rs"));
        assert!(!rule_covers("src/*.rs", "src/sub/main.rs"));
        assert!(!rule_covers("dir/*", "dir/sub"));
    }
}
