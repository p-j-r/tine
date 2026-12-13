use crate::collections::BTreeMap;
use crate::cx::{
    BlameLine, ChangeStatus, CheckRun, Diagnostic, LogEntry, SearchHit, SubmitStatus, VcMetadata,
};
use crate::diff;
use crate::error::{Result, TineError};
use crate::hash;
use crate::json::Value;
use crate::path;
use crate::regex::Regex;
use globset::{Glob, GlobMatcher};
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Default protected paths for local and Git-backed `cx.vc` mounts.
pub fn default_local_vc_protected_paths() -> Vec<String> {
    vec![
        ".git".to_string(),
        ".wot".to_string(),
        ".eh".to_string(),
        "OWNERS".to_string(),
        "protected_paths".to_string(),
    ]
}

/// Backing source for a locally mounted `cx.vc` repository on [`super::SimHost`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VcMountSource {
    /// Serve a plain working directory read-only beneath an in-memory CoW commit overlay.
    PlainDir(PathBuf),
    /// Serve a real Git repository lazily via read-only `git -C` subprocesses beneath an
    /// in-memory CoW commit overlay.
    Git(PathBuf),
}

/// Configuration for mounting a local or Git-backed repository into `cx.vc` on [`super::SimHost`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VcMountConfig {
    pub name: String,
    pub source: VcMountSource,
    pub read_only: bool,
    pub protected_paths: Vec<String>,
    pub deny_paths: Vec<String>,
}

impl VcMountConfig {
    /// Mount a plain directory `<dir>` under repository name `<name>`.
    pub fn plain_dir(name: impl Into<String>, dir: impl Into<PathBuf>) -> Self {
        Self {
            name: name.into(),
            source: VcMountSource::PlainDir(dir.into()),
            read_only: false,
            protected_paths: default_local_vc_protected_paths(),
            deny_paths: Vec::new(),
        }
    }

    /// Mount a real Git repository `<dir>` under repository name `<name>`.
    pub fn git(name: impl Into<String>, dir: impl Into<PathBuf>) -> Self {
        Self {
            name: name.into(),
            source: VcMountSource::Git(dir.into()),
            read_only: false,
            protected_paths: default_local_vc_protected_paths(),
            deny_paths: Vec::new(),
        }
    }

    /// Restrict this mount to read-only access (rejecting `commit` and `submit`).
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Override the list of paths protected against modification via `cx.vc.commit`.
    pub fn with_protected_paths(mut self, protected_paths: Vec<String>) -> Self {
        self.protected_paths = protected_paths;
        self
    }

    /// Configure denied path prefixes or globs (blocked on both read and write operations).
    pub fn with_deny_paths(mut self, deny_paths: Vec<String>) -> Self {
        self.deny_paths = deny_paths;
        self
    }

    /// Parse a CLI `--vc` specification of the form `<name>=<dir>` or `<name>=git:<dir>`.
    pub fn parse_cli_spec(spec: &str) -> Result<Self> {
        let (name, target) = spec.split_once('=').ok_or_else(|| {
            TineError::InvalidInput(format!(
                "invalid --vc spec `{spec}`; expected <name>=<dir> or <name>=git:<dir>"
            ))
        })?;
        validate_repo_name(name)?;
        if let Some(git_dir) = target.strip_prefix("git:") {
            if git_dir.is_empty() {
                return Err(TineError::InvalidInput(format!(
                    "invalid --vc spec `{spec}`; missing directory after `git:`"
                )));
            }
            Ok(Self::git(name, PathBuf::from(git_dir)))
        } else {
            if target.is_empty() {
                return Err(TineError::InvalidInput(format!(
                    "invalid --vc spec `{spec}`; missing directory after `=`"
                )));
            }
            Ok(Self::plain_dir(name, PathBuf::from(target)))
        }
    }
}

fn validate_repo_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(TineError::InvalidInput(format!(
            "invalid vc repository name `{name}`"
        )));
    }
    Ok(())
}

pub(crate) fn vc_under_root(root: &str, rel_path: &str) -> bool {
    root == "." || rel_path == root || rel_path.starts_with(&format!("{root}/"))
}

pub(crate) fn vc_confine_path(root: &str, rel_path: &str) -> Result<String> {
    let norm_root = path::normalize(root)?;
    let norm_path = path::normalize(rel_path)?;
    if !vc_under_root(&norm_root, &norm_path) {
        return Err(TineError::PermissionDenied(format!(
            "path '{norm_path}' escapes narrowed directory '{norm_root}'"
        )));
    }
    Ok(norm_path)
}

pub(crate) fn vc_path_denied(deny_paths: &[String], norm_path: &str) -> bool {
    for pat in deny_paths {
        let clean = pat.trim_end_matches('/');
        if norm_path == clean
            || norm_path.starts_with(&format!("{clean}/"))
            || path::glob_match(pat, norm_path).unwrap_or(false)
        {
            return true;
        }
    }
    false
}

fn has_path_segment(norm_path: &str, target: &str) -> bool {
    norm_path != "." && norm_path.split('/').any(|seg| seg == target)
}

fn is_git_internal_path(norm_path: &str) -> bool {
    has_path_segment(norm_path, ".git")
}

fn is_skipped_walk_path(norm_path: &str) -> bool {
    has_path_segment(norm_path, ".git") || has_path_segment(norm_path, ".wot")
}

#[derive(Clone)]
enum SearchFilter {
    Prefix(String),
    Glob(GlobMatcher),
}

impl SearchFilter {
    fn compile(raw_norm: String) -> Result<Self> {
        if raw_norm.contains('*')
            || raw_norm.contains('?')
            || raw_norm.contains('[')
            || raw_norm.contains('{')
        {
            let matcher = Glob::new(&raw_norm)
                .map_err(|e| TineError::InvalidInput(format!("invalid search glob `{raw_norm}`: {e}")))?
                .compile_matcher();
            Ok(Self::Glob(matcher))
        } else {
            Ok(Self::Prefix(raw_norm))
        }
    }

    fn matches(&self, candidate: &str) -> bool {
        match self {
            Self::Prefix(prefix) => vc_under_root(prefix, candidate),
            Self::Glob(matcher) => matcher.is_match(candidate),
        }
    }
}

fn parse_search_filters(root: &str, paths_arg: &Value, deny_paths: &[String]) -> Result<Option<Vec<SearchFilter>>> {
    match paths_arg {
        Value::Null => Ok(None),
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                let raw = v
                    .as_str()
                    .ok_or_else(|| TineError::InvalidInput("expected string path".into()))?;
                let norm = vc_confine_path(root, raw)?;
                if is_git_internal_path(&norm) || vc_path_denied(deny_paths, &norm) {
                    return Err(TineError::from_wot_code(
                        "acl_denied",
                        format!("access denied to `{norm}`"),
                    ));
                }
                out.push(SearchFilter::compile(norm)?);
            }
            Ok(Some(out))
        }
        _ => Err(TineError::InvalidInput(
            "paths must be array or null".into(),
        )),
    }
}

fn encode_bytes_array(bytes: &[u8]) -> Value {
    Value::Array(bytes.iter().map(|b| Value::Int(*b as i64)).collect())
}

fn encode_vc_read_value(bytes: &[u8]) -> Value {
    let oid = format!("blake3:{}", hash::blake3(bytes));
    let mut obj = BTreeMap::new();
    obj.insert("object_id".to_string(), Value::String(oid));
    obj.insert("bytes".to_string(), encode_bytes_array(bytes));
    Value::Object(obj)
}

fn decode_edit_content(val: &Value) -> Result<Option<Vec<u8>>> {
    if val.is_null() {
        return Ok(None);
    }
    let arr = val
        .as_array()
        .ok_or_else(|| TineError::InvalidInput("edit content must be bytes or null".into()))?;
    let mut bytes = Vec::with_capacity(arr.len());
    for v in arr {
        let b = v
            .as_u64()
            .and_then(|u| u8::try_from(u).ok())
            .ok_or_else(|| TineError::InvalidInput("invalid byte in edit".into()))?;
        bytes.push(b);
    }
    Ok(Some(bytes))
}

#[cfg(unix)]
fn is_executable_metadata(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    (meta.permissions().mode() & 0o111) != 0
}

#[cfg(not(unix))]
fn is_executable_metadata(_meta: &fs::Metadata) -> bool {
    false
}

/// Stream-scan a file or blob for `re` line-by-line, aborting early (and returning empty hits)
/// as soon as any NUL byte or invalid UTF-8 sequence is encountered.
fn stream_search_reader<R: Read>(path: &str, reader: R, re: &Regex) -> Result<Vec<SearchHit>> {
    let mut br = BufReader::new(reader);
    let mut line_buf: Vec<u8> = Vec::new();
    let mut line_no: u32 = 1;
    let mut hits = Vec::new();

    loop {
        let chunk = br.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        if chunk.contains(&0) {
            return Ok(Vec::new());
        }
        let mut start = 0usize;
        for (idx, &b) in chunk.iter().enumerate() {
            if b == b'\n' {
                line_buf.extend_from_slice(&chunk[start..idx]);
                if line_buf.last() == Some(&b'\r') {
                    line_buf.pop();
                }
                let Ok(line) = std::str::from_utf8(&line_buf) else {
                    return Ok(Vec::new());
                };
                if re.is_match(line) {
                    hits.push(SearchHit {
                        path: path.to_string(),
                        line_no,
                        text: line.to_string(),
                    });
                }
                line_buf.clear();
                line_no = line_no.saturating_add(1);
                start = idx + 1;
            }
        }
        if start < chunk.len() {
            line_buf.extend_from_slice(&chunk[start..]);
        }
        let consumed = chunk.len();
        br.consume(consumed);
    }

    if !line_buf.is_empty() {
        if line_buf.contains(&0) {
            return Ok(Vec::new());
        }
        if line_buf.last() == Some(&b'\r') {
            line_buf.pop();
        }
        let Ok(line) = std::str::from_utf8(&line_buf) else {
            return Ok(Vec::new());
        };
        if re.is_match(line) {
            hits.push(SearchHit {
                path: path.to_string(),
                line_no,
                text: line.to_string(),
            });
        }
    }

    Ok(hits)
}

#[derive(Debug, Clone)]
enum OverlayEdit {
    Write { bytes: Vec<u8>, executable: bool },
    Delete,
}

#[derive(Debug, Clone)]
enum BaseTarget {
    PlainDisk,
    GitCommit(String),
}

#[derive(Debug, Clone)]
enum ResolvedTarget {
    Base(BaseTarget),
    Overlay {
        rev_id: String,
        base: BaseTarget,
        entries: BTreeMap<String, OverlayEdit>,
    },
}

#[derive(Debug, Clone)]
struct OverlayRevision {
    rev_id: String,
    base: BaseTarget,
    entries: BTreeMap<String, OverlayEdit>,
    seq: u64,
}

#[derive(Debug, Clone)]
struct OverlayLogRecord {
    entry: LogEntry,
    changed_paths: Vec<String>,
}

struct PlainDirVc {
    base_canon: PathBuf,
}

impl PlainDirVc {
    fn open(dir: &Path) -> Result<Self> {
        if !dir.exists() {
            return Err(TineError::NotFound(format!(
                "vc directory does not exist: {}",
                dir.display()
            )));
        }
        if !dir.is_dir() {
            return Err(TineError::InvalidInput(format!(
                "vc path is not a directory: {}",
                dir.display()
            )));
        }
        let base_canon = fs::canonicalize(dir)?;
        if !base_canon.is_dir() {
            return Err(TineError::InvalidInput(format!(
                "vc path is not a directory: {}",
                dir.display()
            )));
        }
        Ok(Self { base_canon })
    }

    fn resolve_existing_confined(&self, norm_path: &str) -> Result<PathBuf> {
        let mut cur = self.base_canon.clone();
        if norm_path != "." {
            for seg in norm_path.split('/') {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            let canon = fs::canonicalize(&cur).map_err(|_| {
                                TineError::PermissionDenied(format!(
                                    "dangling symlink `{norm_path}` escapes vc root"
                                ))
                            })?;
                            if !canon.starts_with(&self.base_canon) {
                                return Err(TineError::PermissionDenied(format!(
                                    "symlink `{norm_path}` escapes vc root"
                                )));
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Err(TineError::from_wot_code(
                            "not_found",
                            format!("path not found: {norm_path}"),
                        ));
                    }
                    Err(e) => return Err(TineError::from(e)),
                }
            }
        }
        let canon = fs::canonicalize(&cur).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                TineError::from_wot_code("not_found", format!("path not found: {norm_path}"))
            } else {
                TineError::from(e)
            }
        })?;
        if !canon.starts_with(&self.base_canon) {
            return Err(TineError::PermissionDenied(format!(
                "path `{norm_path}` escapes vc root"
            )));
        }
        Ok(canon)
    }

    fn read_bytes(&self, norm_path: &str) -> Result<Vec<u8>> {
        if norm_path == "." {
            return Err(TineError::from_wot_code(
                "not_found",
                "cannot read directory `.` as file",
            ));
        }
        let canon = self.resolve_existing_confined(norm_path)?;
        let meta = fs::metadata(&canon)?;
        if !meta.is_file() {
            return Err(TineError::from_wot_code(
                "not_found",
                format!("file not found: {norm_path}"),
            ));
        }
        Ok(fs::read(canon)?)
    }

    fn stat(&self, norm_path: &str) -> Result<VcMetadata> {
        let canon = self.resolve_existing_confined(norm_path)?;
        let meta = fs::metadata(&canon)?;
        if meta.is_file() {
            Ok(VcMetadata {
                kind: "file".to_string(),
                size: meta.len(),
                executable: is_executable_metadata(&meta),
            })
        } else if meta.is_dir() {
            Ok(VcMetadata {
                kind: "dir".to_string(),
                size: 0,
                executable: false,
            })
        } else {
            Err(TineError::from_wot_code(
                "not_found",
                format!("path not found: {norm_path}"),
            ))
        }
    }

    fn list(&self, norm_dir: &str, deny_paths: &[String]) -> Result<BTreeMap<String, (String, u64)>> {
        let canon = self.resolve_existing_confined(norm_dir)?;
        let meta = fs::metadata(&canon)?;
        if !meta.is_dir() {
            return Err(TineError::from_wot_code(
                "not_found",
                format!("directory not found: {norm_dir}"),
            ));
        }
        let mut out = BTreeMap::new();
        for entry in fs::read_dir(&canon)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == ".git" || name == ".wot" {
                continue;
            }
            let rel = if norm_dir == "." {
                name.clone()
            } else {
                format!("{norm_dir}/{name}")
            };
            if vc_path_denied(deny_paths, &rel) {
                continue;
            }
            let entry_path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                let Ok(target_canon) = fs::canonicalize(&entry_path) else {
                    continue;
                };
                if !target_canon.starts_with(&self.base_canon) {
                    continue;
                }
            }
            let Ok(target_meta) = fs::metadata(&entry_path) else {
                continue;
            };
            if target_meta.is_dir() {
                out.insert(name, ("dir".to_string(), 0));
            } else if target_meta.is_file() {
                out.insert(name, ("file".to_string(), target_meta.len()));
            }
        }
        Ok(out)
    }

    fn collect_files_under(
        &self,
        root: &str,
        deny_paths: &[String],
        out: &mut Vec<String>,
    ) -> Result<()> {
        let start_canon = match self.resolve_existing_confined(root) {
            Ok(p) => p,
            Err(TineError::NotFound(_)) => return Ok(()),
            Err(e) => return Err(e),
        };
        let meta = fs::metadata(&start_canon)?;
        if meta.is_file() {
            if !is_skipped_walk_path(root) && !vc_path_denied(deny_paths, root) {
                out.push(root.to_string());
            }
            return Ok(());
        }
        if meta.is_dir() {
            let prefix = if root == "." {
                String::new()
            } else {
                format!("{root}/")
            };
            self.walk_dir(&start_canon, &prefix, deny_paths, out)?;
        }
        Ok(())
    }

    fn walk_dir(
        &self,
        dir_canon: &Path,
        prefix: &str,
        deny_paths: &[String],
        out: &mut Vec<String>,
    ) -> Result<()> {
        let mut children: Vec<_> = fs::read_dir(dir_canon)?.collect::<std::io::Result<Vec<_>>>()?;
        children.sort_by_key(|e| e.file_name());
        for entry in children {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == ".git" || name == ".wot" {
                continue;
            }
            let rel = format!("{prefix}{name}");
            if vc_path_denied(deny_paths, &rel) {
                continue;
            }
            let p = entry.path();
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                // Skip directory symlinks to prevent symlink loops and reject escaping symlinks.
                let Ok(target_canon) = fs::canonicalize(&p) else {
                    continue;
                };
                if !target_canon.starts_with(&self.base_canon) {
                    continue;
                }
                let Ok(target_meta) = fs::metadata(&target_canon) else {
                    continue;
                };
                if target_meta.is_file() {
                    out.push(rel);
                }
                continue;
            }
            if ft.is_dir() {
                let child_canon = fs::canonicalize(&p)?;
                if child_canon.starts_with(&self.base_canon) {
                    self.walk_dir(&child_canon, &format!("{rel}/"), deny_paths, out)?;
                }
            } else if ft.is_file() {
                out.push(rel);
            }
        }
        Ok(())
    }

    fn search(
        &self,
        root: &str,
        re: &Regex,
        filters: Option<&[SearchFilter]>,
        deny_paths: &[String],
        skip_paths: &BTreeSet<String>,
    ) -> Result<Vec<SearchHit>> {
        let mut files = Vec::new();
        self.collect_files_under(root, deny_paths, &mut files)?;
        files.sort();
        let mut hits = Vec::new();
        for fpath in files {
            if skip_paths.contains(&fpath) {
                continue;
            }
            if let Some(fs_list) = filters
                && !fs_list.iter().any(|f| f.matches(&fpath))
            {
                continue;
            }
            let canon = match self.resolve_existing_confined(&fpath) {
                Ok(c) => c,
                Err(_) => continue,
            };
            let file = fs::File::open(canon)?;
            hits.extend(stream_search_reader(&fpath, file, re)?);
        }
        Ok(hits)
    }

    fn blame(&self, norm_path: &str) -> Result<Vec<BlameLine>> {
        let bytes = self.read_bytes(norm_path)?;
        let text = String::from_utf8(bytes).map_err(|_| {
            TineError::InvalidInput(format!("cannot blame non-UTF-8 file `{norm_path}`"))
        })?;
        Ok(text
            .lines()
            .enumerate()
            .map(|(i, _)| BlameLine {
                line_no: (i + 1) as u32,
                main_seq: 1,
                rev: "main@1".to_string(),
                by: "local".to_string(),
            })
            .collect())
    }
}

struct GitVcBackend {
    repo_root: PathBuf,
    first_parent_shas: Vec<String>,
    sha_to_seq: BTreeMap<String, u64>,
}

impl GitVcBackend {
    fn open(dir: &Path) -> Result<Self> {
        if !dir.exists() {
            return Err(TineError::NotFound(format!(
                "git repository path does not exist: {}",
                dir.display()
            )));
        }
        if !dir.is_dir() {
            return Err(TineError::InvalidInput(format!(
                "git repository path is not a directory: {}",
                dir.display()
            )));
        }
        let canon = fs::canonicalize(dir)?;
        let check = Self::run_git_raw(&canon, &["rev-parse", "--git-dir"])?;
        if !check.status.success() {
            let stderr = String::from_utf8_lossy(&check.stderr).trim().to_string();
            return Err(TineError::InvalidInput(format!(
                "not a valid git repository `{}`: {stderr}",
                dir.display()
            )));
        }

        let inside_wt = Self::run_git_raw(&canon, &["rev-parse", "--is-inside-work-tree"])?;
        let repo_root = if inside_wt.status.success()
            && String::from_utf8_lossy(&inside_wt.stdout).trim() == "true"
        {
            let toplevel = Self::run_git_raw(&canon, &["rev-parse", "--show-toplevel"])?;
            if toplevel.status.success() {
                let raw_top = String::from_utf8_lossy(&toplevel.stdout).trim().to_string();
                fs::canonicalize(raw_top).unwrap_or(canon)
            } else {
                canon
            }
        } else {
            canon
        };

        let mut first_parent_shas = Vec::new();
        let mut sha_to_seq = BTreeMap::new();
        let rev_list =
            Self::run_git_raw(&repo_root, &["rev-list", "--first-parent", "--reverse", "HEAD"])?;
        if rev_list.status.success() {
            let out = String::from_utf8_lossy(&rev_list.stdout);
            for (idx, line) in out.lines().enumerate() {
                let sha = line.trim();
                if !sha.is_empty() {
                    let seq = (idx + 1) as u64;
                    first_parent_shas.push(sha.to_string());
                    sha_to_seq.insert(sha.to_string(), seq);
                }
            }
        }

        Ok(Self {
            repo_root,
            first_parent_shas,
            sha_to_seq,
        })
    }

    fn run_git_raw(repo_root: &Path, args: &[&str]) -> Result<std::process::Output> {
        Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("LC_ALL", "C")
            .args(args)
            .output()
            .map_err(|e| TineError::Unavailable(format!("failed to invoke git: {e}")))
    }

    fn run_git(&self, args: &[&str]) -> Result<std::process::Output> {
        Self::run_git_raw(&self.repo_root, args)
    }

    fn head_sha(&self) -> Option<&str> {
        self.first_parent_shas.last().map(String::as_str)
    }

    fn resolve_commit(&self, selector: &str) -> Result<String> {
        if selector == "main@tip" {
            return self.first_parent_shas.last().cloned().ok_or_else(|| {
                TineError::from_wot_code(
                    "not_found",
                    "revision `main@tip` not found (repository has no commits)",
                )
            });
        }
        if let Some(rest) = selector.strip_prefix("main@") {
            let n = rest.parse::<usize>().ok().filter(|&v| v >= 1).ok_or_else(|| {
                TineError::from_wot_code("not_found", format!("revision `{selector}` not found"))
            })?;
            return self
                .first_parent_shas
                .get(n - 1)
                .cloned()
                .ok_or_else(|| {
                    TineError::from_wot_code("not_found", format!("revision `{selector}` not found"))
                });
        }
        if let Some(raw_sha) = selector.strip_prefix("rev:") {
            if raw_sha.len() < 4
                || raw_sha.len() > 64
                || !raw_sha.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(TineError::from_wot_code(
                    "not_found",
                    format!("revision `{selector}` not found"),
                ));
            }
            let obj = format!("{raw_sha}^{{commit}}");
            let out = self.run_git(&["rev-parse", "--verify", &obj])?;
            if out.status.success() {
                let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !sha.is_empty() {
                    return Ok(sha);
                }
            }
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("ambiguous") {
                return Err(TineError::from_wot_code(
                    "ambiguous_prefix",
                    format!("ambiguous revision prefix `{selector}`"),
                ));
            }
            return Err(TineError::from_wot_code(
                "not_found",
                format!("revision `{selector}` not found"),
            ));
        }
        Err(TineError::from_wot_code(
            "not_found",
            format!("revision `{selector}` not found"),
        ))
    }

    fn read_bytes(&self, sha: &str, norm_path: &str) -> Result<Vec<u8>> {
        if norm_path == "." {
            return Err(TineError::from_wot_code(
                "not_found",
                "cannot read directory `.` as file",
            ));
        }
        let spec = format!("{sha}:{norm_path}");
        let out = self.run_git(&["cat-file", "blob", &spec])?;
        if !out.status.success() {
            return Err(TineError::from_wot_code(
                "not_found",
                format!("file not found: {norm_path}"),
            ));
        }
        Ok(out.stdout)
    }

    fn parse_ls_tree_record(record: &[u8]) -> Option<(String, String, String, u64, String)> {
        // Format: "<mode> <type> <object> <size>\t<path>"
        let tab_pos = record.iter().position(|&b| b == b'\t')?;
        let meta_str = std::str::from_utf8(&record[..tab_pos]).ok()?;
        let path_str = String::from_utf8_lossy(&record[tab_pos + 1..]).into_owned();
        let mut parts = meta_str.split_whitespace();
        let mode = parts.next()?.to_string();
        let kind = parts.next()?.to_string();
        let object = parts.next()?.to_string();
        let size_tok = parts.next()?;
        let size = if size_tok == "-" {
            0
        } else {
            size_tok.parse::<u64>().unwrap_or(0)
        };
        Some((mode, kind, object, size, path_str))
    }

    fn stat(&self, sha: &str, norm_path: &str) -> Result<VcMetadata> {
        if norm_path == "." {
            return Ok(VcMetadata {
                kind: "dir".to_string(),
                size: 0,
                executable: false,
            });
        }
        let out = self.run_git(&["ls-tree", "-l", "-z", sha, "--", norm_path])?;
        if !out.status.success() {
            return Err(TineError::from_wot_code(
                "not_found",
                format!("path not found: {norm_path}"),
            ));
        }
        for rec in out.stdout.split(|&b| b == 0).filter(|r| !r.is_empty()) {
            if let Some((mode, kind, _obj, size, rec_path)) = Self::parse_ls_tree_record(rec)
                && rec_path == norm_path
            {
                return match kind.as_str() {
                    "tree" => Ok(VcMetadata {
                        kind: "dir".to_string(),
                        size: 0,
                        executable: false,
                    }),
                    "blob" => Ok(VcMetadata {
                        kind: "file".to_string(),
                        size,
                        executable: mode == "100755",
                    }),
                    _ => Err(TineError::from_wot_code(
                        "not_found",
                        format!("unsupported git object kind `{kind}` at `{norm_path}`"),
                    )),
                };
            }
        }
        Err(TineError::from_wot_code(
            "not_found",
            format!("path not found: {norm_path}"),
        ))
    }

    fn list(
        &self,
        sha: &str,
        norm_dir: &str,
        deny_paths: &[String],
    ) -> Result<BTreeMap<String, (String, u64)>> {
        let out = if norm_dir == "." {
            self.run_git(&["ls-tree", "-l", "-z", sha])?
        } else {
            let prefix_arg = format!("{norm_dir}/");
            self.run_git(&["ls-tree", "-l", "-z", sha, "--", &prefix_arg])?
        };
        if !out.status.success() {
            return Err(TineError::from_wot_code(
                "not_found",
                format!("directory not found: {norm_dir}"),
            ));
        }
        let prefix = if norm_dir == "." {
            String::new()
        } else {
            format!("{norm_dir}/")
        };
        let mut entries = BTreeMap::new();
        let mut saw_any = false;
        for rec in out.stdout.split(|&b| b == 0).filter(|r| !r.is_empty()) {
            let Some((_mode, kind, _obj, size, rec_path)) = Self::parse_ls_tree_record(rec) else {
                continue;
            };
            saw_any = true;
            if is_skipped_walk_path(&rec_path) || vc_path_denied(deny_paths, &rec_path) {
                continue;
            }
            let Some(name) = rec_path.strip_prefix(&prefix) else {
                continue;
            };
            if name.is_empty() || name.contains('/') {
                continue;
            }
            match kind.as_str() {
                "tree" => {
                    entries.insert(name.to_string(), ("dir".to_string(), 0));
                }
                "blob" => {
                    entries.insert(name.to_string(), ("file".to_string(), size));
                }
                _ => {}
            }
        }
        if norm_dir != "." && !saw_any {
            return Err(TineError::from_wot_code(
                "not_found",
                format!("directory not found: {norm_dir}"),
            ));
        }
        Ok(entries)
    }

    fn diff_changed_paths(&self, sha_a: &str, sha_b: &str, root: &str) -> Result<Vec<String>> {
        if sha_a == sha_b {
            return Ok(Vec::new());
        }
        let out = if root == "." {
            self.run_git(&["diff-tree", "--no-renames", "-r", "-z", "--name-only", sha_a, sha_b])?
        } else {
            self.run_git(&[
                "diff-tree",
                "--no-renames",
                "-r",
                "-z",
                "--name-only",
                sha_a,
                sha_b,
                "--",
                root,
            ])?
        };
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(TineError::Host(format!("git diff-tree failed: {stderr}")));
        }
        let mut paths = Vec::new();
        for rec in out.stdout.split(|&b| b == 0).filter(|r| !r.is_empty()) {
            let p = String::from_utf8_lossy(rec).into_owned();
            if vc_under_root(root, &p) {
                paths.push(p);
            }
        }
        Ok(paths)
    }

    fn search(
        &self,
        sha: &str,
        root: &str,
        re: &Regex,
        filters: Option<&[SearchFilter]>,
        deny_paths: &[String],
        skip_paths: &BTreeSet<String>,
    ) -> Result<Vec<SearchHit>> {
        // List tree entries lazily by name (`ls-tree -r -z --name-only`), then stream blobs.
        let list_out = if root == "." {
            self.run_git(&["ls-tree", "-r", "-z", "--name-only", sha])?
        } else {
            self.run_git(&["ls-tree", "-r", "-z", "--name-only", sha, "--", root])?
        };
        if !list_out.status.success() {
            return Ok(Vec::new());
        }

        let mut candidate_paths: Vec<String> = Vec::new();
        for rec in list_out.stdout.split(|&b| b == 0).filter(|r| !r.is_empty()) {
            let rec_path = String::from_utf8_lossy(rec).into_owned();
            if !vc_under_root(root, &rec_path)
                || is_skipped_walk_path(&rec_path)
                || vc_path_denied(deny_paths, &rec_path)
                || skip_paths.contains(&rec_path)
            {
                continue;
            }
            if let Some(fs_list) = filters
                && !fs_list.iter().any(|f| f.matches(&rec_path))
            {
                continue;
            }
            candidate_paths.push(rec_path);
        }
        candidate_paths.sort();
        if candidate_paths.is_empty() {
            return Ok(Vec::new());
        }

        let mut direct_paths = Vec::new();
        let mut batch_paths = Vec::new();
        for p in candidate_paths {
            if p.contains('\n') || p.contains('\r') {
                direct_paths.push(p);
            } else {
                batch_paths.push(p);
            }
        }

        let mut hits = Vec::new();
        if !batch_paths.is_empty() {
            let mut child = Command::new("git")
                .arg("-C")
                .arg(&self.repo_root)
                .env("GIT_TERMINAL_PROMPT", "0")
                .env("LC_ALL", "C")
                .args(["cat-file", "--batch"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| TineError::Unavailable(format!("failed to invoke git: {e}")))?;

            let mut stdin = child
                .stdin
                .take()
                .ok_or_else(|| TineError::Host("failed to capture git stdin".into()))?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| TineError::Host("failed to capture git stdout".into()))?;

            let batch_ref = &batch_paths;
            let batch_res: Result<Vec<SearchHit>> = std::thread::scope(|scope| {
                let writer = scope.spawn(move || -> std::io::Result<()> {
                    for p in batch_ref {
                        writeln!(stdin, "{sha}:{p}")?;
                    }
                    stdin.flush()?;
                    drop(stdin);
                    Ok(())
                });

                let mut reader = BufReader::new(stdout);
                let mut local_hits = Vec::new();
                for p in batch_ref {
                    let mut hdr = String::new();
                    let read_n = reader.read_line(&mut hdr)?;
                    if read_n == 0 {
                        break;
                    }
                    let trimmed = hdr.trim_end_matches(['\r', '\n']);
                    if trimmed.ends_with(" missing") {
                        continue;
                    }
                    let mut parts = trimmed.split_whitespace();
                    let _oid = parts.next();
                    let kind = parts.next().unwrap_or("");
                    let size: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                    if kind == "blob" {
                        let mut limited = (&mut reader).take(size);
                        local_hits.extend(stream_search_reader(p, &mut limited, re)?);
                        // Drain any unread bytes if binary NUL abort triggered early.
                        if limited.limit() > 0 {
                            std::io::copy(&mut limited, &mut std::io::sink())?;
                        }
                    } else if size > 0 {
                        let mut limited = (&mut reader).take(size);
                        std::io::copy(&mut limited, &mut std::io::sink())?;
                    }
                    let mut nl = [0u8; 1];
                    let _ = reader.read_exact(&mut nl);
                }

                let _ = writer.join();
                Ok(local_hits)
            });
            let status = child.wait()?;
            if !status.success() {
                return Err(TineError::Host("git cat-file --batch failed".into()));
            }
            hits.extend(batch_res?);
        }

        for p in direct_paths {
            let spec = format!("{sha}:{p}");
            let out = self.run_git(&["cat-file", "blob", &spec])?;
            if out.status.success() {
                hits.extend(stream_search_reader(&p, out.stdout.as_slice(), re)?);
            }
        }

        Ok(hits)
    }

    fn log(&self, target_sha: &str, scope_path: Option<&str>, limit: usize) -> Result<Vec<LogEntry>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit_str = limit.to_string();
        let mut args = vec![
            "log",
            "--first-parent",
            "-z",
            "--format=%H%x1f%an%x1f%at%x1f%s",
            "-n",
            &limit_str,
            target_sha,
        ];
        if let Some(p) = scope_path
            && p != "."
        {
            args.push("--");
            args.push(p);
        }
        let out = self.run_git(&args)?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(TineError::Host(format!("git log failed: {stderr}")));
        }
        let mut entries = Vec::new();
        for rec in out.stdout.split(|&b| b == 0).filter(|r| !r.is_empty()) {
            let s = String::from_utf8_lossy(rec);
            let mut fields = s.splitn(4, '\x1f');
            let Some(sha) = fields.next() else { continue };
            let by = fields.next().unwrap_or("unknown").to_string();
            let at_secs = fields
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let desc = fields.next().unwrap_or("").to_string();
            let seq = self.sha_to_seq.get(sha).copied().unwrap_or(0);
            entries.push(LogEntry {
                seq,
                rev: format!("rev:{sha}"),
                by,
                desc,
                ts: at_secs.saturating_mul(1000),
            });
        }
        Ok(entries)
    }

    fn resolve_ancestry_main_seq(&self, commit_sha: &str, target_sha: &str) -> u64 {
        if let Some(&seq) = self.sha_to_seq.get(commit_sha) {
            return seq;
        }
        let range = format!("{commit_sha}..{target_sha}");
        if let Ok(out) = self.run_git(&[
            "log",
            "--first-parent",
            "--reverse",
            "--ancestry-path",
            "-n",
            "1",
            "--format=%H",
            &range,
        ]) && out.status.success()
        {
            let msha = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if let Some(&seq) = self.sha_to_seq.get(&msha) {
                return seq;
            }
        }
        0
    }

    fn blame(&self, sha: &str, norm_path: &str) -> Result<Vec<BlameLine>> {
        let out = self.run_git(&["blame", "--porcelain", sha, "--", norm_path])?;
        if !out.status.success() {
            return Err(TineError::from_wot_code(
                "not_found",
                format!("file not found for blame: {norm_path}"),
            ));
        }

        let mut lines = Vec::new();
        let mut author_by_sha: BTreeMap<String, String> = BTreeMap::new();
        let mut seq_cache: BTreeMap<String, u64> = BTreeMap::new();
        let mut cur_sha: Option<String> = None;
        let mut cur_line_no: u32 = 0;

        for raw_line in out.stdout.split(|&b| b == b'\n') {
            if raw_line.is_empty() && cur_sha.is_none() {
                continue;
            }
            if raw_line.starts_with(b"\t") {
                if let Some(csha) = cur_sha.take() {
                    let by = author_by_sha
                        .get(&csha)
                        .cloned()
                        .unwrap_or_else(|| "unknown".to_string());
                    let main_seq = if let Some(&cached) = seq_cache.get(&csha) {
                        cached
                    } else {
                        let resolved = self.resolve_ancestry_main_seq(&csha, sha);
                        seq_cache.insert(csha.clone(), resolved);
                        resolved
                    };
                    lines.push(BlameLine {
                        line_no: cur_line_no,
                        main_seq,
                        rev: format!("rev:{csha}"),
                        by,
                    });
                }
                continue;
            }

            let line_str = String::from_utf8_lossy(raw_line);
            if cur_sha.is_none() {
                let mut parts = line_str.split_whitespace();
                if let (Some(csha), Some(_orig), Some(final_lno)) =
                    (parts.next(), parts.next(), parts.next())
                    && csha.len() >= 40
                    && csha.bytes().all(|b| b.is_ascii_hexdigit())
                    && let Ok(lno) = final_lno.parse::<u32>()
                {
                    cur_sha = Some(csha.to_string());
                    cur_line_no = lno;
                }
            } else if let Some(author) = line_str.strip_prefix("author ")
                && let Some(ref csha) = cur_sha
            {
                author_by_sha.insert(csha.clone(), author.to_string());
            }
        }

        Ok(lines)
    }
}

enum LocalVcBackend {
    Plain(PlainDirVc),
    Git(GitVcBackend),
}

impl LocalVcBackend {
    fn base_main_len(&self) -> u64 {
        match self {
            Self::Plain(_) => 1,
            Self::Git(g) => g.first_parent_shas.len() as u64,
        }
    }

    fn resolve_base_target(&self, rev: &str) -> Result<BaseTarget> {
        match self {
            Self::Plain(_) => {
                if rev == "main@tip" || rev == "main@1" {
                    Ok(BaseTarget::PlainDisk)
                } else {
                    Err(TineError::from_wot_code(
                        "not_found",
                        format!("revision `{rev}` not found"),
                    ))
                }
            }
            Self::Git(g) => Ok(BaseTarget::GitCommit(g.resolve_commit(rev)?)),
        }
    }

    fn read_bytes(&self, target: &BaseTarget, norm_path: &str) -> Result<Vec<u8>> {
        match (self, target) {
            (Self::Plain(p), BaseTarget::PlainDisk) => p.read_bytes(norm_path),
            (Self::Git(g), BaseTarget::GitCommit(sha)) => g.read_bytes(sha, norm_path),
            _ => unreachable!("mismatched VC backend target"),
        }
    }

    fn stat(&self, target: &BaseTarget, norm_path: &str) -> Result<VcMetadata> {
        match (self, target) {
            (Self::Plain(p), BaseTarget::PlainDisk) => p.stat(norm_path),
            (Self::Git(g), BaseTarget::GitCommit(sha)) => g.stat(sha, norm_path),
            _ => unreachable!("mismatched VC backend target"),
        }
    }

    fn list(
        &self,
        target: &BaseTarget,
        norm_dir: &str,
        deny_paths: &[String],
    ) -> Result<BTreeMap<String, (String, u64)>> {
        match (self, target) {
            (Self::Plain(p), BaseTarget::PlainDisk) => p.list(norm_dir, deny_paths),
            (Self::Git(g), BaseTarget::GitCommit(sha)) => g.list(sha, norm_dir, deny_paths),
            _ => unreachable!("mismatched VC backend target"),
        }
    }

    fn search(
        &self,
        target: &BaseTarget,
        root: &str,
        re: &Regex,
        filters: Option<&[SearchFilter]>,
        deny_paths: &[String],
        skip_paths: &BTreeSet<String>,
    ) -> Result<Vec<SearchHit>> {
        match (self, target) {
            (Self::Plain(p), BaseTarget::PlainDisk) => {
                p.search(root, re, filters, deny_paths, skip_paths)
            }
            (Self::Git(g), BaseTarget::GitCommit(sha)) => {
                g.search(sha, root, re, filters, deny_paths, skip_paths)
            }
            _ => unreachable!("mismatched VC backend target"),
        }
    }

    fn blame(&self, target: &BaseTarget, norm_path: &str) -> Result<Vec<BlameLine>> {
        match (self, target) {
            (Self::Plain(p), BaseTarget::PlainDisk) => p.blame(norm_path),
            (Self::Git(g), BaseTarget::GitCommit(sha)) => g.blame(sha, norm_path),
            _ => unreachable!("mismatched VC backend target"),
        }
    }
}

/// Mounted local or Git-backed repository served through `cx.vc`.
pub(crate) struct MountedVcRepo {
    config: VcMountConfig,
    backend: LocalVcBackend,
    next_rev_num: u64,
    next_change_num: u64,
    overlay_revs: BTreeMap<String, OverlayRevision>,
    overlay_log: Vec<OverlayLogRecord>,
    statuses: BTreeMap<String, ChangeStatus>,
    findings: BTreeMap<String, Vec<Diagnostic>>,
    checks: BTreeMap<String, CheckRun>,
    submits: BTreeMap<String, SubmitStatus>,
    landed_main_revs: Vec<String>,
    base_clock_ms: u64,
}

impl MountedVcRepo {
    pub(crate) fn open(config: VcMountConfig, base_clock_ms: u64) -> Result<Self> {
        validate_repo_name(&config.name)?;
        let backend = match &config.source {
            VcMountSource::PlainDir(dir) => LocalVcBackend::Plain(PlainDirVc::open(dir)?),
            VcMountSource::Git(dir) => LocalVcBackend::Git(GitVcBackend::open(dir)?),
        };
        Ok(Self {
            config,
            backend,
            next_rev_num: 1,
            next_change_num: 1,
            overlay_revs: BTreeMap::new(),
            overlay_log: Vec::new(),
            statuses: BTreeMap::new(),
            findings: BTreeMap::new(),
            checks: BTreeMap::new(),
            submits: BTreeMap::new(),
            landed_main_revs: Vec::new(),
            base_clock_ms,
        })
    }

    fn resolve_target(&self, rev: &str) -> Result<ResolvedTarget> {
        if rev == "main@tip"
            && let Some(landed_rev_id) = self.landed_main_revs.last()
            && let Some(ov) = self.overlay_revs.get(landed_rev_id)
        {
            return Ok(ResolvedTarget::Overlay {
                rev_id: ov.rev_id.clone(),
                base: ov.base.clone(),
                entries: ov.entries.clone(),
            });
        }
        if let Some(rest) = rev.strip_prefix("main@")
            && let Ok(n) = rest.parse::<u64>()
        {
            let base_len = self.backend.base_main_len();
            if n > base_len {
                let idx = (n - base_len - 1) as usize;
                if let Some(landed_rev_id) = self.landed_main_revs.get(idx)
                    && let Some(ov) = self.overlay_revs.get(landed_rev_id)
                {
                    return Ok(ResolvedTarget::Overlay {
                        rev_id: ov.rev_id.clone(),
                        base: ov.base.clone(),
                        entries: ov.entries.clone(),
                    });
                }
                return Err(TineError::from_wot_code(
                    "not_found",
                    format!("revision `{rev}` not found"),
                ));
            }
        }
        if let Some(ov) = self.overlay_revs.get(rev) {
            return Ok(ResolvedTarget::Overlay {
                rev_id: ov.rev_id.clone(),
                base: ov.base.clone(),
                entries: ov.entries.clone(),
            });
        }
        if let Some(st) = self.statuses.get(rev)
            && let Some(ov) = self.overlay_revs.get(&st.rev_id)
        {
            return Ok(ResolvedTarget::Overlay {
                rev_id: ov.rev_id.clone(),
                base: ov.base.clone(),
                entries: ov.entries.clone(),
            });
        }
        Ok(ResolvedTarget::Base(self.backend.resolve_base_target(rev)?))
    }

    fn canonical_rev_label(&self, req_rev: &str, target: &ResolvedTarget) -> String {
        match target {
            ResolvedTarget::Overlay { rev_id, .. } => rev_id.clone(),
            ResolvedTarget::Base(BaseTarget::GitCommit(sha)) => format!("rev:{sha}"),
            ResolvedTarget::Base(BaseTarget::PlainDisk) => {
                if req_rev == "main@tip" {
                    "main@1".to_string()
                } else {
                    req_rev.to_string()
                }
            }
        }
    }

    fn check_path_acl(&self, norm_path: &str) -> Result<()> {
        if is_git_internal_path(norm_path) || vc_path_denied(&self.config.deny_paths, norm_path) {
            return Err(TineError::from_wot_code(
                "acl_denied",
                format!("access denied to `{norm_path}`"),
            ));
        }
        Ok(())
    }

    fn read_target_bytes_opt(&self, target: &ResolvedTarget, norm_path: &str) -> Result<Option<Vec<u8>>> {
        match target {
            ResolvedTarget::Base(base) => match self.backend.read_bytes(base, norm_path) {
                Ok(b) => Ok(Some(b)),
                Err(TineError::NotFound(_)) => Ok(None),
                Err(e) => Err(e),
            },
            ResolvedTarget::Overlay { base, entries, .. } => {
                if let Some(edit) = entries.get(norm_path) {
                    match edit {
                        OverlayEdit::Write { bytes, .. } => Ok(Some(bytes.clone())),
                        OverlayEdit::Delete => Ok(None),
                    }
                } else {
                    match self.backend.read_bytes(base, norm_path) {
                        Ok(b) => Ok(Some(b)),
                        Err(TineError::NotFound(_)) => Ok(None),
                        Err(e) => Err(e),
                    }
                }
            }
        }
    }

    fn stat_target(&self, target: &ResolvedTarget, norm_path: &str) -> Result<VcMetadata> {
        match target {
            ResolvedTarget::Base(base) => self.backend.stat(base, norm_path),
            ResolvedTarget::Overlay { base, entries, .. } => {
                if norm_path == "." {
                    return Ok(VcMetadata {
                        kind: "dir".to_string(),
                        size: 0,
                        executable: false,
                    });
                }
                if let Some(edit) = entries.get(norm_path) {
                    return match edit {
                        OverlayEdit::Write { bytes, executable } => Ok(VcMetadata {
                            kind: "file".to_string(),
                            size: bytes.len() as u64,
                            executable: *executable,
                        }),
                        OverlayEdit::Delete => Err(TineError::from_wot_code(
                            "not_found",
                            format!("path not found: {norm_path}"),
                        )),
                    };
                }
                let prefix = format!("{norm_path}/");
                if entries
                    .iter()
                    .any(|(k, v)| k.starts_with(&prefix) && matches!(v, OverlayEdit::Write { .. }))
                {
                    return Ok(VcMetadata {
                        kind: "dir".to_string(),
                        size: 0,
                        executable: false,
                    });
                }
                let meta = self.backend.stat(base, norm_path)?;
                if meta.kind == "dir" {
                    // Verify the directory was not completely emptied by overlay deletions.
                    let listed = self.list_target(target, norm_path)?;
                    if listed.is_empty()
                        && entries
                            .keys()
                            .any(|k| k.starts_with(&prefix))
                    {
                        return Err(TineError::from_wot_code(
                            "not_found",
                            format!("path not found: {norm_path}"),
                        ));
                    }
                }
                Ok(meta)
            }
        }
    }

    fn list_target(
        &self,
        target: &ResolvedTarget,
        norm_dir: &str,
    ) -> Result<BTreeMap<String, (String, u64)>> {
        match target {
            ResolvedTarget::Base(base) => {
                self.backend.list(base, norm_dir, &self.config.deny_paths)
            }
            ResolvedTarget::Overlay { base, entries, .. } => {
                let (mut merged, base_was_empty_dir) =
                    match self.backend.list(base, norm_dir, &self.config.deny_paths) {
                        Ok(m) => {
                            let empty = m.is_empty();
                            (m, empty)
                        }
                        Err(TineError::NotFound(_)) => (BTreeMap::new(), false),
                        Err(e) => return Err(e),
                    };
                let prefix = if norm_dir == "." {
                    String::new()
                } else {
                    format!("{norm_dir}/")
                };
                let mut deleted_subdirs = BTreeSet::new();
                for (path_key, edit) in entries {
                    if is_skipped_walk_path(path_key)
                        || vc_path_denied(&self.config.deny_paths, path_key)
                    {
                        continue;
                    }
                    let Some(rest) = path_key.strip_prefix(&prefix) else {
                        continue;
                    };
                    if let Some((dir_name, _)) = rest.split_once('/') {
                        match edit {
                            OverlayEdit::Write { .. } => {
                                merged
                                    .entry(dir_name.to_string())
                                    .or_insert_with(|| ("dir".to_string(), 0));
                            }
                            OverlayEdit::Delete => {
                                deleted_subdirs.insert(dir_name.to_string());
                            }
                        }
                    } else {
                        match edit {
                            OverlayEdit::Write { bytes, .. } => {
                                merged.insert(
                                    rest.to_string(),
                                    ("file".to_string(), bytes.len() as u64),
                                );
                            }
                            OverlayEdit::Delete => {
                                merged.remove(rest);
                            }
                        }
                    }
                }
                for sub in deleted_subdirs {
                    let sub_path = if norm_dir == "." {
                        sub.clone()
                    } else {
                        format!("{norm_dir}/{sub}")
                    };
                    let sub_entries = self.list_target(target, &sub_path);
                    if matches!(sub_entries, Err(TineError::NotFound(_)))
                        || matches!(sub_entries, Ok(ref m) if m.is_empty())
                    {
                        merged.remove(&sub);
                    }
                }
                if norm_dir != "." && merged.is_empty() && !base_was_empty_dir {
                    return Err(TineError::from_wot_code(
                        "not_found",
                        format!("directory not found: {norm_dir}"),
                    ));
                }
                Ok(merged)
            }
        }
    }

    fn search_target(
        &self,
        target: &ResolvedTarget,
        root: &str,
        re: &Regex,
        filters: Option<&[SearchFilter]>,
    ) -> Result<Vec<SearchHit>> {
        match target {
            ResolvedTarget::Base(base) => self.backend.search(
                base,
                root,
                re,
                filters,
                &self.config.deny_paths,
                &BTreeSet::new(),
            ),
            ResolvedTarget::Overlay { base, entries, .. } => {
                let skip_paths: BTreeSet<String> = entries.keys().cloned().collect();
                let mut hits = self.backend.search(
                    base,
                    root,
                    re,
                    filters,
                    &self.config.deny_paths,
                    &skip_paths,
                )?;
                for (fpath, edit) in entries {
                    let OverlayEdit::Write { bytes, .. } = edit else {
                        continue;
                    };
                    if !vc_under_root(root, fpath)
                        || is_skipped_walk_path(fpath)
                        || vc_path_denied(&self.config.deny_paths, fpath)
                    {
                        continue;
                    }
                    if let Some(fs_list) = filters
                        && !fs_list.iter().any(|f| f.matches(fpath))
                    {
                        continue;
                    }
                    hits.extend(stream_search_reader(fpath, bytes.as_slice(), re)?);
                }
                hits.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.line_no.cmp(&b.line_no)));
                Ok(hits)
            }
        }
    }

    fn diff_targets(
        &self,
        target_a: &ResolvedTarget,
        target_b: &ResolvedTarget,
        root: &str,
    ) -> Result<String> {
        let base_a = match target_a {
            ResolvedTarget::Base(b) => b,
            ResolvedTarget::Overlay { base, .. } => base,
        };
        let base_b = match target_b {
            ResolvedTarget::Base(b) => b,
            ResolvedTarget::Overlay { base, .. } => base,
        };

        let mut candidates: BTreeSet<String> = BTreeSet::new();
        if let (BaseTarget::GitCommit(sha_a), BaseTarget::GitCommit(sha_b)) = (base_a, base_b)
            && let LocalVcBackend::Git(g) = &self.backend
        {
            for p in g.diff_changed_paths(sha_a, sha_b, root)? {
                candidates.insert(p);
            }
        }
        if let ResolvedTarget::Overlay { entries, .. } = target_a {
            for k in entries.keys() {
                if vc_under_root(root, k) {
                    candidates.insert(k.clone());
                }
            }
        }
        if let ResolvedTarget::Overlay { entries, .. } = target_b {
            for k in entries.keys() {
                if vc_under_root(root, k) {
                    candidates.insert(k.clone());
                }
            }
        }

        let mut out = String::new();
        for p in candidates {
            if is_skipped_walk_path(&p) || vc_path_denied(&self.config.deny_paths, &p) {
                continue;
            }
            let bytes_a = self.read_target_bytes_opt(target_a, &p)?;
            let bytes_b = self.read_target_bytes_opt(target_b, &p)?;
            if bytes_a != bytes_b {
                out.push_str(&diff::unified_diff_bytes(
                    bytes_a.as_deref(),
                    bytes_b.as_deref(),
                    &p,
                ));
            }
        }
        Ok(out)
    }

    fn log_target(
        &self,
        req_rev: &str,
        target: &ResolvedTarget,
        scope_path: &str,
        limit: usize,
    ) -> Result<Vec<LogEntry>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let include_overlay = match target {
            ResolvedTarget::Overlay { .. } => true,
            ResolvedTarget::Base(BaseTarget::PlainDisk) => req_rev == "main@tip",
            ResolvedTarget::Base(BaseTarget::GitCommit(sha)) => {
                req_rev == "main@tip"
                    || matches!(&self.backend, LocalVcBackend::Git(g) if g.head_sha() == Some(sha.as_str()))
            }
        };

        let mut out = Vec::new();
        if include_overlay {
            for rec in &self.overlay_log {
                if out.len() >= limit {
                    break;
                }
                let matches_scope = if scope_path == "." {
                    rec.changed_paths.is_empty()
                        || rec
                            .changed_paths
                            .iter()
                            .any(|p| !is_skipped_walk_path(p) && !vc_path_denied(&self.config.deny_paths, p))
                } else {
                    rec.changed_paths.iter().any(|p| {
                        vc_under_root(scope_path, p)
                            && !is_skipped_walk_path(p)
                            && !vc_path_denied(&self.config.deny_paths, p)
                    })
                };
                if matches_scope {
                    out.push(rec.entry.clone());
                }
            }
        }

        if out.len() >= limit {
            return Ok(out);
        }
        let remaining = limit - out.len();

        let base_target = match target {
            ResolvedTarget::Base(b) => b,
            ResolvedTarget::Overlay { base, .. } => base,
        };
        match (&self.backend, base_target) {
            (LocalVcBackend::Plain(p), BaseTarget::PlainDisk) => {
                let mut found_on_disk = false;
                if scope_path == "." {
                    let mut files = Vec::new();
                    p.collect_files_under(".", &self.config.deny_paths, &mut files)?;
                    found_on_disk = !files.is_empty() || p.resolve_existing_confined(".").is_ok();
                } else if p.resolve_existing_confined(scope_path).is_ok()
                    && !is_skipped_walk_path(scope_path)
                    && !vc_path_denied(&self.config.deny_paths, scope_path)
                {
                    found_on_disk = true;
                }
                if found_on_disk && remaining > 0 {
                    out.push(LogEntry {
                        seq: 1,
                        rev: "main@1".to_string(),
                        by: "local".to_string(),
                        desc: "local directory snapshot".to_string(),
                        ts: self.base_clock_ms,
                    });
                }
            }
            (LocalVcBackend::Git(g), BaseTarget::GitCommit(sha)) => {
                let scope_opt = if scope_path == "." {
                    None
                } else {
                    Some(scope_path)
                };
                out.extend(g.log(sha, scope_opt, remaining)?);
            }
            _ => unreachable!("mismatched VC backend target"),
        }

        Ok(out)
    }

    fn blame_target(&self, target: &ResolvedTarget, norm_path: &str) -> Result<Vec<BlameLine>> {
        match target {
            ResolvedTarget::Base(base) => self.backend.blame(base, norm_path),
            ResolvedTarget::Overlay {
                rev_id,
                base,
                entries,
            } => {
                let Some(edit) = entries.get(norm_path) else {
                    return self.backend.blame(base, norm_path);
                };
                let OverlayEdit::Write { bytes, .. } = edit else {
                    return Err(TineError::from_wot_code(
                        "not_found",
                        format!("file not found: {norm_path}"),
                    ));
                };
                let new_text = std::str::from_utf8(bytes).map_err(|_| {
                    TineError::InvalidInput(format!("cannot blame non-UTF-8 file `{norm_path}`"))
                })?;
                let seq = self
                    .overlay_revs
                    .get(rev_id)
                    .map(|ov| ov.seq)
                    .unwrap_or(self.backend.base_main_len() + 1);

                let base_blame = match self.backend.blame(base, norm_path) {
                    Ok(lines) => Some((
                        self.backend.read_bytes(base, norm_path).ok(),
                        lines,
                    )),
                    Err(_) => None,
                };
                if let Some((Some(old_bytes), old_lines)) = base_blame
                    && let Ok(old_text) = std::str::from_utf8(&old_bytes)
                {
                    let diff_items = diff::diff_lines(old_text, new_text);
                    let mut out = Vec::new();
                    let mut old_idx = 0usize;
                    let mut new_lno = 1u32;
                    for item in diff_items {
                        match item.tag {
                            diff::DiffTag::Equal => {
                                if let Some(b) = old_lines.get(old_idx) {
                                    out.push(BlameLine {
                                        line_no: new_lno,
                                        main_seq: b.main_seq,
                                        rev: b.rev.clone(),
                                        by: b.by.clone(),
                                    });
                                } else {
                                    out.push(BlameLine {
                                        line_no: new_lno,
                                        main_seq: seq,
                                        rev: rev_id.clone(),
                                        by: "operator".to_string(),
                                    });
                                }
                                old_idx += 1;
                                new_lno += 1;
                            }
                            diff::DiffTag::Delete => {
                                old_idx += 1;
                            }
                            diff::DiffTag::Insert => {
                                out.push(BlameLine {
                                    line_no: new_lno,
                                    main_seq: seq,
                                    rev: rev_id.clone(),
                                    by: "operator".to_string(),
                                });
                                new_lno += 1;
                            }
                        }
                    }
                    return Ok(out);
                }

                Ok(new_text
                    .lines()
                    .enumerate()
                    .map(|(i, _)| BlameLine {
                        line_no: (i + 1) as u32,
                        main_seq: seq,
                        rev: rev_id.clone(),
                        by: "operator".to_string(),
                    })
                    .collect())
            }
        }
    }

    pub(crate) fn dispatch(&mut self, method: &str, args: &Value) -> Result<Value> {
        let repo_writable = !self.config.read_only;
        match method {
            "repo" => {
                let mut obj = BTreeMap::new();
                obj.insert("repo".to_string(), Value::String(self.config.name.clone()));
                obj.insert("writable".to_string(), Value::Bool(repo_writable));
                Ok(Value::Object(obj))
            }
            "at" => {
                let rev = args["rev"]
                    .as_str()
                    .ok_or_else(|| TineError::InvalidInput("missing vc rev".into()))?;
                let target = self.resolve_target(rev)?;
                let resolved_rev = self.canonical_rev_label(rev, &target);
                let writable = repo_writable && args["writable"].as_bool().unwrap_or(true);
                let mut obj = BTreeMap::new();
                obj.insert("rev".to_string(), Value::String(resolved_rev));
                obj.insert("writable".to_string(), Value::Bool(writable));
                Ok(Value::Object(obj))
            }
            "subdir" => {
                let rev = args["rev"].as_str().unwrap_or("main@tip");
                let target = self.resolve_target(rev)?;
                let p = args["path"].as_str().unwrap_or(".");
                let norm = path::normalize(p)?;
                self.check_path_acl(&norm)?;
                let meta = self.stat_target(&target, &norm)?;
                if meta.kind != "dir" {
                    return Err(TineError::from_wot_code(
                        "not_found",
                        format!("directory not found: {norm}"),
                    ));
                }
                let writable = repo_writable && args["writable"].as_bool().unwrap_or(true);
                let mut obj = BTreeMap::new();
                obj.insert("root".to_string(), Value::String(norm));
                obj.insert("writable".to_string(), Value::Bool(writable));
                Ok(Value::Object(obj))
            }
            "read" => {
                let rev = args["rev"].as_str().unwrap_or("main@tip");
                let root = path::normalize(args["root"].as_str().unwrap_or("."))?;
                let p = args["path"]
                    .as_str()
                    .ok_or_else(|| TineError::InvalidInput("missing path".into()))?;
                let norm = vc_confine_path(&root, p)?;
                self.check_path_acl(&norm)?;
                let target = self.resolve_target(rev)?;
                let bytes = self
                    .read_target_bytes_opt(&target, &norm)?
                    .ok_or_else(|| {
                        TineError::from_wot_code("not_found", format!("file not found: {norm}"))
                    })?;
                Ok(encode_vc_read_value(&bytes))
            }
            "list" => {
                let rev = args["rev"].as_str().unwrap_or("main@tip");
                let root = path::normalize(args["root"].as_str().unwrap_or("."))?;
                let p = args["path"].as_str().unwrap_or(".");
                let norm = vc_confine_path(&root, p)?;
                self.check_path_acl(&norm)?;
                let target = self.resolve_target(rev)?;
                let entries = self.list_target(&target, &norm)?;
                let out = entries
                    .into_iter()
                    .map(|(name, (kind, size))| {
                        let mut obj = BTreeMap::new();
                        obj.insert("name".to_string(), Value::String(name));
                        obj.insert("kind".to_string(), Value::String(kind));
                        obj.insert("size".to_string(), Value::Int(size as i64));
                        Value::Object(obj)
                    })
                    .collect();
                Ok(Value::Array(out))
            }
            "stat" => {
                let rev = args["rev"].as_str().unwrap_or("main@tip");
                let root = path::normalize(args["root"].as_str().unwrap_or("."))?;
                let p = args["path"]
                    .as_str()
                    .ok_or_else(|| TineError::InvalidInput("missing path".into()))?;
                let norm = vc_confine_path(&root, p)?;
                self.check_path_acl(&norm)?;
                let target = self.resolve_target(rev)?;
                let meta = self.stat_target(&target, &norm)?;
                let mut obj = BTreeMap::new();
                obj.insert("kind".to_string(), Value::String(meta.kind));
                obj.insert("size".to_string(), Value::Int(meta.size as i64));
                obj.insert("executable".to_string(), Value::Bool(meta.executable));
                Ok(Value::Object(obj))
            }
            "diff" => {
                let a = args["a"]
                    .as_str()
                    .ok_or_else(|| TineError::InvalidInput("missing rev a".into()))?;
                let b = args["b"]
                    .as_str()
                    .ok_or_else(|| TineError::InvalidInput("missing rev b".into()))?;
                let root = path::normalize(args["root"].as_str().unwrap_or("."))?;
                let target_a = self.resolve_target(a)?;
                let target_b = self.resolve_target(b)?;
                let out = self.diff_targets(&target_a, &target_b, &root)?;
                Ok(Value::String(out))
            }
            "search" => {
                let rev = args["rev"].as_str().unwrap_or("main@tip");
                let root = path::normalize(args["root"].as_str().unwrap_or("."))?;
                let regex_str = args["regex"]
                    .as_str()
                    .ok_or_else(|| TineError::InvalidInput("missing regex".into()))?;
                let re = Regex::new(regex_str)?;
                let filters = parse_search_filters(&root, &args["paths"], &self.config.deny_paths)?;
                let target = self.resolve_target(rev)?;
                let hits = self.search_target(&target, &root, &re, filters.as_deref())?;
                Ok(Value::Array(
                    hits.into_iter()
                        .map(|h| {
                            let mut obj = BTreeMap::new();
                            obj.insert("path".to_string(), Value::String(h.path));
                            obj.insert("line_no".to_string(), Value::Int(h.line_no as i64));
                            obj.insert("text".to_string(), Value::String(h.text));
                            Value::Object(obj)
                        })
                        .collect(),
                ))
            }
            "log" => {
                let rev = args["rev"].as_str().unwrap_or("main@tip");
                let root = path::normalize(args["root"].as_str().unwrap_or("."))?;
                let scope_path = if let Some(raw_p) = args["path"].as_str() {
                    let norm = vc_confine_path(&root, raw_p)?;
                    self.check_path_acl(&norm)?;
                    norm
                } else {
                    if root != "." {
                        self.check_path_acl(&root)?;
                    }
                    root
                };
                let limit = args["limit"].as_u64().unwrap_or(50) as usize;
                let target = self.resolve_target(rev)?;
                let entries = self.log_target(rev, &target, &scope_path, limit)?;
                Ok(Value::Array(
                    entries
                        .into_iter()
                        .map(|e| {
                            let mut obj = BTreeMap::new();
                            obj.insert("seq".to_string(), Value::Int(e.seq as i64));
                            obj.insert("rev".to_string(), Value::String(e.rev));
                            obj.insert("by".to_string(), Value::String(e.by));
                            obj.insert("desc".to_string(), Value::String(e.desc));
                            obj.insert("ts".to_string(), Value::Int(e.ts as i64));
                            Value::Object(obj)
                        })
                        .collect(),
                ))
            }
            "blame" => {
                let rev = args["rev"].as_str().unwrap_or("main@tip");
                let root = path::normalize(args["root"].as_str().unwrap_or("."))?;
                let p = args["path"]
                    .as_str()
                    .ok_or_else(|| TineError::InvalidInput("missing path".into()))?;
                let norm = vc_confine_path(&root, p)?;
                self.check_path_acl(&norm)?;
                let target = self.resolve_target(rev)?;
                let lines = self.blame_target(&target, &norm)?;
                Ok(Value::Array(
                    lines
                        .into_iter()
                        .map(|b| {
                            let mut obj = BTreeMap::new();
                            obj.insert("line_no".to_string(), Value::Int(b.line_no as i64));
                            obj.insert("main_seq".to_string(), Value::Int(b.main_seq as i64));
                            obj.insert("rev".to_string(), Value::String(b.rev));
                            obj.insert("by".to_string(), Value::String(b.by));
                            Value::Object(obj)
                        })
                        .collect(),
                ))
            }
            "findings" => {
                let change_id = args["change_id"]
                    .as_str()
                    .ok_or_else(|| TineError::InvalidInput("missing change_id".into()))?;
                let diags = self
                    .findings
                    .get(change_id)
                    .map(|list| {
                        list.iter()
                            .filter(|d| {
                                !is_git_internal_path(&d.path)
                                    && !vc_path_denied(&self.config.deny_paths, &d.path)
                            })
                            .map(|d| {
                                let mut obj = BTreeMap::new();
                                obj.insert("path".to_string(), Value::String(d.path.clone()));
                                obj.insert(
                                    "start_line".to_string(),
                                    Value::Int(d.start_line as i64),
                                );
                                obj.insert("end_line".to_string(), Value::Int(d.end_line as i64));
                                obj.insert(
                                    "severity".to_string(),
                                    Value::String(d.severity.clone()),
                                );
                                obj.insert("rule_id".to_string(), Value::String(d.rule_id.clone()));
                                obj.insert("message".to_string(), Value::String(d.message.clone()));
                                Value::Object(obj)
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(Value::Array(diags))
            }
            "status" => {
                let change_id = args["change_id"]
                    .as_str()
                    .ok_or_else(|| TineError::InvalidInput("missing change_id".into()))?;
                let st = self.statuses.get(change_id).ok_or_else(|| {
                    TineError::from_wot_code("not_found", format!("change `{change_id}` not found"))
                })?;
                let mut obj = BTreeMap::new();
                obj.insert("status".to_string(), Value::String(st.status.clone()));
                obj.insert("rev_id".to_string(), Value::String(st.rev_id.clone()));
                obj.insert(
                    "conflicts".to_string(),
                    Value::Array(st.conflicts.iter().cloned().map(Value::String).collect()),
                );
                Ok(Value::Object(obj))
            }
            "commit" => {
                if !repo_writable || !args["writable"].as_bool().unwrap_or(false) {
                    return Err(TineError::from_wot_code(
                        "grant_denied",
                        "cannot commit using a read-only vc handle",
                    ));
                }
                let root = path::normalize(args["root"].as_str().unwrap_or("."))?;
                let base_rev = args["base_rev"].as_str().unwrap_or("main@tip");
                let change_id_in = args["change_id"].as_str().unwrap_or("");
                let expected_change_rev = args["expected_change_rev"].as_str().unwrap_or("");
                let desc = args["description"].as_str().unwrap_or("").to_string();

                if !expected_change_rev.is_empty() {
                    if change_id_in.is_empty() {
                        return Err(TineError::from_wot_code(
                            "not_found",
                            "change_id required when expected_change_rev is set",
                        ));
                    }
                    let existing = self.statuses.get(change_id_in).ok_or_else(|| {
                        TineError::from_wot_code(
                            "not_found",
                            format!("change `{change_id_in}` not found"),
                        )
                    })?;
                    if existing.rev_id != expected_change_rev {
                        return Err(TineError::from_wot_code(
                            "cas_mismatch",
                            format!(
                                "expected change rev `{expected_change_rev}`, current is `{}`",
                                existing.rev_id
                            ),
                        ));
                    }
                }

                let target_base = self.resolve_target(base_rev)?;
                let (underlying_base, mut entries) = match &target_base {
                    ResolvedTarget::Base(b) => (b.clone(), BTreeMap::new()),
                    ResolvedTarget::Overlay { base, entries, .. } => {
                        (base.clone(), entries.clone())
                    }
                };

                let edits = args["edits"]
                    .as_array()
                    .ok_or_else(|| TineError::InvalidInput("missing edits".into()))?;
                let mut changed_set = BTreeSet::new();
                for edit in edits {
                    let p = edit["path"]
                        .as_str()
                        .ok_or_else(|| TineError::InvalidInput("missing edit path".into()))?;
                    let norm = vc_confine_path(&root, p)?;
                    if norm == "." {
                        return Err(TineError::InvalidInput(
                            "cannot commit edit targeting `.`".into(),
                        ));
                    }
                    if path::is_protected_vc_path_with(&norm, &self.config.protected_paths)
                        || is_git_internal_path(&norm)
                        || vc_path_denied(&self.config.deny_paths, &norm)
                    {
                        return Err(TineError::from_wot_code(
                            "acl_denied",
                            format!("cannot modify protected or denied path `{norm}`"),
                        ));
                    }
                    let content = decode_edit_content(&edit["content"])?;
                    match content {
                        None => {
                            entries.insert(norm.clone(), OverlayEdit::Delete);
                        }
                        Some(bytes) => {
                            let executable = self
                                .stat_target(&target_base, &norm)
                                .map(|m| m.kind == "file" && m.executable)
                                .unwrap_or(false);
                            entries.insert(norm.clone(), OverlayEdit::Write { bytes, executable });
                        }
                    }
                    changed_set.insert(norm);
                }

                let rev_num = self.next_rev_num;
                self.next_rev_num += 1;
                let new_rev_id = format!("rev:local-{rev_num}");
                let out_change_id = if change_id_in.is_empty() {
                    let cnum = self.next_change_num;
                    self.next_change_num += 1;
                    format!("change:local-{cnum}")
                } else {
                    change_id_in.to_string()
                };
                let seq = self.backend.base_main_len() + rev_num;
                let changed_paths: Vec<String> = changed_set.into_iter().collect();

                self.overlay_revs.insert(
                    new_rev_id.clone(),
                    OverlayRevision {
                        rev_id: new_rev_id.clone(),
                        base: underlying_base,
                        entries,
                        seq,
                    },
                );
                self.statuses.insert(
                    out_change_id.clone(),
                    ChangeStatus {
                        status: "open".to_string(),
                        rev_id: new_rev_id.clone(),
                        conflicts: Vec::new(),
                    },
                );
                self.overlay_log.insert(
                    0,
                    OverlayLogRecord {
                        entry: LogEntry {
                            seq,
                            rev: new_rev_id.clone(),
                            by: "operator".to_string(),
                            desc,
                            ts: self.base_clock_ms.saturating_add(rev_num),
                        },
                        changed_paths,
                    },
                );

                let mut obj = BTreeMap::new();
                obj.insert("change_id".to_string(), Value::String(out_change_id));
                obj.insert("rev_id".to_string(), Value::String(new_rev_id));
                Ok(Value::Object(obj))
            }
            "check" => {
                let change_id = args["change_id"]
                    .as_str()
                    .ok_or_else(|| TineError::InvalidInput("missing change_id".into()))?;
                let run = if let Some(c) = self.checks.get(change_id) {
                    c.clone()
                } else if self.statuses.contains_key(change_id) {
                    CheckRun {
                        passed: true,
                        action_result_ids: vec!["chk-local-1".to_string()],
                    }
                } else {
                    return Err(TineError::from_wot_code(
                        "not_found",
                        format!("change `{change_id}` not found"),
                    ));
                };
                let mut obj = BTreeMap::new();
                obj.insert("passed".to_string(), Value::Bool(run.passed));
                obj.insert(
                    "action_result_ids".to_string(),
                    Value::Array(
                        run.action_result_ids
                            .into_iter()
                            .map(Value::String)
                            .collect(),
                    ),
                );
                Ok(Value::Object(obj))
            }
            "submit" => {
                if !repo_writable || !args["writable"].as_bool().unwrap_or(false) {
                    return Err(TineError::from_wot_code(
                        "grant_denied",
                        "cannot submit using a read-only vc handle",
                    ));
                }
                let change_id = args["change_id"]
                    .as_str()
                    .ok_or_else(|| TineError::InvalidInput("missing change_id".into()))?;
                let expected_rev = args["expected_rev"].as_str().unwrap_or("");
                let status = self.statuses.get(change_id).ok_or_else(|| {
                    TineError::from_wot_code("not_found", format!("change `{change_id}` not found"))
                })?;
                if !expected_rev.is_empty() && status.rev_id != expected_rev {
                    return Err(TineError::from_wot_code(
                        "cas_mismatch",
                        format!(
                            "expected change rev `{expected_rev}`, current is `{}`",
                            status.rev_id
                        ),
                    ));
                }
                let rev_id = status.rev_id.clone();
                let sub = if let Some(s) = self.submits.get(change_id) {
                    s.clone()
                } else {
                    let main_seq =
                        self.backend.base_main_len() + self.landed_main_revs.len() as u64 + 1;
                    SubmitStatus {
                        state: "landed".to_string(),
                        main_seq: Some(main_seq),
                    }
                };
                if sub.state == "landed" {
                    self.landed_main_revs.push(rev_id.clone());
                    if let Some(seq) = sub.main_seq {
                        if let Some(ov) = self.overlay_revs.get_mut(&rev_id) {
                            ov.seq = seq;
                        }
                        for rec in &mut self.overlay_log {
                            if rec.entry.rev == rev_id {
                                rec.entry.seq = seq;
                            }
                        }
                    }
                    if let Some(st) = self.statuses.get_mut(change_id) {
                        st.status = "landed".to_string();
                    }
                }
                let mut obj = BTreeMap::new();
                obj.insert("state".to_string(), Value::String(sub.state));
                if let Some(seq) = sub.main_seq {
                    obj.insert("main_seq".to_string(), Value::Int(seq as i64));
                } else {
                    obj.insert("main_seq".to_string(), Value::Null);
                }
                Ok(Value::Object(obj))
            }
            other => Err(TineError::Host(format!("unknown vc method: {other}"))),
        }
    }
}
