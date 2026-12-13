use crate::collections::BTreeMap;
use crate::error::{Result, TineError};
use crate::host::{HostBackend, HostRequest};
use crate::json::Value;
use crate::path;
use serde::{Deserialize, Serialize};
use std::future::{Future, IntoFuture, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if !self.0 {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }
}

async fn yield_once() {
    YieldOnce(false).await;
}

async fn call_host_async(backend: &Arc<dyn HostBackend>, req: HostRequest) -> Result<Value> {
    let res = backend.call(req);
    yield_once().await;
    res
}

/// Root capability bundle passed to every Tine program's `pub async fn run(cx: Cx) -> Result<()>`.
pub struct Cx {
    pub repo: Dir,
    pub work: Dir,
    pub agents: Agents,
    pub judge: Judge,
    pub exec: Exec,
    pub transcript: Transcript,
    pub clock: Clock,
    pub rand: Rand,
    pub vc: Vc,
}

impl Cx {
    /// Construct a `Cx` backed by a [`HostBackend`]. Not callable from Tine guest code.
    pub fn from_backend(backend: Arc<dyn HostBackend>) -> Self {
        Self::from_backend_with_exec(backend, true)
    }

    /// Construct a `Cx` with explicit Tier-1 `exec` availability.
    pub fn from_backend_with_exec(backend: Arc<dyn HostBackend>, allow_exec: bool) -> Self {
        Self {
            repo: Dir {
                capability: "repo",
                root: ".".to_string(),
                writable: false,
                backend: Arc::clone(&backend),
            },
            work: Dir {
                capability: "work",
                root: ".".to_string(),
                writable: true,
                backend: Arc::clone(&backend),
            },
            agents: Agents {
                backend: Arc::clone(&backend),
            },
            judge: Judge {
                backend: Arc::clone(&backend),
            },
            exec: Exec {
                allowed: allow_exec,
                backend: Arc::clone(&backend),
            },
            transcript: Transcript {
                backend: Arc::clone(&backend),
            },
            clock: Clock {
                backend: Arc::clone(&backend),
            },
            rand: Rand {
                backend: Arc::clone(&backend),
            },
            vc: Vc { backend },
        }
    }
}

/// File metadata returned by [`Dir::metadata`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metadata {
    pub is_file: bool,
    pub is_dir: bool,
    pub len: u64,
}

/// Directory entry returned by [`Dir::read_dir`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntry {
    pub name: String,
    pub path: String,
    pub is_file: bool,
    pub is_dir: bool,
}

/// Capability handle granting access to a directory tree (`cx.repo` or `cx.work`).
pub struct Dir {
    capability: &'static str,
    root: String,
    writable: bool,
    backend: Arc<dyn HostBackend>,
}

impl Dir {
    pub fn is_writable(&self) -> bool {
        self.writable
    }

    pub fn root(&self) -> &str {
        &self.root
    }

    /// Narrow this directory handle to drop write permissions.
    pub fn read_only(mut self) -> Dir {
        self.writable = false;
        self
    }

    fn resolve(&self, rel: &str) -> Result<String> {
        path::join(&self.root, rel)
    }

    async fn call_async(&self, method: &str, args: Value) -> Result<Value> {
        call_host_async(
            &self.backend,
            HostRequest {
                capability: self.capability.to_string(),
                method: method.to_string(),
                args,
            },
        )
        .await
    }

    /// Find relative paths matching `pattern` under this directory.
    pub async fn glob(&self, pattern: &str) -> Result<Vec<String>> {
        let resolved = self.resolve(pattern)?;
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("pattern".to_string(), Value::String(resolved));
        let val = self.call_async("glob", Value::Object(args)).await?;
        let arr = val
            .as_array()
            .ok_or_else(|| TineError::Host("expected array from glob".into()))?;
        arr.iter()
            .map(|v| {
                v.as_str()
                    .map(ToString::to_string)
                    .ok_or_else(|| TineError::Host("expected string entry in glob".into()))
            })
            .collect()
    }

    /// Read a UTF-8 file relative to this directory.
    pub async fn read_to_string(&self, rel_path: &str) -> Result<String> {
        let resolved = self.resolve(rel_path)?;
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("path".to_string(), Value::String(resolved));
        let val = self.call_async("read_to_string", Value::Object(args)).await?;
        val.as_str()
            .map(ToString::to_string)
            .ok_or_else(|| TineError::Host("expected string from read_to_string".into()))
    }

    /// Read raw bytes from a file relative to this directory.
    pub async fn read(&self, rel_path: &str) -> Result<Vec<u8>> {
        let resolved = self.resolve(rel_path)?;
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("path".to_string(), Value::String(resolved));
        let val = self.call_async("read", Value::Object(args)).await?;
        decode_bytes(&val)
    }

    /// Query file/directory metadata.
    pub async fn metadata(&self, rel_path: &str) -> Result<Metadata> {
        let resolved = self.resolve(rel_path)?;
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("path".to_string(), Value::String(resolved));
        let val = self.call_async("metadata", Value::Object(args)).await?;
        Ok(Metadata {
            is_file: val["is_file"].as_bool().unwrap_or(false),
            is_dir: val["is_dir"].as_bool().unwrap_or(false),
            len: val["len"].as_u64().unwrap_or(0),
        })
    }

    /// Check whether a path exists inside this directory.
    pub async fn exists(&self, rel_path: &str) -> Result<bool> {
        let resolved = self.resolve(rel_path)?;
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("path".to_string(), Value::String(resolved));
        let val = self.call_async("exists", Value::Object(args)).await?;
        val.as_bool()
            .ok_or_else(|| TineError::Host("expected bool from exists".into()))
    }

    /// List immediate entries of a directory.
    pub async fn read_dir(&self, rel_path: &str) -> Result<Vec<DirEntry>> {
        let resolved = self.resolve(rel_path)?;
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("path".to_string(), Value::String(resolved));
        let val = self.call_async("read_dir", Value::Object(args)).await?;
        let arr = val
            .as_array()
            .ok_or_else(|| TineError::Host("expected array from read_dir".into()))?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            out.push(DirEntry {
                name: item["name"].as_str().unwrap_or("").to_string(),
                path: item["path"].as_str().unwrap_or("").to_string(),
                is_file: item["is_file"].as_bool().unwrap_or(false),
                is_dir: item["is_dir"].as_bool().unwrap_or(false),
            });
        }
        Ok(out)
    }

    /// Narrow access to a single file handle.
    pub async fn file(&self, rel_path: &str) -> Result<FileCap> {
        let resolved = self.resolve(rel_path)?;
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("path".to_string(), Value::String(resolved.clone()));
        args.insert("writable".to_string(), Value::Bool(self.writable));
        let _ = self.call_async("file", Value::Object(args)).await?;
        Ok(FileCap {
            capability: self.capability,
            root: self.root.clone(),
            path: resolved,
            writable: self.writable,
            backend: Arc::clone(&self.backend),
        })
    }

    /// Narrow access to a subdirectory handle.
    pub async fn subdir(&self, rel_path: &str) -> Result<Dir> {
        let resolved = self.resolve(rel_path)?;
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("path".to_string(), Value::String(resolved.clone()));
        args.insert("writable".to_string(), Value::Bool(self.writable));
        let _ = self.call_async("subdir", Value::Object(args)).await?;
        Ok(Dir {
            capability: self.capability,
            root: resolved,
            writable: self.writable,
            backend: Arc::clone(&self.backend),
        })
    }

    /// Write UTF-8 text to a file (requires writable `Dir`).
    pub async fn write(&self, rel_path: &str, contents: &str) -> Result<()> {
        if !self.writable {
            return Err(TineError::PermissionDenied(
                "cannot write using a read-only directory capability".into(),
            ));
        }
        let resolved = self.resolve(rel_path)?;
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("path".to_string(), Value::String(resolved));
        args.insert("contents".to_string(), Value::String(contents.to_string()));
        let _ = self.call_async("write", Value::Object(args)).await?;
        Ok(())
    }

    /// Write raw bytes to a file (requires writable `Dir`).
    pub async fn write_bytes(&self, rel_path: &str, contents: &[u8]) -> Result<()> {
        if !self.writable {
            return Err(TineError::PermissionDenied(
                "cannot write using a read-only directory capability".into(),
            ));
        }
        let resolved = self.resolve(rel_path)?;
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("path".to_string(), Value::String(resolved));
        args.insert("bytes".to_string(), encode_bytes(contents));
        let _ = self.call_async("write_bytes", Value::Object(args)).await?;
        Ok(())
    }

    /// Recursively create directories (requires writable `Dir`).
    pub async fn create_dir_all(&self, rel_path: &str) -> Result<()> {
        if !self.writable {
            return Err(TineError::PermissionDenied(
                "cannot create directories using a read-only directory capability".into(),
            ));
        }
        let resolved = self.resolve(rel_path)?;
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("path".to_string(), Value::String(resolved));
        let _ = self.call_async("create_dir_all", Value::Object(args)).await?;
        Ok(())
    }

    /// Remove a file (requires writable `Dir`).
    pub async fn remove_file(&self, rel_path: &str) -> Result<()> {
        if !self.writable {
            return Err(TineError::PermissionDenied(
                "cannot remove file using a read-only directory capability".into(),
            ));
        }
        let resolved = self.resolve(rel_path)?;
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("path".to_string(), Value::String(resolved));
        let _ = self.call_async("remove_file", Value::Object(args)).await?;
        Ok(())
    }

    /// Rename or move a file within this writable directory.
    pub async fn rename(&self, from: &str, to: &str) -> Result<()> {
        if !self.writable {
            return Err(TineError::PermissionDenied(
                "cannot rename using a read-only directory capability".into(),
            ));
        }
        let resolved_from = self.resolve(from)?;
        let resolved_to = self.resolve(to)?;
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("from".to_string(), Value::String(resolved_from));
        args.insert("to".to_string(), Value::String(resolved_to));
        let _ = self.call_async("rename", Value::Object(args)).await?;
        Ok(())
    }
}

/// Narrowed capability handle for a single file.
pub struct FileCap {
    capability: &'static str,
    root: String,
    path: String,
    writable: bool,
    backend: Arc<dyn HostBackend>,
}

impl FileCap {
    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn is_writable(&self) -> bool {
        self.writable
    }

    /// Narrow this file capability to read-only.
    pub fn read_only(mut self) -> FileCap {
        self.writable = false;
        self
    }

    /// Read this file's UTF-8 contents.
    pub async fn read_to_string(&self) -> Result<String> {
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("path".to_string(), Value::String(self.path.clone()));
        let val = call_host_async(
            &self.backend,
            HostRequest {
                capability: self.capability.to_string(),
                method: "read_to_string".to_string(),
                args: Value::Object(args),
            },
        )
        .await?;
        val.as_str()
            .map(ToString::to_string)
            .ok_or_else(|| TineError::Host("expected string from read_to_string".into()))
    }

    /// Read this file's raw bytes.
    pub async fn read(&self) -> Result<Vec<u8>> {
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("path".to_string(), Value::String(self.path.clone()));
        let val = call_host_async(
            &self.backend,
            HostRequest {
                capability: self.capability.to_string(),
                method: "read".to_string(),
                args: Value::Object(args),
            },
        )
        .await?;
        decode_bytes(&val)
    }
}

/// Attenuated filesystem or server-VC grant attached to a child [`Task`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Grant {
    Dir {
        capability: String,
        root: String,
        writable: bool,
    },
    File {
        capability: String,
        path: String,
        writable: bool,
    },
    Vc {
        repo: String,
        rev: Option<String>,
        root: String,
        writable: bool,
    },
}

impl From<Dir> for Grant {
    fn from(dir: Dir) -> Self {
        Grant::Dir {
            capability: dir.capability.to_string(),
            root: dir.root,
            writable: dir.writable,
        }
    }
}

impl From<FileCap> for Grant {
    fn from(file: FileCap) -> Self {
        Grant::File {
            capability: file.capability.to_string(),
            path: file.path,
            writable: file.writable,
        }
    }
}

impl From<VcRepo> for Grant {
    fn from(repo: VcRepo) -> Self {
        Grant::Vc {
            repo: repo.repo,
            rev: None,
            root: ".".to_string(),
            writable: repo.writable,
        }
    }
}

impl From<VcTree> for Grant {
    fn from(tree: VcTree) -> Self {
        Grant::Vc {
            repo: tree.repo,
            rev: Some(tree.rev),
            root: tree.root,
            writable: tree.writable,
        }
    }
}

/// Specification for spawning a child agent via `cx.agents.spawn`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Task {
    pub prompt: String,
    pub budget_microusd: Option<u64>,
    pub grants: Vec<Grant>,
    pub profile: Option<String>,
}

impl Task {
    pub fn new(prompt: impl Into<String>) -> Self {
        Self {
            prompt: prompt.into(),
            budget_microusd: None,
            grants: Vec::new(),
            profile: None,
        }
    }

    pub fn budget_microusd(mut self, budget: u64) -> Self {
        self.budget_microusd = Some(budget);
        self
    }

    pub fn grant(mut self, grant: impl Into<Grant>) -> Self {
        self.grants.push(grant.into());
        self
    }

    pub fn profile(mut self, profile: impl Into<String>) -> Self {
        self.profile = Some(profile.into());
        self
    }

    fn to_json_value(&self) -> Value {
        let mut obj = BTreeMap::new();
        obj.insert("prompt".to_string(), Value::String(self.prompt.clone()));
        if let Some(b) = self.budget_microusd {
            obj.insert("budget_microusd".to_string(), Value::Int(b as i64));
        }
        if let Some(ref p) = self.profile {
            obj.insert("profile".to_string(), Value::String(p.clone()));
        }
        let grants: Vec<Value> = self
            .grants
            .iter()
            .map(|g| match g {
                Grant::Dir {
                    capability,
                    root,
                    writable,
                } => {
                    let mut m = BTreeMap::new();
                    m.insert("kind".to_string(), Value::String("dir".to_string()));
                    m.insert(
                        "capability".to_string(),
                        Value::String(capability.clone()),
                    );
                    m.insert("root".to_string(), Value::String(root.clone()));
                    m.insert("writable".to_string(), Value::Bool(*writable));
                    Value::Object(m)
                }
                Grant::File {
                    capability,
                    path,
                    writable,
                } => {
                    let mut m = BTreeMap::new();
                    m.insert("kind".to_string(), Value::String("file".to_string()));
                    m.insert(
                        "capability".to_string(),
                        Value::String(capability.clone()),
                    );
                    m.insert("path".to_string(), Value::String(path.clone()));
                    m.insert("writable".to_string(), Value::Bool(*writable));
                    Value::Object(m)
                }
                Grant::Vc {
                    repo,
                    rev,
                    root,
                    writable,
                } => {
                    let mut m = BTreeMap::new();
                    m.insert("kind".to_string(), Value::String("vc".to_string()));
                    m.insert("repo".to_string(), Value::String(repo.clone()));
                    m.insert(
                        "rev".to_string(),
                        match rev {
                            Some(r) => Value::String(r.clone()),
                            None => Value::Null,
                        },
                    );
                    m.insert("root".to_string(), Value::String(root.clone()));
                    m.insert("writable".to_string(), Value::Bool(*writable));
                    Value::Object(m)
                }
            })
            .collect();
        obj.insert("grants".to_string(), Value::Array(grants));
        Value::Object(obj)
    }
}

/// Owned handle to a spawned child agent.
pub struct AgentHandle {
    id: String,
    backend: Arc<dyn HostBackend>,
}

impl AgentHandle {
    pub fn id(&self) -> &str {
        &self.id
    }
}

impl IntoFuture for AgentHandle {
    type Output = Result<Report>;
    type IntoFuture = Pin<Box<dyn Future<Output = Result<Report>> + Send>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(async move {
            let mut args = BTreeMap::new();
            args.insert("id".to_string(), Value::String(self.id));
            let val = call_host_async(
                &self.backend,
                HostRequest {
                    capability: "agents".to_string(),
                    method: "wait".to_string(),
                    args: Value::Object(args),
                },
            )
            .await?;
            Report::from_json_value(&val)
        })
    }
}

/// Structured result returned when a child agent finishes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub found: bool,
    pub summary: String,
    pub text: String,
    pub status: String,
    pub ok: bool,
    pub data: Value,
}

impl Report {
    pub fn found(&self) -> bool {
        self.found
    }

    pub fn summary(&self) -> &str {
        &self.summary
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn status(&self) -> &str {
        &self.status
    }

    pub fn ok(&self) -> bool {
        self.ok
    }

    pub fn data(&self) -> &Value {
        &self.data
    }

    pub fn from_json_value(v: &Value) -> Result<Self> {
        if !v.is_object() {
            return Err(TineError::Host("expected object for Report".into()));
        }
        Ok(Report {
            found: v["found"].as_bool().unwrap_or(false),
            summary: v["summary"].as_str().unwrap_or("").to_string(),
            text: v["text"].as_str().unwrap_or("").to_string(),
            status: v["status"].as_str().unwrap_or("ok").to_string(),
            ok: v["ok"].as_bool().unwrap_or(true),
            data: v["data"].clone(),
        })
    }

    pub fn to_json_value(&self) -> Value {
        let mut obj = BTreeMap::new();
        obj.insert("found".to_string(), Value::Bool(self.found));
        obj.insert("summary".to_string(), Value::String(self.summary.clone()));
        obj.insert("text".to_string(), Value::String(self.text.clone()));
        obj.insert("status".to_string(), Value::String(self.status.clone()));
        obj.insert("ok".to_string(), Value::Bool(self.ok));
        obj.insert("data".to_string(), self.data.clone());
        Value::Object(obj)
    }
}

/// Capability handle for spawning and coordinating child agents.
pub struct Agents {
    backend: Arc<dyn HostBackend>,
}

impl Agents {
    /// Spawn a child agent to execute `task`.
    pub async fn spawn(&self, task: Task) -> Result<AgentHandle> {
        let val = call_host_async(
            &self.backend,
            HostRequest {
                capability: "agents".to_string(),
                method: "spawn".to_string(),
                args: task.to_json_value(),
            },
        )
        .await?;
        let id = val["id"]
            .as_str()
            .ok_or_else(|| TineError::Host("missing agent id in spawn reply".into()))?
            .to_string();
        Ok(AgentHandle {
            id,
            backend: Arc::clone(&self.backend),
        })
    }

    /// Send a follow-up message to a running child agent.
    pub async fn send(&self, handle: &AgentHandle, message: String) -> Result<()> {
        let mut args = BTreeMap::new();
        args.insert("id".to_string(), Value::String(handle.id.clone()));
        args.insert("message".to_string(), Value::String(message));
        let _ = call_host_async(
            &self.backend,
            HostRequest {
                capability: "agents".to_string(),
                method: "send".to_string(),
                args: Value::Object(args),
            },
        )
        .await?;
        Ok(())
    }

    /// Wait for a single child agent to complete and return its [`Report`].
    pub async fn wait(&self, handle: &AgentHandle) -> Result<Report> {
        let mut args = BTreeMap::new();
        args.insert("id".to_string(), Value::String(handle.id.clone()));
        let val = call_host_async(
            &self.backend,
            HostRequest {
                capability: "agents".to_string(),
                method: "wait".to_string(),
                args: Value::Object(args),
            },
        )
        .await?;
        Report::from_json_value(&val)
    }
}

/// Trait unifying `AgentHandle` batch joins and generic `Future` deterministic joins in [`join_all`].
pub trait JoinAllItem: Sized {
    type Output;

    #[doc(hidden)]
    fn join_all_items(items: Vec<Self>) -> impl Future<Output = Vec<Self::Output>>;
}

impl JoinAllItem for AgentHandle {
    type Output = Result<Report>;

    async fn join_all_items(handles: Vec<Self>) -> Vec<Self::Output> {
        if handles.is_empty() {
            return Vec::new();
        }
        let backend = Arc::clone(&handles[0].backend);
        let ids: Vec<Value> = handles
            .iter()
            .map(|h| Value::String(h.id.clone()))
            .collect();
        let mut args = BTreeMap::new();
        args.insert("ids".to_string(), Value::Array(ids));
        match call_host_async(
            &backend,
            HostRequest {
                capability: "agents".to_string(),
                method: "join_all".to_string(),
                args: Value::Object(args),
            },
        )
        .await
        {
            Ok(val) => {
                if let Some(arr) = val.as_array() {
                    arr.iter()
                        .map(|item| {
                            if item["ok"].as_bool() == Some(false) {
                                let msg = item["error"]
                                    .as_str()
                                    .unwrap_or("child agent failed")
                                    .to_string();
                                Err(TineError::Host(msg))
                            } else if !item["report"].is_null() {
                                Report::from_json_value(&item["report"])
                            } else {
                                Report::from_json_value(item)
                            }
                        })
                        .collect()
                } else {
                    vec![Err(TineError::Host("expected array from join_all".into()))]
                }
            }
            Err(e) => (0..handles.len()).map(|_| Err(e.clone())).collect(),
        }
    }
}

impl<F: Future> JoinAllItem for F {
    type Output = F::Output;

    async fn join_all_items(items: Vec<Self>) -> Vec<Self::Output> {
        let mut slots: Vec<Option<Pin<Box<F>>>> =
            items.into_iter().map(|f| Some(Box::pin(f))).collect();
        let mut results: Vec<Option<F::Output>> = (0..slots.len()).map(|_| None).collect();
        poll_fn(move |cx| {
            let mut all_done = true;
            for i in 0..slots.len() {
                if let Some(fut) = slots[i].as_mut() {
                    match fut.as_mut().poll(cx) {
                        Poll::Ready(out) => {
                            results[i] = Some(out);
                            slots[i] = None;
                        }
                        Poll::Pending => {
                            all_done = false;
                        }
                    }
                }
            }
            if all_done {
                Poll::Ready(
                    results
                        .iter_mut()
                        .map(|r| r.take().expect("slot completed"))
                        .collect(),
                )
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        })
        .await
    }
}

/// Trait unifying `AgentHandle` batch races and generic `Future` deterministic races in [`join_any`].
pub trait JoinAnyItem: Sized {
    type Output;
    type Remaining;

    #[doc(hidden)]
    fn join_any_items(
        items: Vec<Self>,
    ) -> impl Future<Output = Result<(usize, Self::Output, Vec<Self::Remaining>)>>;
}

impl JoinAnyItem for AgentHandle {
    type Output = Report;
    type Remaining = AgentHandle;

    async fn join_any_items(
        mut handles: Vec<Self>,
    ) -> Result<(usize, Self::Output, Vec<Self::Remaining>)> {
        if handles.is_empty() {
            return Err(TineError::InvalidInput(
                "join_any requires at least one AgentHandle".into(),
            ));
        }
        let backend = Arc::clone(&handles[0].backend);
        let ids: Vec<Value> = handles
            .iter()
            .map(|h| Value::String(h.id.clone()))
            .collect();
        let mut args = BTreeMap::new();
        args.insert("ids".to_string(), Value::Array(ids));
        let val = call_host_async(
            &backend,
            HostRequest {
                capability: "agents".to_string(),
                method: "join_any".to_string(),
                args: Value::Object(args),
            },
        )
        .await?;
        let idx = val["index"]
            .as_u64()
            .ok_or_else(|| TineError::Host("missing index in join_any reply".into()))?
            as usize;
        if idx >= handles.len() {
            return Err(TineError::Host("join_any index out of bounds".into()));
        }
        let report = Report::from_json_value(&val["report"])?;
        let _completed = handles.remove(idx);
        Ok((idx, report, handles))
    }
}

impl<F: Future> JoinAnyItem for F {
    type Output = F::Output;
    type Remaining = Pin<Box<F>>;

    async fn join_any_items(
        items: Vec<Self>,
    ) -> Result<(usize, Self::Output, Vec<Self::Remaining>)> {
        if items.is_empty() {
            return Err(TineError::InvalidInput(
                "join_any requires at least one future".into(),
            ));
        }
        let mut slots: Vec<Pin<Box<F>>> = items.into_iter().map(Box::pin).collect();
        Ok(poll_fn(move |cx| {
            for i in 0..slots.len() {
                if let Poll::Ready(out) = slots[i].as_mut().poll(cx) {
                    let _completed = slots.remove(i);
                    let remaining = std::mem::take(&mut slots);
                    return Poll::Ready((i, out, remaining));
                }
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        })
        .await)
    }
}

/// Wait for all items (`AgentHandle`s or futures) to finish, preserving their input order.
pub async fn join_all<T: JoinAllItem>(items: Vec<T>) -> Vec<T::Output> {
    T::join_all_items(items).await
}

/// Wait until any one item (`AgentHandle` or future) completes, returning `(index, output, remaining)`.
pub async fn join_any<T: JoinAnyItem>(
    items: Vec<T>,
) -> Result<(usize, T::Output, Vec<T::Remaining>)> {
    T::join_any_items(items).await
}

/// Individual verdict entry from [`Judge::ask`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    pub question: String,
    pub answer: bool,
    pub reason: String,
}

/// Collection of verdicts returned by [`Judge::ask`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdicts {
    pub verdicts: Vec<Verdict>,
}

impl Verdicts {
    pub fn all_yes(&self) -> bool {
        !self.verdicts.is_empty() && self.verdicts.iter().all(|v| v.answer)
    }

    pub fn any_yes(&self) -> bool {
        self.verdicts.iter().any(|v| v.answer)
    }

    pub fn get(&self, index: usize) -> Option<&Verdict> {
        self.verdicts.get(index)
    }

    pub fn items(&self) -> &[Verdict] {
        &self.verdicts
    }

    pub fn len(&self) -> usize {
        self.verdicts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.verdicts.is_empty()
    }
}

/// System-1 judge capability (`cx.judge`).
pub struct Judge {
    backend: Arc<dyn HostBackend>,
}

impl Judge {
    /// Ask binary verification questions about `state`.
    pub async fn ask(&self, state: &str, questions: Vec<String>) -> Result<Verdicts> {
        let mut args = BTreeMap::new();
        args.insert("state".to_string(), Value::String(state.to_string()));
        args.insert(
            "questions".to_string(),
            Value::Array(questions.into_iter().map(Value::String).collect()),
        );
        let val = call_host_async(
            &self.backend,
            HostRequest {
                capability: "judge".to_string(),
                method: "ask".to_string(),
                args: Value::Object(args),
            },
        )
        .await?;
        let arr = val["verdicts"]
            .as_array()
            .ok_or_else(|| TineError::Host("expected verdicts array from judge.ask".into()))?;
        let verdicts = arr
            .iter()
            .map(|v| Verdict {
                question: v["question"].as_str().unwrap_or("").to_string(),
                answer: v["answer"].as_bool().unwrap_or(false),
                reason: v["reason"].as_str().unwrap_or("").to_string(),
            })
            .collect();
        Ok(Verdicts { verdicts })
    }
}

/// Output from [`Exec::run`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl ExecResult {
    pub fn success(&self) -> bool {
        self.exit_code == 0
    }
}

/// Tier-1 command execution capability (`cx.exec`).
pub struct Exec {
    allowed: bool,
    backend: Arc<dyn HostBackend>,
}

impl Exec {
    /// Run a shell command in the harness execution pool with a timeout in seconds.
    pub async fn run(&self, cmd: &str, timeout_s: u64) -> Result<ExecResult> {
        if !self.allowed {
            return Err(TineError::PermissionDenied(
                "cx.exec is not granted at Tier 0".into(),
            ));
        }
        let mut args = BTreeMap::new();
        args.insert("cmd".to_string(), Value::String(cmd.to_string()));
        args.insert("timeout_s".to_string(), Value::Int(timeout_s as i64));
        let val = call_host_async(
            &self.backend,
            HostRequest {
                capability: "exec".to_string(),
                method: "run".to_string(),
                args: Value::Object(args),
            },
        )
        .await?;
        Ok(ExecResult {
            exit_code: val["exit_code"].as_i64().unwrap_or(-1) as i32,
            stdout: val["stdout"].as_str().unwrap_or("").to_string(),
            stderr: val["stderr"].as_str().unwrap_or("").to_string(),
        })
    }
}

/// Transcript inspection and proposal capability (`cx.transcript`).
pub struct Transcript {
    backend: Arc<dyn HostBackend>,
}

impl Transcript {
    /// Read the current `transcript.json` contents.
    pub async fn read(&self) -> Result<String> {
        let val = call_host_async(
            &self.backend,
            HostRequest {
                capability: "transcript".to_string(),
                method: "read".to_string(),
                args: Value::Object(BTreeMap::new()),
            },
        )
        .await?;
        val.as_str()
            .map(ToString::to_string)
            .ok_or_else(|| TineError::Host("expected string from transcript.read".into()))
    }

    /// Propose an updated `transcript.json`; returns whether the harness accepted it.
    pub async fn propose(&self, new_json: String) -> Result<bool> {
        let mut args = BTreeMap::new();
        args.insert("new_json".to_string(), Value::String(new_json));
        let val = call_host_async(
            &self.backend,
            HostRequest {
                capability: "transcript".to_string(),
                method: "propose".to_string(),
                args: Value::Object(args),
            },
        )
        .await?;
        val.as_bool()
            .ok_or_else(|| TineError::Host("expected bool from transcript.propose".into()))
    }
}

/// Deterministic, recorded clock capability (`cx.clock`).
pub struct Clock {
    backend: Arc<dyn HostBackend>,
}

impl Clock {
    /// Current epoch timestamp in milliseconds, recorded for replay.
    pub async fn now(&self) -> Result<u64> {
        let val = call_host_async(
            &self.backend,
            HostRequest {
                capability: "clock".to_string(),
                method: "now".to_string(),
                args: Value::Object(BTreeMap::new()),
            },
        )
        .await?;
        val.as_u64()
            .ok_or_else(|| TineError::Host("expected u64 from clock.now".into()))
    }
}

/// Deterministic, recorded PRNG capability (`cx.rand`).
pub struct Rand {
    backend: Arc<dyn HostBackend>,
}

impl Rand {
    /// Generate a recorded random `u64`.
    pub async fn u64(&self) -> Result<u64> {
        let val = call_host_async(
            &self.backend,
            HostRequest {
                capability: "rand".to_string(),
                method: "u64".to_string(),
                args: Value::Object(BTreeMap::new()),
            },
        )
        .await?;
        decode_u64(&val)
    }

    /// Generate a recorded random `u64` in `[low, high)`.
    pub async fn range(&self, low: u64, high: u64) -> Result<u64> {
        if low >= high {
            return Err(TineError::InvalidInput(format!(
                "rand.range requires low < high, got [{low}, {high})"
            )));
        }
        let mut args = BTreeMap::new();
        args.insert("low".to_string(), Value::String(low.to_string()));
        args.insert("high".to_string(), Value::String(high.to_string()));
        let val = call_host_async(
            &self.backend,
            HostRequest {
                capability: "rand".to_string(),
                method: "range".to_string(),
                args: Value::Object(args),
            },
        )
        .await?;
        decode_u64(&val)
    }

    /// Deterministically Fisher-Yates shuffle a mutable slice via recorded `rand.range` calls.
    pub async fn shuffle<T>(&self, items: &mut [T]) -> Result<()> {
        let len = items.len();
        if len <= 1 {
            return Ok(());
        }
        for i in (1..len).rev() {
            let j = self.range(0, (i + 1) as u64).await? as usize;
            items.swap(i, j);
        }
        Ok(())
    }
}

fn decode_u64(val: &Value) -> Result<u64> {
    if let Some(u) = val.as_u64() {
        return Ok(u);
    }
    if let Some(s) = val.as_str() {
        return s
            .parse::<u64>()
            .map_err(|_| TineError::Host(format!("invalid u64 string: {s}")));
    }
    Err(TineError::Host("expected u64 or u64 string".into()))
}

fn encode_bytes(bytes: &[u8]) -> Value {
    Value::Array(bytes.iter().map(|b| Value::Int(*b as i64)).collect())
}

fn decode_bytes(val: &Value) -> Result<Vec<u8>> {
    let arr = val
        .as_array()
        .ok_or_else(|| TineError::Host("expected byte array".into()))?;
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        let b = v
            .as_u64()
            .and_then(|u| u8::try_from(u).ok())
            .ok_or_else(|| TineError::Host("invalid byte in array".into()))?;
        out.push(b);
    }
    Ok(out)
}

fn decode_vc_read_bytes(val: &Value) -> Result<Vec<u8>> {
    if val.is_object() && !val["bytes"].is_null() {
        decode_bytes(&val["bytes"])
    } else {
        decode_bytes(val)
    }
}

/// Directory entry returned by [`VcTree::list`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcDirEntry {
    pub name: String,
    pub kind: String,
    pub size: u64,
}

/// Object metadata returned by [`VcTree::stat`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcMetadata {
    pub kind: String,
    pub size: u64,
    pub executable: bool,
}

/// Search match returned by [`VcTree::search`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHit {
    pub path: String,
    pub line_no: u32,
    pub text: String,
}

/// History entry returned by [`VcTree::log`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub seq: u64,
    pub rev: String,
    pub by: String,
    pub desc: String,
    pub ts: u64,
}

/// Per-line blame entry returned by [`VcTree::blame`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlameLine {
    pub line_no: u32,
    pub main_seq: u64,
    pub rev: String,
    pub by: String,
}

/// Static diagnostic reported on a change by [`VcTree::findings`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub severity: String,
    pub rule_id: String,
    pub message: String,
}

/// Single file edit in a [`CommitReq`] (`content: None` deletes the file).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcEdit {
    pub path: String,
    pub content: Option<Vec<u8>>,
}

/// Commit request passed to [`VcTree::commit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitReq {
    pub base_rev: String,
    pub change_id: String,
    pub expected_change_rev: String,
    pub edits: Vec<VcEdit>,
    pub description: String,
}

/// Revision reference returned by [`VcTree::commit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionRef {
    pub change_id: String,
    pub rev_id: String,
}

/// Check pipeline result returned by [`VcTree::check`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckRun {
    pub passed: bool,
    pub action_result_ids: Vec<String>,
}

/// Submission outcome returned by [`VcTree::submit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitStatus {
    pub state: String,
    pub main_seq: Option<u64>,
}

/// Current status of a Grove change returned by [`VcTree::status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeStatus {
    pub status: String,
    pub rev_id: String,
    pub conflicts: Vec<String>,
}

/// Server-side Grove version-control root capability (`cx.vc`).
pub struct Vc {
    backend: Arc<dyn HostBackend>,
}

impl Vc {
    async fn call_async(&self, method: &str, args: Value) -> Result<Value> {
        call_host_async(
            &self.backend,
            HostRequest {
                capability: "vc".to_string(),
                method: method.to_string(),
                args,
            },
        )
        .await
    }

    /// Select a Grove repository handle.
    pub async fn repo(&self, repo: &str) -> Result<VcRepo> {
        let mut args = BTreeMap::new();
        args.insert("repo".to_string(), Value::String(repo.to_string()));
        let val = self.call_async("repo", Value::Object(args)).await?;
        let writable = val["writable"].as_bool().unwrap_or(true);
        Ok(VcRepo {
            repo: repo.to_string(),
            writable,
            backend: Arc::clone(&self.backend),
        })
    }
}

/// Repository-scoped server-side VC handle (`cx.vc.repo(...)`).
pub struct VcRepo {
    repo: String,
    writable: bool,
    backend: Arc<dyn HostBackend>,
}

impl VcRepo {
    pub fn repo(&self) -> &str {
        &self.repo
    }

    pub fn is_writable(&self) -> bool {
        self.writable
    }

    /// Narrow this repository handle to read-only.
    pub fn read_only(&self) -> VcRepo {
        VcRepo {
            repo: self.repo.clone(),
            writable: false,
            backend: Arc::clone(&self.backend),
        }
    }

    async fn call_async(&self, method: &str, args: Value) -> Result<Value> {
        call_host_async(
            &self.backend,
            HostRequest {
                capability: "vc".to_string(),
                method: method.to_string(),
                args,
            },
        )
        .await
    }

    /// Bind this repository handle to a Grove revision selector (`main@tip`, `main@<n>`, `rev:<blake3>`, `change:<uuid>`).
    pub async fn at(&self, rev: &str) -> Result<VcTree> {
        let mut args = BTreeMap::new();
        args.insert("repo".to_string(), Value::String(self.repo.clone()));
        args.insert("rev".to_string(), Value::String(rev.to_string()));
        args.insert("writable".to_string(), Value::Bool(self.writable));
        let val = self.call_async("at", Value::Object(args)).await?;
        let resolved_rev = val["rev"].as_str().unwrap_or(rev).to_string();
        let writable = self.writable && val["writable"].as_bool().unwrap_or(true);
        Ok(VcTree {
            repo: self.repo.clone(),
            rev: resolved_rev,
            root: ".".to_string(),
            writable,
            backend: Arc::clone(&self.backend),
        })
    }
}

/// Revision-pinned (and optionally directory/write-narrowed) server-side VC handle.
pub struct VcTree {
    repo: String,
    rev: String,
    root: String,
    writable: bool,
    backend: Arc<dyn HostBackend>,
}

impl VcTree {
    pub fn repo(&self) -> &str {
        &self.repo
    }

    pub fn rev(&self) -> &str {
        &self.rev
    }

    pub fn root(&self) -> &str {
        &self.root
    }

    pub fn is_writable(&self) -> bool {
        self.writable
    }

    /// Narrow this VC handle to subdirectory `p`.
    pub async fn subdir(&self, p: &str) -> Result<VcTree> {
        let resolved = path::join(&self.root, p)?;
        let mut args = BTreeMap::new();
        args.insert("path".to_string(), Value::String(resolved.clone()));
        let val = self.call_async("subdir", args).await?;
        let writable = self.writable && val["writable"].as_bool().unwrap_or(true);
        Ok(VcTree {
            repo: self.repo.clone(),
            rev: self.rev.clone(),
            root: resolved,
            writable,
            backend: Arc::clone(&self.backend),
        })
    }

    /// Narrow this VC handle to drop `commit` and `submit` permissions.
    pub fn read_only(&self) -> VcTree {
        VcTree {
            repo: self.repo.clone(),
            rev: self.rev.clone(),
            root: self.root.clone(),
            writable: false,
            backend: Arc::clone(&self.backend),
        }
    }

    fn resolve(&self, rel: &str) -> Result<String> {
        path::join(&self.root, rel)
    }

    async fn call_async(&self, method: &str, mut args: BTreeMap<String, Value>) -> Result<Value> {
        args.insert("repo".to_string(), Value::String(self.repo.clone()));
        args.insert("rev".to_string(), Value::String(self.rev.clone()));
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("writable".to_string(), Value::Bool(self.writable));
        call_host_async(
            &self.backend,
            HostRequest {
                capability: "vc".to_string(),
                method: method.to_string(),
                args: Value::Object(args),
            },
        )
        .await
    }

    /// Read raw bytes of file `p` at this revision on the Grove server.
    pub async fn read(&self, p: &str) -> Result<Vec<u8>> {
        let resolved = self.resolve(p)?;
        let mut args = BTreeMap::new();
        args.insert("path".to_string(), Value::String(resolved));
        let val = self.call_async("read", args).await?;
        decode_vc_read_bytes(&val)
    }

    /// List entries of directory `dir` at this revision.
    pub async fn list(&self, dir: &str) -> Result<Vec<VcDirEntry>> {
        let resolved = self.resolve(dir)?;
        let mut args = BTreeMap::new();
        args.insert("path".to_string(), Value::String(resolved));
        let val = self.call_async("list", args).await?;
        let arr = val
            .as_array()
            .ok_or_else(|| TineError::Host("expected array from vc.list".into()))?;
        Ok(arr
            .iter()
            .map(|item| VcDirEntry {
                name: item["name"].as_str().unwrap_or("").to_string(),
                kind: item["kind"].as_str().unwrap_or("").to_string(),
                size: item["size"].as_u64().unwrap_or(0),
            })
            .collect())
    }

    /// Stat file/directory `p` at this revision.
    pub async fn stat(&self, p: &str) -> Result<VcMetadata> {
        let resolved = self.resolve(p)?;
        let mut args = BTreeMap::new();
        args.insert("path".to_string(), Value::String(resolved));
        let val = self.call_async("stat", args).await?;
        Ok(VcMetadata {
            kind: val["kind"].as_str().unwrap_or("").to_string(),
            size: val["size"].as_u64().unwrap_or(0),
            executable: val["executable"].as_bool().unwrap_or(false),
        })
    }

    /// Compute unified diff between revisions `a` and `b` scoped to this repository/root.
    pub async fn diff(&self, a: &str, b: &str) -> Result<String> {
        let mut args = BTreeMap::new();
        args.insert("a".to_string(), Value::String(a.to_string()));
        args.insert("b".to_string(), Value::String(b.to_string()));
        let val = self.call_async("diff", args).await?;
        val.as_str()
            .map(ToString::to_string)
            .ok_or_else(|| TineError::Host("expected string from vc.diff".into()))
    }

    /// Search server-side trigram/regex index for `regex`, optionally filtered to `paths`.
    pub async fn search(&self, regex: &str, paths: Option<Vec<String>>) -> Result<Vec<SearchHit>> {
        let mut args = BTreeMap::new();
        args.insert("regex".to_string(), Value::String(regex.to_string()));
        let paths_val = match paths {
            Some(ps) => {
                let mut resolved_ps = Vec::with_capacity(ps.len());
                for p in ps {
                    resolved_ps.push(Value::String(self.resolve(&p)?));
                }
                Value::Array(resolved_ps)
            }
            None => Value::Null,
        };
        args.insert("paths".to_string(), paths_val);
        let val = self.call_async("search", args).await?;
        let arr = val
            .as_array()
            .ok_or_else(|| TineError::Host("expected array from vc.search".into()))?;
        Ok(arr
            .iter()
            .map(|item| SearchHit {
                path: item["path"].as_str().unwrap_or("").to_string(),
                line_no: item["line_no"].as_u64().unwrap_or(0) as u32,
                text: item["text"].as_str().unwrap_or("").to_string(),
            })
            .collect())
    }

    /// Fetch revision history up to `limit` entries, optionally filtered to path `p`.
    pub async fn log(&self, p: Option<&str>, limit: u32) -> Result<Vec<LogEntry>> {
        let path_val = match p {
            Some(rel) => Value::String(self.resolve(rel)?),
            None => Value::Null,
        };
        let mut args = BTreeMap::new();
        args.insert("path".to_string(), path_val);
        args.insert("limit".to_string(), Value::Int(limit as i64));
        let val = self.call_async("log", args).await?;
        let arr = val
            .as_array()
            .ok_or_else(|| TineError::Host("expected array from vc.log".into()))?;
        Ok(arr
            .iter()
            .map(|item| LogEntry {
                seq: item["seq"].as_u64().unwrap_or(0),
                rev: item["rev"].as_str().unwrap_or("").to_string(),
                by: item["by"].as_str().unwrap_or("").to_string(),
                desc: item["desc"].as_str().unwrap_or("").to_string(),
                ts: item["ts"].as_u64().unwrap_or(0),
            })
            .collect())
    }

    /// Fetch line-by-line blame annotations for `p`.
    pub async fn blame(&self, p: &str) -> Result<Vec<BlameLine>> {
        let resolved = self.resolve(p)?;
        let mut args = BTreeMap::new();
        args.insert("path".to_string(), Value::String(resolved));
        let val = self.call_async("blame", args).await?;
        let arr = val
            .as_array()
            .ok_or_else(|| TineError::Host("expected array from vc.blame".into()))?;
        Ok(arr
            .iter()
            .map(|item| BlameLine {
                line_no: item["line_no"].as_u64().unwrap_or(0) as u32,
                main_seq: item["main_seq"].as_u64().unwrap_or(0),
                rev: item["rev"].as_str().unwrap_or("").to_string(),
                by: item["by"].as_str().unwrap_or("").to_string(),
            })
            .collect())
    }

    /// Fetch server diagnostics attached to `change_id`.
    pub async fn findings(&self, change_id: &str) -> Result<Vec<Diagnostic>> {
        let mut args = BTreeMap::new();
        args.insert("change_id".to_string(), Value::String(change_id.to_string()));
        let val = self.call_async("findings", args).await?;
        let arr = val
            .as_array()
            .ok_or_else(|| TineError::Host("expected array from vc.findings".into()))?;
        Ok(arr
            .iter()
            .map(|item| Diagnostic {
                path: item["path"].as_str().unwrap_or("").to_string(),
                start_line: item["start_line"].as_u64().unwrap_or(0) as u32,
                end_line: item["end_line"].as_u64().unwrap_or(0) as u32,
                severity: item["severity"].as_str().unwrap_or("").to_string(),
                rule_id: item["rule_id"].as_str().unwrap_or("").to_string(),
                message: item["message"].as_str().unwrap_or("").to_string(),
            })
            .collect())
    }

    /// Fetch change review/conflict status for `change_id`.
    pub async fn status(&self, change_id: &str) -> Result<ChangeStatus> {
        let mut args = BTreeMap::new();
        args.insert("change_id".to_string(), Value::String(change_id.to_string()));
        let val = self.call_async("status", args).await?;
        let conflicts = val["conflicts"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();
        Ok(ChangeStatus {
            status: val["status"].as_str().unwrap_or("").to_string(),
            rev_id: val["rev_id"].as_str().unwrap_or("").to_string(),
            conflicts,
        })
    }

    /// Commit file edits on the server (Phase 2; requires writable `VcTree`).
    pub async fn commit(&self, req: CommitReq) -> Result<RevisionRef> {
        if !self.writable {
            return Err(TineError::PermissionDenied(
                "cannot commit using a read-only vc handle".into(),
            ));
        }
        let mut edits_json = Vec::with_capacity(req.edits.len());
        for edit in req.edits {
            let resolved = self.resolve(&edit.path)?;
            if path::is_protected_vc_path(&resolved) {
                return Err(TineError::PermissionDenied(format!(
                    "protected path `{resolved}` cannot be modified via cx.vc"
                )));
            }
            let mut m = BTreeMap::new();
            m.insert("path".to_string(), Value::String(resolved));
            m.insert(
                "content".to_string(),
                match edit.content {
                    Some(bytes) => encode_bytes(&bytes),
                    None => Value::Null,
                },
            );
            edits_json.push(Value::Object(m));
        }
        let mut args = BTreeMap::new();
        args.insert("base_rev".to_string(), Value::String(req.base_rev));
        args.insert("change_id".to_string(), Value::String(req.change_id));
        args.insert(
            "expected_change_rev".to_string(),
            Value::String(req.expected_change_rev),
        );
        args.insert("edits".to_string(), Value::Array(edits_json));
        args.insert("description".to_string(), Value::String(req.description));
        let val = self.call_async("commit", args).await?;
        Ok(RevisionRef {
            change_id: val["change_id"].as_str().unwrap_or("").to_string(),
            rev_id: val["rev_id"].as_str().unwrap_or("").to_string(),
        })
    }

    /// Trigger server-side checks on `change_id` (Phase 2).
    pub async fn check(&self, change_id: &str, affected: bool) -> Result<CheckRun> {
        let mut args = BTreeMap::new();
        args.insert("change_id".to_string(), Value::String(change_id.to_string()));
        args.insert("affected".to_string(), Value::Bool(affected));
        let val = self.call_async("check", args).await?;
        let action_result_ids = val["action_result_ids"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();
        Ok(CheckRun {
            passed: val["passed"].as_bool().unwrap_or(false),
            action_result_ids,
        })
    }

    /// Submit `change_id` for server-side landing (Phase 2; requires writable `VcTree`).
    pub async fn submit(
        &self,
        change_id: &str,
        expected_rev: &str,
        stack: bool,
    ) -> Result<SubmitStatus> {
        if !self.writable {
            return Err(TineError::PermissionDenied(
                "cannot submit using a read-only vc handle".into(),
            ));
        }
        let mut args = BTreeMap::new();
        args.insert("change_id".to_string(), Value::String(change_id.to_string()));
        args.insert(
            "expected_rev".to_string(),
            Value::String(expected_rev.to_string()),
        );
        args.insert("stack".to_string(), Value::Bool(stack));
        let val = self.call_async("submit", args).await?;
        Ok(SubmitStatus {
            state: val["state"].as_str().unwrap_or("").to_string(),
            main_seq: val["main_seq"].as_u64(),
        })
    }
}
