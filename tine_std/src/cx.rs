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

fn unwrap_bad_reply<T>(res: std::result::Result<T, crate::reply_schema::ReplyDecodeError>) -> T {
    match res {
        Ok(v) => v,
        Err(crate::reply_schema::ReplyDecodeError::BadReply(msg)) => {
            panic!("bad_reply: {msg}");
        }
        Err(crate::reply_schema::ReplyDecodeError::GuestError { message, .. }) => {
            panic!("bad_reply: unexpected guest error in reply payload: {message}");
        }
    }
}

fn unwrap_schema_result<T>(
    res: std::result::Result<T, crate::reply_schema::ReplyDecodeError>,
) -> Result<T> {
    match res {
        Ok(v) => Ok(v),
        Err(err @ crate::reply_schema::ReplyDecodeError::GuestError { .. }) => {
            Err(err.into_tine_error())
        }
        Err(crate::reply_schema::ReplyDecodeError::BadReply(msg)) => {
            panic!("bad_reply: {msg}");
        }
    }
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
        Ok(unwrap_bad_reply(crate::reply_schema::decode_dir_glob(
            self.capability,
            &val,
        )))
    }

    /// Read a UTF-8 file relative to this directory.
    pub async fn read_to_string(&self, rel_path: &str) -> Result<String> {
        let resolved = self.resolve(rel_path)?;
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("path".to_string(), Value::String(resolved));
        let val = self.call_async("read_to_string", Value::Object(args)).await?;
        Ok(unwrap_bad_reply(
            crate::reply_schema::decode_dir_read_to_string(self.capability, &val),
        ))
    }

    /// Read raw bytes from a file relative to this directory.
    pub async fn read(&self, rel_path: &str) -> Result<Vec<u8>> {
        let resolved = self.resolve(rel_path)?;
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("path".to_string(), Value::String(resolved));
        let val = self.call_async("read", Value::Object(args)).await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_dir_read(
            self.capability,
            &val,
        )))
    }

    /// Query file/directory metadata.
    pub async fn metadata(&self, rel_path: &str) -> Result<Metadata> {
        let resolved = self.resolve(rel_path)?;
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("path".to_string(), Value::String(resolved));
        let val = self.call_async("metadata", Value::Object(args)).await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_dir_metadata(
            self.capability,
            &val,
        )))
    }

    /// Check whether a path exists inside this directory.
    pub async fn exists(&self, rel_path: &str) -> Result<bool> {
        let resolved = self.resolve(rel_path)?;
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("path".to_string(), Value::String(resolved));
        let val = self.call_async("exists", Value::Object(args)).await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_dir_exists(
            self.capability,
            &val,
        )))
    }

    /// List immediate entries of a directory.
    pub async fn read_dir(&self, rel_path: &str) -> Result<Vec<DirEntry>> {
        let resolved = self.resolve(rel_path)?;
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("path".to_string(), Value::String(resolved));
        let val = self.call_async("read_dir", Value::Object(args)).await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_dir_read_dir(
            self.capability,
            &val,
        )))
    }

    /// Narrow access to a single file handle.
    pub async fn file(&self, rel_path: &str) -> Result<FileCap> {
        let resolved = self.resolve(rel_path)?;
        let mut args = BTreeMap::new();
        args.insert("root".to_string(), Value::String(self.root.clone()));
        args.insert("path".to_string(), Value::String(resolved.clone()));
        args.insert("writable".to_string(), Value::Bool(self.writable));
        let val = self.call_async("file", Value::Object(args)).await?;
        let decoded = unwrap_bad_reply(crate::reply_schema::decode_dir_file(
            self.capability,
            &val,
        ));
        Ok(FileCap {
            capability: self.capability,
            root: self.root.clone(),
            path: resolved,
            writable: self.writable && decoded.writable,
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
        let val = self.call_async("subdir", Value::Object(args)).await?;
        let decoded = unwrap_bad_reply(crate::reply_schema::decode_dir_subdir(
            self.capability,
            &val,
        ));
        Ok(Dir {
            capability: self.capability,
            root: resolved,
            writable: self.writable && decoded.writable,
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
        let val = self.call_async("write", Value::Object(args)).await?;
        unwrap_bad_reply(crate::reply_schema::decode_unit(
            self.capability,
            "write",
            &val,
        ));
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
        let val = self.call_async("write_bytes", Value::Object(args)).await?;
        unwrap_bad_reply(crate::reply_schema::decode_unit(
            self.capability,
            "write_bytes",
            &val,
        ));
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
        let val = self
            .call_async("create_dir_all", Value::Object(args))
            .await?;
        unwrap_bad_reply(crate::reply_schema::decode_unit(
            self.capability,
            "create_dir_all",
            &val,
        ));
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
        let val = self.call_async("remove_file", Value::Object(args)).await?;
        unwrap_bad_reply(crate::reply_schema::decode_unit(
            self.capability,
            "remove_file",
            &val,
        ));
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
        let val = self.call_async("rename", Value::Object(args)).await?;
        unwrap_bad_reply(crate::reply_schema::decode_unit(
            self.capability,
            "rename",
            &val,
        ));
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
        Ok(unwrap_bad_reply(
            crate::reply_schema::decode_dir_read_to_string(self.capability, &val),
        ))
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
        Ok(unwrap_bad_reply(crate::reply_schema::decode_dir_read(
            self.capability,
            &val,
        )))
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
            obj.insert("budget_microusd".to_string(), u64_to_wire_json(b));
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
            Ok(unwrap_bad_reply(crate::reply_schema::decode_agents_wait(
                &val,
            )))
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
        crate::reply_schema::decode_report("report", "from_json_value", v)
            .map_err(|e| TineError::Host(e.into_message()))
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
        let decoded = unwrap_bad_reply(crate::reply_schema::decode_agents_spawn(&val));
        Ok(AgentHandle {
            id: decoded.id,
            backend: Arc::clone(&self.backend),
        })
    }

    /// Send a follow-up message to a running child agent.
    pub async fn send(&self, handle: &AgentHandle, message: String) -> Result<()> {
        let mut args = BTreeMap::new();
        args.insert("id".to_string(), Value::String(handle.id.clone()));
        args.insert("message".to_string(), Value::String(message));
        let val = call_host_async(
            &self.backend,
            HostRequest {
                capability: "agents".to_string(),
                method: "send".to_string(),
                args: Value::Object(args),
            },
        )
        .await?;
        unwrap_bad_reply(crate::reply_schema::decode_unit("agents", "send", &val));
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
        Ok(unwrap_bad_reply(crate::reply_schema::decode_agents_wait(
            &val,
        )))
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
            Ok(val) => unwrap_bad_reply(crate::reply_schema::decode_agents_join_all(
                &val,
                Some(handles.len()),
            )),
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
        let decoded = unwrap_bad_reply(crate::reply_schema::decode_agents_join_any(
            &val,
            Some(handles.len()),
        ));
        let _completed = handles.remove(decoded.index);
        Ok((decoded.index, decoded.report, handles))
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

/// Question descriptor passed to [`Judge::ask`] or [`Judge::judge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JudgeQuestion {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub prompt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<Vec<String>>,
}

impl JudgeQuestion {
    pub fn noul(id: &str, prompt: &str) -> Self {
        Self {
            id: id.to_string(),
            kind: "noul".to_string(),
            prompt: prompt.to_string(),
            options: None,
        }
    }

    pub fn choice(id: &str, prompt: &str, options: Vec<String>) -> Self {
        Self {
            id: id.to_string(),
            kind: "choice".to_string(),
            prompt: prompt.to_string(),
            options: Some(options),
        }
    }

    pub fn score(id: &str, prompt: &str) -> Self {
        Self {
            id: id.to_string(),
            kind: "score".to_string(),
            prompt: prompt.to_string(),
            options: None,
        }
    }

    fn to_wire_value(&self) -> Value {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), Value::String(self.id.clone()));
        m.insert("type".to_string(), Value::String(self.kind.clone()));
        m.insert("prompt".to_string(), Value::String(self.prompt.clone()));
        if let Some(options) = &self.options {
            m.insert(
                "options".to_string(),
                Value::Array(options.iter().cloned().map(Value::String).collect()),
            );
        }
        Value::Object(m)
    }
}

/// Individual answer entry inside [`JudgeResponse`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JudgeAnswer {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub answer: Value,
    pub prob: f64,
    pub calibrated: bool,
}

impl JudgeAnswer {
    pub fn as_str(&self) -> Option<&str> {
        self.answer.as_str()
    }

    pub fn as_bool(&self) -> Option<bool> {
        self.answer.as_bool()
    }

    pub fn as_f64(&self) -> Option<f64> {
        self.answer.as_f64()
    }

    pub fn as_i64(&self) -> Option<i64> {
        self.answer.as_i64()
    }

    pub fn is_yes(&self) -> bool {
        matches!(&self.answer, Value::Bool(true))
            || matches!(&self.answer, Value::String(s) if s == "yes")
    }
}

/// Response returned by `cx.judge` evaluation methods.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JudgeResponse {
    pub answers: BTreeMap<String, JudgeAnswer>,
    pub calibrated: bool,
    pub backend: String,
    pub cached: bool,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<BTreeMap<String, Value>>,
}

impl JudgeResponse {
    pub fn get(&self, id: &str) -> Option<&JudgeAnswer> {
        self.answers.get(id)
    }

    pub fn all_yes(&self) -> bool {
        !self.answers.is_empty() && self.answers.values().all(JudgeAnswer::is_yes)
    }

    pub fn any_yes(&self) -> bool {
        self.answers.values().any(JudgeAnswer::is_yes)
    }

    pub fn len(&self) -> usize {
        self.answers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.answers.is_empty()
    }
}

/// Optional safety flags attached to [`CommandCheckResult`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandCheckMetadata {
    #[serde(default)]
    pub prompt_injection: Option<bool>,
    #[serde(default)]
    pub parse_error: Option<bool>,
}

/// Command safety classification returned by [`Judge::check_command`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandCheckResult {
    pub decision: String,
    pub allowed: bool,
    pub fast_path: bool,
    pub cached: bool,
    #[serde(default)]
    pub fail_closed: Option<bool>,
    pub latency_us: u64,
    #[serde(default)]
    pub reason: Option<Value>,
    #[serde(default)]
    pub metadata: Option<CommandCheckMetadata>,
}

impl CommandCheckResult {
    pub fn is_allowed(&self) -> bool {
        self.allowed
    }
}

/// System-1 judge capability (`cx.judge`).
pub struct Judge {
    backend: Arc<dyn HostBackend>,
}

impl Judge {
    async fn call_async(&self, method: &str, args: Value) -> Result<Value> {
        call_host_async(
            &self.backend,
            HostRequest {
                capability: "judge".to_string(),
                method: method.to_string(),
                args,
            },
        )
        .await
    }

    fn build_eval_args(
        input: Value,
        questions: Vec<JudgeQuestion>,
        opts: Option<BTreeMap<String, Value>>,
    ) -> Value {
        let mut args = BTreeMap::new();
        args.insert("input".to_string(), input);
        args.insert(
            "questions".to_string(),
            Value::Array(questions.iter().map(JudgeQuestion::to_wire_value).collect()),
        );
        if let Some(opts) = opts {
            args.insert("opts".to_string(), Value::Object(opts));
        }
        Value::Object(args)
    }

    /// Evaluate structured questions against `input`.
    pub async fn ask(
        &self,
        input: Value,
        questions: Vec<JudgeQuestion>,
        opts: Option<BTreeMap<String, Value>>,
    ) -> Result<JudgeResponse> {
        let val = self
            .call_async("ask", Self::build_eval_args(input, questions, opts))
            .await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_judge_reply(
            "ask", &val,
        )))
    }

    /// Alias for [`Judge::ask`].
    pub async fn judge(
        &self,
        input: Value,
        questions: Vec<JudgeQuestion>,
        opts: Option<BTreeMap<String, Value>>,
    ) -> Result<JudgeResponse> {
        let val = self
            .call_async("judge", Self::build_eval_args(input, questions, opts))
            .await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_judge_reply(
            "judge", &val,
        )))
    }

    /// Ask a single binary/noul question (`q1`) about `input`.
    pub async fn noul(
        &self,
        input: Value,
        prompt: &str,
        opts: Option<BTreeMap<String, Value>>,
    ) -> Result<JudgeResponse> {
        let val = self
            .call_async(
                "noul",
                Self::build_eval_args(input, vec![JudgeQuestion::noul("q1", prompt)], opts),
            )
            .await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_judge_reply(
            "noul", &val,
        )))
    }

    /// Ask a single multiple-choice question (`q1`) about `input`.
    pub async fn choice(
        &self,
        input: Value,
        prompt: &str,
        options: Vec<String>,
        opts: Option<BTreeMap<String, Value>>,
    ) -> Result<JudgeResponse> {
        let val = self
            .call_async(
                "choice",
                Self::build_eval_args(
                    input,
                    vec![JudgeQuestion::choice("q1", prompt, options)],
                    opts,
                ),
            )
            .await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_judge_reply(
            "choice", &val,
        )))
    }

    /// Ask a single scalar score question (`q1`) about `input`.
    pub async fn score(
        &self,
        input: Value,
        prompt: &str,
        opts: Option<BTreeMap<String, Value>>,
    ) -> Result<JudgeResponse> {
        let val = self
            .call_async(
                "score",
                Self::build_eval_args(input, vec![JudgeQuestion::score("q1", prompt)], opts),
            )
            .await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_judge_reply(
            "score", &val,
        )))
    }

    /// Check whether a shell `command` is allowed by host safety policy.
    pub async fn check_command(&self, command: &str) -> Result<CommandCheckResult> {
        let mut args = BTreeMap::new();
        args.insert("command".to_string(), Value::String(command.to_string()));
        let val = self.call_async("check_command", Value::Object(args)).await?;
        Ok(unwrap_bad_reply(
            crate::reply_schema::decode_judge_check_command(&val),
        ))
    }
}

/// Optional execution configuration passed to [`Exec::run`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecOpts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<BTreeMap<String, String>>,
}

impl ExecOpts {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cwd(mut self, cwd: &str) -> Self {
        self.cwd = Some(cwd.to_string());
        self
    }

    pub fn timeout_ms(mut self, ms: u64) -> Self {
        self.timeout_ms = Some(ms);
        self
    }

    pub fn env(mut self, k: &str, v: &str) -> Self {
        self.env
            .get_or_insert_with(BTreeMap::new)
            .insert(k.to_string(), v.to_string());
        self
    }

    fn to_wire_value(&self) -> Value {
        let mut m = BTreeMap::new();
        if let Some(cwd) = &self.cwd {
            m.insert("cwd".to_string(), Value::String(cwd.clone()));
        }
        if let Some(timeout_ms) = self.timeout_ms {
            m.insert("timeout_ms".to_string(), u64_to_wire_json(timeout_ms));
        }
        if let Some(env) = &self.env {
            let obj = env
                .iter()
                .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                .collect();
            m.insert("env".to_string(), Value::Object(obj));
        }
        Value::Object(m)
    }
}

/// Output from [`Exec::run`], [`Exec::bash`], or [`Exec::exec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecResult {
    pub job_id: String,
    pub status: i32,
    pub duration_ms: u64,
    pub output: String,
    pub lines: u64,
    pub truncated: bool,
    #[serde(default)]
    pub out_file: Option<String>,
    pub files_changed: Vec<String>,
}

impl ExecResult {
    pub fn success(&self) -> bool {
        self.status == 0
    }
}

/// Tier-1 command execution capability (`cx.exec`).
pub struct Exec {
    allowed: bool,
    backend: Arc<dyn HostBackend>,
}

impl Exec {
    async fn call_async(&self, method: &str, args: Value) -> Result<Value> {
        call_host_async(
            &self.backend,
            HostRequest {
                capability: "exec".to_string(),
                method: method.to_string(),
                args,
            },
        )
        .await
    }

    fn ensure_allowed(&self) -> Result<()> {
        if !self.allowed {
            return Err(TineError::PermissionDenied(
                "cx.exec is not granted at Tier 0".into(),
            ));
        }
        Ok(())
    }

    fn build_run_args(command: &str, opts: Option<ExecOpts>) -> Value {
        let mut args = BTreeMap::new();
        args.insert("command".to_string(), Value::String(command.to_string()));
        if let Some(opts) = opts {
            args.insert("opts".to_string(), opts.to_wire_value());
        }
        Value::Object(args)
    }

    /// Run a shell command in the host execution pool.
    pub async fn run(&self, command: &str, opts: Option<ExecOpts>) -> Result<ExecResult> {
        self.ensure_allowed()?;
        let val = self
            .call_async("run", Self::build_run_args(command, opts))
            .await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_exec_reply(
            "run", &val,
        )))
    }

    /// Alias for [`Exec::run`].
    pub async fn bash(&self, command: &str, opts: Option<ExecOpts>) -> Result<ExecResult> {
        self.ensure_allowed()?;
        let val = self
            .call_async("bash", Self::build_run_args(command, opts))
            .await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_exec_reply(
            "bash", &val,
        )))
    }

    /// Alias for [`Exec::run`].
    pub async fn exec(&self, command: &str, opts: Option<ExecOpts>) -> Result<ExecResult> {
        self.ensure_allowed()?;
        let val = self
            .call_async("exec", Self::build_run_args(command, opts))
            .await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_exec_reply(
            "exec", &val,
        )))
    }
}

/// Single conversation turn in a host transcript.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TranscriptTurn {
    pub id: String,
    pub role: String,
    pub parts: Vec<Value>,
}

impl TranscriptTurn {
    pub fn new(id: &str, role: &str, parts: Vec<Value>) -> Self {
        Self {
            id: id.to_string(),
            role: role.to_string(),
            parts,
        }
    }

    fn to_wire_value(&self) -> Value {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), Value::String(self.id.clone()));
        m.insert("role".to_string(), Value::String(self.role.clone()));
        m.insert("parts".to_string(), Value::Array(self.parts.clone()));
        Value::Object(m)
    }
}

/// Outcome of [`Transcript::propose_edits`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptProposeResult {
    pub status: String,
    pub sha256: String,
}

impl TranscriptProposeResult {
    pub fn is_adopted(&self) -> bool {
        self.status == "adopted"
    }
}

/// Token and prefix-cache impact metrics returned by [`Transcript::stats`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TranscriptStats {
    pub invalidated_tokens: u64,
    pub preserved_prefix_tokens: u64,
    pub estimated_recache_microusd: u64,
    pub stats: BTreeMap<String, Value>,
    pub formatted: String,
}

/// Transcript inspection, editing, and metrics capability (`cx.transcript`).
pub struct Transcript {
    backend: Arc<dyn HostBackend>,
}

impl Transcript {
    async fn call_async(&self, method: &str, args: Value) -> Result<Value> {
        call_host_async(
            &self.backend,
            HostRequest {
                capability: "transcript".to_string(),
                method: method.to_string(),
                args,
            },
        )
        .await
    }

    /// Read the current transcript turns from the host.
    pub async fn read(&self) -> Result<Vec<TranscriptTurn>> {
        let val = self
            .call_async("read", Value::Object(BTreeMap::new()))
            .await?;
        Ok(unwrap_bad_reply(
            crate::reply_schema::decode_transcript_read(&val),
        ))
    }

    /// Propose updated transcript turns to the host.
    pub async fn propose_edits(
        &self,
        arg: Vec<TranscriptTurn>,
    ) -> Result<TranscriptProposeResult> {
        let mut args = BTreeMap::new();
        args.insert(
            "arg".to_string(),
            Value::Array(arg.iter().map(TranscriptTurn::to_wire_value).collect()),
        );
        let val = self
            .call_async("propose_edits", Value::Object(args))
            .await?;
        unwrap_schema_result(crate::reply_schema::decode_transcript_propose_edits(&val))
    }

    /// Read prefix-cache and token invalidation statistics for the transcript.
    pub async fn stats(&self) -> Result<TranscriptStats> {
        let val = self
            .call_async("stats", Value::Object(BTreeMap::new()))
            .await?;
        Ok(unwrap_bad_reply(
            crate::reply_schema::decode_transcript_stats(&val),
        ))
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
        Ok(unwrap_bad_reply(crate::reply_schema::decode_clock_now(&val)))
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
        Ok(unwrap_bad_reply(crate::reply_schema::decode_rand_u64(&val)))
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
        Ok(unwrap_bad_reply(crate::reply_schema::decode_rand_range(
            &val,
            Some((low, high)),
        )))
    }

    /// Deterministically Fisher-Yates shuffle a mutable slice via recorded `rand.range` calls.
    pub async fn shuffle<T>(&self, items: &mut [T]) -> Result<()> {
        let len = items.len();
        if len <= 1 {
            return Ok(());
        }
        for i in (1..len).rev() {
            let r = self.range(0, (i + 1) as u64).await?;
            let j = usize::try_from(r)
                .unwrap_or_else(|_| panic!("bad_reply: rand.range: expected usize, got {r}"));
            items.swap(i, j);
        }
        Ok(())
    }
}

fn u64_to_wire_json(v: u64) -> Value {
    if let Ok(i) = i64::try_from(v) {
        Value::Int(i)
    } else {
        Value::String(v.to_string())
    }
}

fn encode_bytes(bytes: &[u8]) -> Value {
    Value::Array(bytes.iter().map(|b| Value::Int(i64::from(*b))).collect())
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

/// Current status of a Wot change returned by [`VcTree::status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeStatus {
    pub status: String,
    pub rev_id: String,
    pub conflicts: Vec<String>,
}

/// Server-side Wot version-control root capability (`cx.vc`).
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

    /// Select a Wot repository handle.
    pub async fn repo(&self, repo: &str) -> Result<VcRepo> {
        let mut args = BTreeMap::new();
        args.insert("repo".to_string(), Value::String(repo.to_string()));
        let val = self.call_async("repo", Value::Object(args)).await?;
        let decoded = unwrap_bad_reply(crate::reply_schema::decode_vc_repo(&val));
        Ok(VcRepo {
            repo: decoded.repo.unwrap_or_else(|| repo.to_string()),
            writable: decoded.writable,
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

    /// Bind this repository handle to a Wot revision selector (`main@tip`, `main@<n>`, `rev:<blake3>`, `change:<uuid>`).
    pub async fn at(&self, rev: &str) -> Result<VcTree> {
        let mut args = BTreeMap::new();
        args.insert("repo".to_string(), Value::String(self.repo.clone()));
        args.insert("rev".to_string(), Value::String(rev.to_string()));
        args.insert("writable".to_string(), Value::Bool(self.writable));
        let val = self.call_async("at", Value::Object(args)).await?;
        let decoded = unwrap_bad_reply(crate::reply_schema::decode_vc_at(&val));
        let resolved_rev = decoded.rev.unwrap_or_else(|| rev.to_string());
        let writable = self.writable && decoded.writable;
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
        let decoded = unwrap_bad_reply(crate::reply_schema::decode_vc_subdir(&val));
        let root = decoded.root.unwrap_or(resolved);
        let writable = self.writable && decoded.writable;
        Ok(VcTree {
            repo: self.repo.clone(),
            rev: self.rev.clone(),
            root,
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

    /// Read raw bytes of file `p` at this revision on the Wot server.
    pub async fn read(&self, p: &str) -> Result<Vec<u8>> {
        let resolved = self.resolve(p)?;
        let mut args = BTreeMap::new();
        args.insert("path".to_string(), Value::String(resolved));
        let val = self.call_async("read", args).await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_vc_read_bytes(
            &val,
        )))
    }

    /// List entries of directory `dir` at this revision.
    pub async fn list(&self, dir: &str) -> Result<Vec<VcDirEntry>> {
        let resolved = self.resolve(dir)?;
        let mut args = BTreeMap::new();
        args.insert("path".to_string(), Value::String(resolved));
        let val = self.call_async("list", args).await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_vc_list(&val)))
    }

    /// Stat file/directory `p` at this revision.
    pub async fn stat(&self, p: &str) -> Result<VcMetadata> {
        let resolved = self.resolve(p)?;
        let mut args = BTreeMap::new();
        args.insert("path".to_string(), Value::String(resolved));
        let val = self.call_async("stat", args).await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_vc_stat(&val)))
    }

    /// Compute unified diff between revisions `a` and `b` scoped to this repository/root.
    pub async fn diff(&self, a: &str, b: &str) -> Result<String> {
        let mut args = BTreeMap::new();
        args.insert("a".to_string(), Value::String(a.to_string()));
        args.insert("b".to_string(), Value::String(b.to_string()));
        let val = self.call_async("diff", args).await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_vc_diff(&val)))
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
        Ok(unwrap_bad_reply(crate::reply_schema::decode_vc_search(
            &val,
        )))
    }

    /// Fetch revision history up to `limit` entries, optionally filtered to path `p`.
    pub async fn log(&self, p: Option<&str>, limit: u32) -> Result<Vec<LogEntry>> {
        let path_val = match p {
            Some(rel) => Value::String(self.resolve(rel)?),
            None => Value::Null,
        };
        let mut args = BTreeMap::new();
        args.insert("path".to_string(), path_val);
        args.insert("limit".to_string(), Value::Int(i64::from(limit)));
        let val = self.call_async("log", args).await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_vc_log(&val)))
    }

    /// Fetch line-by-line blame annotations for `p`.
    pub async fn blame(&self, p: &str) -> Result<Vec<BlameLine>> {
        let resolved = self.resolve(p)?;
        let mut args = BTreeMap::new();
        args.insert("path".to_string(), Value::String(resolved));
        let val = self.call_async("blame", args).await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_vc_blame(
            &val,
        )))
    }

    /// Fetch server diagnostics attached to `change_id`.
    pub async fn findings(&self, change_id: &str) -> Result<Vec<Diagnostic>> {
        let mut args = BTreeMap::new();
        args.insert("change_id".to_string(), Value::String(change_id.to_string()));
        let val = self.call_async("findings", args).await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_vc_findings(
            &val,
        )))
    }

    /// Fetch change review/conflict status for `change_id`.
    pub async fn status(&self, change_id: &str) -> Result<ChangeStatus> {
        let mut args = BTreeMap::new();
        args.insert("change_id".to_string(), Value::String(change_id.to_string()));
        let val = self.call_async("status", args).await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_vc_status(
            &val,
        )))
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
        Ok(unwrap_bad_reply(crate::reply_schema::decode_vc_commit(
            &val,
        )))
    }

    /// Trigger server-side checks on `change_id` (Phase 2).
    pub async fn check(&self, change_id: &str, affected: bool) -> Result<CheckRun> {
        let mut args = BTreeMap::new();
        args.insert("change_id".to_string(), Value::String(change_id.to_string()));
        args.insert("affected".to_string(), Value::Bool(affected));
        let val = self.call_async("check", args).await?;
        Ok(unwrap_bad_reply(crate::reply_schema::decode_vc_check(
            &val,
        )))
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
        Ok(unwrap_bad_reply(crate::reply_schema::decode_vc_submit(
            &val,
        )))
    }
}
