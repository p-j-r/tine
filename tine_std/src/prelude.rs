//! Prelude imported by Tine programs (`use tine_std::prelude::*;`).

pub use crate::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
pub use crate::cx::{
    AgentHandle, Agents, BlameLine, ChangeStatus, CheckRun, Clock, CommitReq, Cx, Diagnostic, Dir,
    DirEntry, Exec, ExecResult, FileCap, Grant, JoinAllItem, JoinAnyItem, Judge, LogEntry,
    Metadata, Rand, Report, RevisionRef, SearchHit, SubmitStatus, Task, Transcript, Vc,
    VcDirEntry, VcEdit, VcMetadata, VcRepo, VcTree, Verdict, Verdicts, join_all, join_any,
};
pub use crate::error::{Result, TineError};
pub use crate::json::{TineJson, Value as JsonValue, from_json, from_json_str, to_json, to_json_string};
pub use crate::path::parent_dir;
pub use crate::regex::{Captures, Match, Regex};
pub use std::assert_matches;
