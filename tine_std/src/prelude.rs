//! Prelude imported by Tine programs (`use tine_std::prelude::*;`).

pub use crate::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
pub use crate::cx::{
    AgentHandle, Agents, BlameLine, ChangeStatus, CheckRun, Clock, CommandCheckMetadata,
    CommandCheckResult, CommitReq, Cx, Diagnostic, Dir, DirEntry, Exec, ExecOpts, ExecResult,
    FileCap, Grant, JoinAllItem, JoinAnyItem, Judge, JudgeAnswer, JudgeQuestion, JudgeResponse,
    LogEntry, Metadata, Rand, Report, RevisionRef, SearchHit, SubmitStatus, Task, Transcript,
    TranscriptProposeResult, TranscriptStats, TranscriptTurn, Vc, VcDirEntry, VcEdit, VcMetadata,
    VcRepo, VcTree, join_all, join_any,
};
pub use crate::error::{Result, TineError};
pub use crate::json::{TineJson, Value as JsonValue, from_json, from_json_str, to_json, to_json_string};
pub use crate::path::parent_dir;
pub use crate::regex::{Captures, Match, Regex};
pub use std::assert_matches;
