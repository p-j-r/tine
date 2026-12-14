use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tine_bc::Reg;
use tine_std::TineError;
use tine_std::json::Value as JsonValue;

use crate::error::{HostCallRequest, LimitKind, VmError, VmLimits};
use crate::value::{CapId, HeapId, Place, Value};

/// Opaque capability entry inside [`CapTable`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapEntry {
    Cx {
        repo: CapId,
        work: CapId,
        agents: CapId,
        judge: CapId,
        exec: CapId,
        transcript: CapId,
        clock: CapId,
        rand: CapId,
        vc: CapId,
    },
    Dir {
        capability: String,
        root: String,
        writable: bool,
        max_host_calls: Option<u64>,
        host_calls_used: u64,
    },
    FileCap {
        capability: String,
        root: String,
        path: String,
        writable: bool,
        max_host_calls: Option<u64>,
        host_calls_used: u64,
    },
    Agents {
        max_host_calls: Option<u64>,
        host_calls_used: u64,
    },
    Judge {
        max_host_calls: Option<u64>,
        host_calls_used: u64,
    },
    Exec {
        allowed: bool,
        max_host_calls: Option<u64>,
        host_calls_used: u64,
    },
    Transcript {
        max_host_calls: Option<u64>,
        host_calls_used: u64,
    },
    Clock {
        max_host_calls: Option<u64>,
        host_calls_used: u64,
    },
    Rand {
        max_host_calls: Option<u64>,
        host_calls_used: u64,
    },
    AgentHandle {
        id: String,
    },
    Vc {
        max_host_calls: Option<u64>,
        host_calls_used: u64,
    },
    VcRepo {
        repo: String,
        writable: bool,
        max_host_calls: Option<u64>,
        host_calls_used: u64,
    },
    VcTree {
        repo: String,
        rev: String,
        root: String,
        writable: bool,
        max_host_calls: Option<u64>,
        host_calls_used: u64,
    },
}

impl CapEntry {
    pub fn cap_name(&self) -> &str {
        match self {
            Self::Cx { .. } => "cx",
            Self::Dir { capability, .. } | Self::FileCap { capability, .. } => capability.as_str(),
            Self::Agents { .. } | Self::AgentHandle { .. } => "agents",
            Self::Judge { .. } => "judge",
            Self::Exec { .. } => "exec",
            Self::Transcript { .. } => "transcript",
            Self::Clock { .. } => "clock",
            Self::Rand { .. } => "rand",
            Self::Vc { .. } | Self::VcRepo { .. } | Self::VcTree { .. } => "vc",
        }
    }
}

/// VM capability handle table enforcing opacity, attenuation, and per-capability host-call budgets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapTable {
    pub entries: Vec<CapEntry>,
    pub root_cx: CapId,
    pub calls_by_capability: BTreeMap<String, u64>,
}

impl CapTable {
    /// Allocates root capability handles enabled by `profile`, storing [`CapId::DISABLED`]
    /// for omitted slots inside [`CapEntry::Cx`].
    pub fn new_with_profile(
        profile: tine_proto::CapProfile,
        allow_exec: bool,
        limits: &VmLimits,
    ) -> Self {
        let mut table = Self {
            entries: Vec::with_capacity(10),
            root_cx: CapId(0),
            calls_by_capability: BTreeMap::new(),
        };
        let cap_limit = |name: &str| limits.max_host_calls_per_cap.get(name).copied();
        let repo = if profile.has(tine_proto::CapProfile::REPO) {
            table.alloc(CapEntry::Dir {
                capability: "repo".to_string(),
                root: ".".to_string(),
                writable: false,
                max_host_calls: cap_limit("repo"),
                host_calls_used: 0,
            })
        } else {
            CapId::DISABLED
        };
        let work = if profile.has(tine_proto::CapProfile::WORK) {
            table.alloc(CapEntry::Dir {
                capability: "work".to_string(),
                root: ".".to_string(),
                writable: true,
                max_host_calls: cap_limit("work"),
                host_calls_used: 0,
            })
        } else {
            CapId::DISABLED
        };
        let agents = if profile.has(tine_proto::CapProfile::AGENTS) {
            table.alloc(CapEntry::Agents {
                max_host_calls: cap_limit("agents"),
                host_calls_used: 0,
            })
        } else {
            CapId::DISABLED
        };
        let judge = if profile.has(tine_proto::CapProfile::JUDGE) {
            table.alloc(CapEntry::Judge {
                max_host_calls: cap_limit("judge"),
                host_calls_used: 0,
            })
        } else {
            CapId::DISABLED
        };
        let exec = if profile.has(tine_proto::CapProfile::EXEC) {
            table.alloc(CapEntry::Exec {
                allowed: allow_exec,
                max_host_calls: cap_limit("exec"),
                host_calls_used: 0,
            })
        } else {
            CapId::DISABLED
        };
        let transcript = if profile.has(tine_proto::CapProfile::TRANSCRIPT) {
            table.alloc(CapEntry::Transcript {
                max_host_calls: cap_limit("transcript"),
                host_calls_used: 0,
            })
        } else {
            CapId::DISABLED
        };
        let clock = if profile.has(tine_proto::CapProfile::CLOCK) {
            table.alloc(CapEntry::Clock {
                max_host_calls: cap_limit("clock"),
                host_calls_used: 0,
            })
        } else {
            CapId::DISABLED
        };
        let rand = if profile.has(tine_proto::CapProfile::RAND) {
            table.alloc(CapEntry::Rand {
                max_host_calls: cap_limit("rand"),
                host_calls_used: 0,
            })
        } else {
            CapId::DISABLED
        };
        let vc = if profile.has(tine_proto::CapProfile::VC) {
            table.alloc(CapEntry::Vc {
                max_host_calls: cap_limit("vc"),
                host_calls_used: 0,
            })
        } else {
            CapId::DISABLED
        };
        let root_cx = table.alloc(CapEntry::Cx {
            repo,
            work,
            agents,
            judge,
            exec,
            transcript,
            clock,
            rand,
            vc,
        });
        table.root_cx = root_cx;
        table
    }

    pub fn new(allow_exec: bool, limits: &VmLimits) -> Self {
        Self::new_with_profile(tine_proto::CapProfile::ALL, allow_exec, limits)
    }

    pub fn alloc(&mut self, entry: CapEntry) -> CapId {
        let id = CapId(self.entries.len() as u32);
        self.entries.push(entry);
        id
    }

    pub fn get(&self, id: CapId) -> Result<&CapEntry, VmError> {
        self.entries
            .get(id.0 as usize)
            .ok_or_else(|| VmError::InvalidBytecode(format!("invalid CapId({})", id.0)))
    }

    pub fn get_mut(&mut self, id: CapId) -> Result<&mut CapEntry, VmError> {
        self.entries
            .get_mut(id.0 as usize)
            .ok_or_else(|| VmError::InvalidBytecode(format!("invalid CapId({})", id.0)))
    }

    /// Reads a field from `Cx` (`cx.repo`, `cx.work`, etc.).
    pub fn get_cx_field(&self, id: CapId, field: &str) -> Result<Value, VmError> {
        let CapEntry::Cx {
            repo,
            work,
            agents,
            judge,
            exec,
            transcript,
            clock,
            rand,
            vc,
        } = self.get(id)?
        else {
            return Err(VmError::InvalidBytecode(format!(
                "expected Cx capability at CapId({})",
                id.0
            )));
        };
        let child = match field {
            "repo" => *repo,
            "work" => *work,
            "agents" => *agents,
            "judge" => *judge,
            "exec" => *exec,
            "transcript" => *transcript,
            "clock" => *clock,
            "rand" => *rand,
            "vc" => *vc,
            other => {
                return Err(VmError::InvalidBytecode(format!(
                    "unknown Cx field `{other}`"
                )));
            }
        };
        if child == CapId::DISABLED {
            return Err(VmError::InvalidBytecode(format!(
                "capability `cx.{field}` is disabled in this VM profile"
            )));
        }
        Ok(Value::Cap(child))
    }

    /// Checks and charges one host call against both per-capability and per-handle budgets.
    pub fn charge_host_call(
        &mut self,
        cap_id: Option<CapId>,
        cap_name: &str,
        limits: &VmLimits,
    ) -> Result<(), VmError> {
        let used_for_cap = self.calls_by_capability.get(cap_name).copied().unwrap_or(0);
        if let Some(&cap_max) = limits.max_host_calls_per_cap.get(cap_name)
            && used_for_cap >= cap_max
        {
            return Err(VmError::Limit(LimitKind::HostCalls));
        }

        if let Some(cid) = cap_id {
            match self.get_mut(cid)? {
                CapEntry::Dir {
                    max_host_calls,
                    host_calls_used,
                    ..
                }
                | CapEntry::FileCap {
                    max_host_calls,
                    host_calls_used,
                    ..
                }
                | CapEntry::Agents {
                    max_host_calls,
                    host_calls_used,
                }
                | CapEntry::Judge {
                    max_host_calls,
                    host_calls_used,
                }
                | CapEntry::Exec {
                    max_host_calls,
                    host_calls_used,
                    ..
                }
                | CapEntry::Transcript {
                    max_host_calls,
                    host_calls_used,
                }
                | CapEntry::Clock {
                    max_host_calls,
                    host_calls_used,
                }
                | CapEntry::Rand {
                    max_host_calls,
                    host_calls_used,
                }
                | CapEntry::Vc {
                    max_host_calls,
                    host_calls_used,
                }
                | CapEntry::VcRepo {
                    max_host_calls,
                    host_calls_used,
                    ..
                }
                | CapEntry::VcTree {
                    max_host_calls,
                    host_calls_used,
                    ..
                } => {
                    if let Some(limit) = *max_host_calls
                        && *host_calls_used >= limit
                    {
                        return Err(VmError::Limit(LimitKind::HostCalls));
                    }
                    *host_calls_used += 1;
                }
                CapEntry::Cx { .. } | CapEntry::AgentHandle { .. } => {}
            }
        }

        self.calls_by_capability
            .insert(cap_name.to_string(), used_for_cap + 1);
        Ok(())
    }
}

/// Continuation metadata stored when the VM is suspended awaiting [`HostCallReply`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PendingHostCall {
    pub dst: Reg,
    pub request: HostCallRequest,
    pub cap_id: Option<CapId>,
    pub kind: PendingHostCallKind,
}

/// Specific host-call continuation decoder kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PendingHostCallKind {
    DirGlob,
    DirReadToString,
    DirRead,
    DirMetadata,
    DirExists,
    DirReadDir,
    DirFile {
        capability: String,
        root: String,
        path: String,
        writable: bool,
        max_host_calls: Option<u64>,
    },
    DirSubdir {
        capability: String,
        root: String,
        writable: bool,
        max_host_calls: Option<u64>,
    },
    Unit,
    FileReadToString,
    FileRead,
    AgentsSpawn,
    AgentsWait,
    AgentsJoinAll {
        count: usize,
    },
    AgentsJoinAny {
        remaining_handles: Vec<CapId>,
    },
    JudgeAsk,
    ExecRun,
    TranscriptRead,
    TranscriptPropose,
    ClockNow,
    RandU64,
    RandRange,
    RandShuffle {
        rand_cap_id: CapId,
        slice_place: Place,
        i: usize,
        len: usize,
    },
    VcRepo {
        repo: String,
        max_host_calls: Option<u64>,
    },
    VcAt {
        repo: String,
        rev: String,
        writable: bool,
        max_host_calls: Option<u64>,
    },
    VcSubdir {
        repo: String,
        rev: String,
        root: String,
        writable: bool,
        max_host_calls: Option<u64>,
    },
    VcRead,
    VcList,
    VcStat,
    VcDiff,
    VcSearch,
    VcLog,
    VcBlame,
    VcFindings,
    VcStatus,
    VcCommit,
    VcCheck,
    VcSubmit,
    JoinCapReply {
        future_id: HeapId,
        join_frame_idx: usize,
        inner: Box<PendingHostCallKind>,
    },
    JudgeCheckCommand,
    TranscriptStats,
}

/// Helper to decode `u64` from JSON `Int` or decimal `String` (matching `tine_std::cx::decode_u64`).
pub fn decode_host_u64(val: &JsonValue) -> Result<u64, TineError> {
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

/// Helper to decode byte array from JSON array (matching `tine_std::cx::decode_bytes`).
pub fn decode_host_bytes(val: &JsonValue) -> Result<Vec<u8>, TineError> {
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
