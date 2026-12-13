use std::sync::Mutex;

use tine_std::TineError;
use tine_std::host::{HostBackend, HostCallLog, HostCallRecord, HostRequest, ReplayHost};
use tine_std::json::{Value as JsonValue, to_string as json_to_string};
use tine_vm::error::{HostCallReply, HostCallRequest, VmOutcome};
use tine_vm::vm::Vm;

use crate::error::SnapError;

/// Serializes a [`HostCallLog`] into deterministic newline-delimited JSONL.
pub fn write_replay_jsonl(log: &HostCallLog) -> Result<String, SnapError> {
    let mut out = String::new();
    for (idx, record) in log.records.iter().enumerate() {
        let line = serde_json::to_string(record).map_err(|e| {
            SnapError::Replay(format!("failed to serialize replay record {idx}: {e}"))
        })?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

/// Parses a newline-delimited JSONL replay log into a [`HostCallLog`].
pub fn read_replay_jsonl(jsonl: &str) -> Result<HostCallLog, SnapError> {
    let mut records = Vec::new();
    for (idx, raw_line) in jsonl.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: HostCallRecord = serde_json::from_str(trimmed).map_err(|e| {
            SnapError::Replay(format!(
                "invalid JSONL record at line {}: {e}",
                idx + 1
            ))
        })?;
        records.push(rec);
    }
    Ok(HostCallLog { records })
}

/// Deterministic replay driver for stepping or running a [`Vm`] against a [`HostCallLog`].
pub struct ReplaySession {
    records: Vec<HostCallRecord>,
    cursor: Mutex<usize>,
}

impl ReplaySession {
    /// Creates a new replay session positioned at record `0`.
    pub fn new(log: HostCallLog) -> Self {
        Self {
            records: log.records,
            cursor: Mutex::new(0),
        }
    }

    /// Parses JSONL and creates a [`ReplaySession`].
    pub fn from_jsonl(jsonl: &str) -> Result<Self, SnapError> {
        Ok(Self::new(read_replay_jsonl(jsonl)?))
    }

    /// Returns the total number of records in the log.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` if the log has zero records.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Returns the index of the next unconsumed host-call record.
    pub fn cursor(&self) -> usize {
        *self.cursor.lock().expect("replay cursor lock")
    }

    /// Returns the number of unconsumed records remaining.
    pub fn remaining(&self) -> usize {
        let idx = self.cursor();
        self.records.len().saturating_sub(idx)
    }

    /// Returns `true` when every recorded host call has been replayed.
    pub fn is_exhausted(&self) -> bool {
        self.cursor() == self.records.len()
    }

    /// Returns all records in the session log.
    pub fn records(&self) -> &[HostCallRecord] {
        &self.records
    }

    /// Clones the full [`HostCallLog`].
    pub fn log(&self) -> HostCallLog {
        HostCallLog {
            records: self.records.clone(),
        }
    }

    /// Builds a [`ReplayHost`] containing the remaining unconsumed records.
    pub fn to_replay_host(&self) -> ReplayHost {
        let idx = self.cursor();
        ReplayHost::new(HostCallLog {
            records: self.records[idx..].to_vec(),
        })
    }

    /// Matches `req` against the next recorded call, advances the cursor, and returns the recorded reply.
    pub fn next_reply(&self, req: &HostCallRequest) -> Result<HostCallReply, SnapError> {
        let mut idx = self.cursor.lock().expect("replay cursor lock");
        let rec = self.records.get(*idx).ok_or_else(|| {
            SnapError::Replay(format!(
                "replay log exhausted at call {}.{}",
                req.capability, req.method
            ))
        })?;
        if rec.capability != req.capability || rec.method != req.method || rec.args != req.args {
            return Err(SnapError::Replay(format!(
                "replay mismatch at index {}: expected {}.{}({}), got {}.{}({})",
                *idx,
                rec.capability,
                rec.method,
                json_to_string(&rec.args),
                req.capability,
                req.method,
                json_to_string(&req.args),
            )));
        }
        *idx += 1;
        Ok(rec.result.clone())
    }

    /// Advances `vm` by one execution segment:
    /// - If `vm` is currently suspended on a host call, supplies the next recorded reply and resumes.
    /// - Otherwise runs `vm` until completion, panic, limit, or next host call suspension.
    pub fn step_vm(&self, vm: &mut Vm<'_>) -> Result<VmOutcome, SnapError> {
        if let Some(pending) = vm.pending_host_call.as_ref() {
            let reply = self.next_reply(&pending.request)?;
            Ok(vm.resume(reply))
        } else {
            Ok(vm.run())
        }
    }

    /// Drives `vm` until it finishes, panics, hits a limit, or errors, validating all host calls.
    pub fn run_vm(&self, vm: &mut Vm<'_>) -> Result<VmOutcome, SnapError> {
        loop {
            match self.step_vm(vm)? {
                VmOutcome::HostCall(_) => continue,
                outcome => return Ok(outcome),
            }
        }
    }
}

impl HostBackend for ReplaySession {
    fn call(&self, req: HostRequest) -> tine_std::Result<JsonValue> {
        let vm_req = HostCallRequest::from(req);
        match self.next_reply(&vm_req) {
            Ok(reply) => reply,
            Err(e) => Err(TineError::Host(e.to_string())),
        }
    }
}
