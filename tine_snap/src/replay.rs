use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tine_std::TineError;
use tine_std::host::{HostBackend, HostCallLog, HostCallRecord, HostRequest, ReplayHost};
use tine_std::json::{Value as JsonValue, to_string as json_to_string};
use tine_vm::error::{HostCallReply, HostCallRequest, VmOutcome};
use tine_vm::vm::Vm;

use crate::error::SnapError;

/// Canonical `kind` tag identifying line-1 provenance headers in JSONL replay logs.
pub const REPLAY_HEADER_KIND: &str = "tine_replay_header";
/// Current supported provenance header schema version.
pub const REPLAY_HEADER_VERSION: u32 = 1;

/// Provenance header emitted as line 1 of a headered JSONL replay log.
///
/// Intentionally omits `"capability"` so line 1 is unambiguously discriminated
/// from [`HostCallRecord`] JSON lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayLogHeader {
    pub kind: String,
    pub version: u32,
    pub tine_version: String,
    pub source_hash: String,
    pub bytecode_hash: String,
    pub profile: String,
    pub allow_exec: bool,
}

impl ReplayLogHeader {
    /// Creates a new V1 [`ReplayLogHeader`] with canonical `kind` and `version`.
    pub fn new(
        tine_version: impl Into<String>,
        source_hash: impl Into<String>,
        bytecode_hash: impl Into<String>,
        profile: impl Into<String>,
        allow_exec: bool,
    ) -> Self {
        Self {
            kind: REPLAY_HEADER_KIND.to_string(),
            version: REPLAY_HEADER_VERSION,
            tine_version: tine_version.into(),
            source_hash: source_hash.into(),
            bytecode_hash: bytecode_hash.into(),
            profile: profile.into(),
            allow_exec,
        }
    }
}

fn validate_header(header: &ReplayLogHeader) -> Result<(), SnapError> {
    if header.kind != REPLAY_HEADER_KIND {
        return Err(SnapError::Replay(format!(
            "invalid replay log header kind {:?} (expected {:?})",
            header.kind, REPLAY_HEADER_KIND
        )));
    }
    if header.version != REPLAY_HEADER_VERSION {
        return Err(SnapError::Replay(format!(
            "unsupported replay log header version {} (expected {})",
            header.version, REPLAY_HEADER_VERSION
        )));
    }
    Ok(())
}

fn append_replay_records(out: &mut String, log: &HostCallLog) -> Result<(), SnapError> {
    for (idx, record) in log.records.iter().enumerate() {
        let line = serde_json::to_string(record).map_err(|e| {
            SnapError::Replay(format!("failed to serialize replay record {idx}: {e}"))
        })?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(())
}

fn is_header_json_object(value: &serde_json::Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    obj.get("kind").and_then(serde_json::Value::as_str) == Some(REPLAY_HEADER_KIND)
        && !obj.contains_key("capability")
}

fn try_parse_header_line(
    trimmed: &str,
    line_no: usize,
) -> Result<Option<ReplayLogHeader>, SnapError> {
    let value: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|e| SnapError::Replay(format!("invalid JSONL record at line {line_no}: {e}")))?;
    if !is_header_json_object(&value) {
        return Ok(None);
    }
    let header: ReplayLogHeader = serde_json::from_str(trimmed).map_err(|e| {
        SnapError::Replay(format!("invalid replay log header at line {line_no}: {e}"))
    })?;
    validate_header(&header)?;
    Ok(Some(header))
}

fn parse_record_line(trimmed: &str, line_no: usize) -> Result<HostCallRecord, SnapError> {
    serde_json::from_str::<HostCallRecord>(trimmed).map_err(|e| {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed)
            && is_header_json_object(&value)
        {
            return SnapError::Replay(format!(
                "unexpected replay log header at line {line_no}: header is only allowed on the first line"
            ));
        }
        SnapError::Replay(format!("invalid JSONL record at line {line_no}: {e}"))
    })
}

/// Serializes a [`HostCallLog`] into deterministic newline-delimited JSONL (headerless).
pub fn write_replay_jsonl(log: &HostCallLog) -> Result<String, SnapError> {
    let mut out = String::new();
    append_replay_records(&mut out, log)?;
    Ok(out)
}

/// Serializes a line-1 [`ReplayLogHeader`] followed by all records in `log` into
/// deterministic newline-delimited JSONL.
pub fn write_replay_jsonl_with_header(
    header: &ReplayLogHeader,
    log: &HostCallLog,
) -> Result<String, SnapError> {
    validate_header(header)?;
    let header_line = serde_json::to_string(header)
        .map_err(|e| SnapError::Replay(format!("failed to serialize replay header: {e}")))?;
    let mut out = String::with_capacity(header_line.len() + 1);
    out.push_str(&header_line);
    out.push('\n');
    append_replay_records(&mut out, log)?;
    Ok(out)
}

/// Parses a newline-delimited JSONL replay log, extracting an optional line-1
/// [`ReplayLogHeader`] if present.
///
/// Legacy headerless logs and empty logs return `(None, log)`.
pub fn read_replay_jsonl_with_header(
    jsonl: &str,
) -> Result<(Option<ReplayLogHeader>, HostCallLog), SnapError> {
    let mut header = None;
    let mut records = Vec::new();
    let mut saw_first_non_empty = false;

    for (idx, raw_line) in jsonl.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let line_no = idx + 1;

        if !saw_first_non_empty {
            saw_first_non_empty = true;
            if let Some(parsed_header) = try_parse_header_line(trimmed, line_no)? {
                header = Some(parsed_header);
                continue;
            }
        }

        records.push(parse_record_line(trimmed, line_no)?);
    }

    Ok((header, HostCallLog { records }))
}

/// Parses a newline-delimited JSONL replay log into a [`HostCallLog`].
///
/// If line 1 is a valid [`ReplayLogHeader`], it is validated and skipped so callers
/// reading headered logs continue to work seamlessly.
pub fn read_replay_jsonl(jsonl: &str) -> Result<HostCallLog, SnapError> {
    read_replay_jsonl_with_header(jsonl).map(|(_, log)| log)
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

    /// Parses JSONL (headerless or headered) and creates a [`ReplaySession`].
    pub fn from_jsonl(jsonl: &str) -> Result<Self, SnapError> {
        Ok(Self::new(read_replay_jsonl(jsonl)?))
    }

    /// Parses JSONL, returning any line-1 [`ReplayLogHeader`] alongside the [`ReplaySession`].
    pub fn from_jsonl_with_header(
        jsonl: &str,
    ) -> Result<(Option<ReplayLogHeader>, Self), SnapError> {
        let (header, log) = read_replay_jsonl_with_header(jsonl)?;
        Ok((header, Self::new(log)))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_header() -> ReplayLogHeader {
        ReplayLogHeader::new(
            "0.1.0",
            "blake3:1111111111111111111111111111111111111111111111111111111111111111",
            "blake3:2222222222222222222222222222222222222222222222222222222222222222",
            "wot",
            false,
        )
    }

    fn sample_log() -> HostCallLog {
        HostCallLog {
            records: vec![
                HostCallRecord {
                    capability: "clock".to_string(),
                    method: "now".to_string(),
                    args: JsonValue::Null,
                    result: Ok(JsonValue::Int(1_700_000_000)),
                },
                HostCallRecord {
                    capability: "repo".to_string(),
                    method: "read_to_string".to_string(),
                    args: JsonValue::String("missing.txt".to_string()),
                    result: Err(TineError::NotFound("missing.txt".to_string())),
                },
            ],
        }
    }

    #[test]
    fn headered_jsonl_roundtrip_empty_and_non_empty() {
        let header = sample_header();
        assert_eq!(header.kind, REPLAY_HEADER_KIND);
        assert_eq!(header.version, REPLAY_HEADER_VERSION);

        // Empty records round-trip
        let empty_log = HostCallLog::default();
        let empty_jsonl =
            write_replay_jsonl_with_header(&header, &empty_log).expect("write empty headered");
        let empty_lines: Vec<&str> = empty_jsonl.lines().collect();
        assert_eq!(empty_lines.len(), 1);
        let header_json: serde_json::Value =
            serde_json::from_str(empty_lines[0]).expect("header line valid JSON");
        assert!(
            !header_json.as_object().unwrap().contains_key("capability"),
            "header line must omit 'capability'"
        );
        assert_eq!(header_json["kind"], "tine_replay_header");
        assert_eq!(header_json["version"], 1);

        let (parsed_hdr, parsed_empty) =
            read_replay_jsonl_with_header(&empty_jsonl).expect("read empty headered");
        assert_eq!(parsed_hdr, Some(header.clone()));
        assert_eq!(parsed_empty, empty_log);

        // Non-empty records round-trip + leading/trailing blank lines + CRLF
        let log = sample_log();
        let jsonl = write_replay_jsonl_with_header(&header, &log).expect("write headered");
        assert_eq!(jsonl.lines().count(), 1 + log.records.len());

        let (parsed_hdr, parsed_log) =
            read_replay_jsonl_with_header(&jsonl).expect("read headered");
        assert_eq!(parsed_hdr, Some(header.clone()));
        assert_eq!(parsed_log, log);

        let padded_crlf = format!("\r\n{}\r\n", jsonl.replace('\n', "\r\n"));
        let (padded_hdr, padded_log) =
            read_replay_jsonl_with_header(&padded_crlf).expect("read padded CRLF headered");
        assert_eq!(padded_hdr, Some(header));
        assert_eq!(padded_log, log);
    }

    #[test]
    fn headerless_legacy_and_empty_jsonl_return_none_header() {
        assert_eq!(
            read_replay_jsonl_with_header("").expect("empty"),
            (None, HostCallLog::default())
        );
        assert_eq!(
            read_replay_jsonl_with_header("   \n\t\r\n").expect("whitespace-only"),
            (None, HostCallLog::default())
        );

        let log = sample_log();
        let legacy_jsonl = write_replay_jsonl(&log).expect("write legacy");
        let (hdr, parsed_log) =
            read_replay_jsonl_with_header(&legacy_jsonl).expect("read legacy with header fn");
        assert_eq!(hdr, None);
        assert_eq!(parsed_log, log);

        // Record containing "kind": "tine_replay_header" inside args or alongside "capability"
        // must still be treated as a HostCallRecord, not a header.
        let with_kind_and_cap =
            "{\"kind\":\"tine_replay_header\",\"capability\":\"clock\",\"method\":\"now\",\"args\":null,\"result\":{\"Ok\":1}}\n";
        let (hdr2, parsed2) =
            read_replay_jsonl_with_header(with_kind_and_cap).expect("record with kind+capability");
        assert_eq!(hdr2, None);
        assert_eq!(parsed2.records.len(), 1);
        assert_eq!(parsed2.records[0].capability, "clock");
    }

    #[test]
    fn read_replay_jsonl_and_replay_session_skip_valid_header() {
        let header = ReplayLogHeader {
            kind: REPLAY_HEADER_KIND.to_string(),
            version: REPLAY_HEADER_VERSION,
            tine_version: "0.2.0".to_string(),
            source_hash: "blake3:aa".to_string(),
            bytecode_hash: "blake3:bb".to_string(),
            profile: "local".to_string(),
            allow_exec: true,
        };
        let empty_jsonl =
            write_replay_jsonl_with_header(&header, &HostCallLog::default()).unwrap();
        assert_eq!(
            read_replay_jsonl(&empty_jsonl).expect("read_replay_jsonl empty headered"),
            HostCallLog::default()
        );

        let log = sample_log();
        let jsonl = write_replay_jsonl_with_header(&header, &log).unwrap();
        assert_eq!(
            read_replay_jsonl(&jsonl).expect("read_replay_jsonl headered"),
            log
        );

        let session = ReplaySession::from_jsonl(&jsonl).expect("ReplaySession::from_jsonl");
        assert_eq!(session.len(), log.records.len());
        assert_eq!(session.log(), log);

        let (sess_hdr, sess2) =
            ReplaySession::from_jsonl_with_header(&jsonl).expect("from_jsonl_with_header");
        assert_eq!(sess_hdr, Some(header));
        assert_eq!(sess2.log(), log);
    }

    #[test]
    fn rejects_invalid_header_version_missing_fields_and_malformed_json() {
        let log = sample_log();

        // Unsupported version / wrong kind rejected by writer
        let mut bad_ver = sample_header();
        bad_ver.version = 2;
        assert!(matches!(
            write_replay_jsonl_with_header(&bad_ver, &log),
            Err(SnapError::Replay(msg)) if msg.contains("unsupported replay log header version 2")
        ));

        let mut bad_kind = sample_header();
        bad_kind.kind = "wrong_kind".to_string();
        assert!(matches!(
            write_replay_jsonl_with_header(&bad_kind, &log),
            Err(SnapError::Replay(msg)) if msg.contains("invalid replay log header kind")
        ));

        // Unsupported version on read (version 0, 2, 99)
        for v in [0u32, 2, 99] {
            let line = format!(
                "{{\"kind\":\"tine_replay_header\",\"version\":{v},\"tine_version\":\"0.1.0\",\"source_hash\":\"blake3:a\",\"bytecode_hash\":\"blake3:b\",\"profile\":\"wot\",\"allow_exec\":false}}\n"
            );
            assert!(
                matches!(
                    read_replay_jsonl_with_header(&line),
                    Err(SnapError::Replay(msg)) if msg.contains("unsupported replay log header version")
                ),
                "expected version {v} to be rejected"
            );
            assert!(matches!(
                read_replay_jsonl(&line),
                Err(SnapError::Replay(_))
            ));
        }

        // Missing required fields on header line
        let missing_fields_cases = [
            "{\"kind\":\"tine_replay_header\"}\n",
            "{\"kind\":\"tine_replay_header\",\"version\":1,\"tine_version\":\"0.1.0\",\"source_hash\":\"s\",\"bytecode_hash\":\"b\",\"profile\":\"wot\"}\n",
            "{\"kind\":\"tine_replay_header\",\"version\":1,\"source_hash\":\"s\",\"bytecode_hash\":\"b\",\"profile\":\"wot\",\"allow_exec\":false}\n",
            "{\"kind\":\"tine_replay_header\",\"version\":1,\"tine_version\":\"0.1.0\",\"bytecode_hash\":\"b\",\"profile\":\"wot\",\"allow_exec\":false}\n",
            "{\"kind\":\"tine_replay_header\",\"version\":1,\"tine_version\":\"0.1.0\",\"source_hash\":\"s\",\"profile\":\"wot\",\"allow_exec\":false}\n",
            "{\"kind\":\"tine_replay_header\",\"version\":1,\"tine_version\":\"0.1.0\",\"source_hash\":\"s\",\"bytecode_hash\":\"b\",\"allow_exec\":false}\n",
        ];
        for bad_line in missing_fields_cases {
            assert!(
                matches!(
                    read_replay_jsonl_with_header(bad_line),
                    Err(SnapError::Replay(msg)) if msg.contains("invalid replay log header at line 1")
                ),
                "expected missing-field header {bad_line} to fail"
            );
        }

        // Wrong field type in header
        let wrong_type = "{\"kind\":\"tine_replay_header\",\"version\":\"1\",\"tine_version\":\"0.1.0\",\"source_hash\":\"s\",\"bytecode_hash\":\"b\",\"profile\":\"wot\",\"allow_exec\":false}\n";
        assert!(matches!(
            read_replay_jsonl_with_header(wrong_type),
            Err(SnapError::Replay(msg)) if msg.contains("invalid replay log header at line 1")
        ));

        // Corrupt JSON on line 1
        let bad_json = "{\"kind\":\"tine_replay_header\",\"version\":1\n";
        assert!(matches!(
            read_replay_jsonl_with_header(bad_json),
            Err(SnapError::Replay(msg)) if msg.contains("line 1")
        ));

        // Misplaced header on line 2 (after a valid record or after a valid header)
        let valid_jsonl = write_replay_jsonl_with_header(&sample_header(), &log).unwrap();
        let header_line = valid_jsonl.lines().next().unwrap();
        let record_line = write_replay_jsonl(&log).unwrap();
        let misplaced = format!("{record_line}{header_line}\n");
        assert!(matches!(
            read_replay_jsonl_with_header(&misplaced),
            Err(SnapError::Replay(msg)) if msg.contains("unexpected replay log header")
        ));

        let duplicate_header = format!("{header_line}\n{header_line}\n");
        assert!(matches!(
            read_replay_jsonl_with_header(&duplicate_header),
            Err(SnapError::Replay(msg)) if msg.contains("unexpected replay log header at line 2")
        ));

        // Corrupt record on line 2 after valid header
        let corrupt_record = format!("{header_line}\nnot-json\n");
        assert!(matches!(
            read_replay_jsonl_with_header(&corrupt_record),
            Err(SnapError::Replay(msg)) if msg.contains("invalid JSONL record at line 2")
        ));
    }
}
