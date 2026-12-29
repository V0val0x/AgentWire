//! Embedded SQLite (WAL) implementation of `FlightRecorder` and `ReplayEngine`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use agentwire_core::{EventId, FlightEvent, SessionId};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, params};
use serde_json::Value;
use uuid::Uuid;

use crate::{
    FlightRecorder, LlmCallRecord, McpFrameRecord, PolicyDecisionRecord, ReplayEngine, SCHEMA_SQL,
    SessionRecord, SessionSummary, StorageError, TokenSavingsRecord,
};

/// Thread-safe SQLite (WAL) flight recorder.
#[derive(Clone)]
pub struct SqliteFlightRecorder {
    conn: Arc<Mutex<Connection>>,
    path: Option<PathBuf>,
}

impl SqliteFlightRecorder {
    /// Opens or creates a SQLite flight-recorder database at `path` in WAL mode.
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| StorageError::Io(err.to_string()))?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;",
        )?;
        conn.execute_batch(SCHEMA_SQL)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            path: Some(path.to_path_buf()),
        })
    }

    /// Opens an isolated in-memory SQLite flight-recorder database (for tests).
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        conn.execute_batch(SCHEMA_SQL)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            path: None,
        })
    }

    /// Returns the filesystem path of the database, if file-backed.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Returns the default database path (`AGENTWIRE_DB_PATH` or `~/.agentwire/flight_recorder.db`).
    pub fn default_db_path() -> PathBuf {
        if let Ok(explicit) = std::env::var("AGENTWIRE_DB_PATH")
            && !explicit.is_empty()
        {
            return PathBuf::from(explicit);
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home)
                .join(".agentwire")
                .join("flight_recorder.db");
        }
        PathBuf::from(".agentwire").join("flight_recorder.db")
    }

    /// Records an LLM call and updates cumulative session token/cost totals atomically.
    pub fn record_llm_call(&self, call: &LlmCallRecord) -> Result<i64, StorageError> {
        let conn = self.lock_conn()?;
        let now_ms = Utc::now().timestamp_millis();
        conn.execute(
            "INSERT INTO llm_calls \
             (session_id, event_id, provider, model, endpoint, streaming, status_code, latency_ms, \
              input_tokens, output_tokens, cached_tokens, cost_usd, redaction_count, created_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                call.session_id.to_string(),
                call.event_id.map(|e| e.0),
                call.provider,
                call.model,
                call.endpoint,
                i64::from(call.streaming),
                call.status_code.map(i64::from),
                call.latency_ms.map(|v| v as i64),
                call.input_tokens as i64,
                call.output_tokens as i64,
                call.cached_tokens as i64,
                call.cost_usd,
                call.redaction_count as i64,
                now_ms,
            ],
        )?;
        let row_id = conn.last_insert_rowid();
        conn.execute(
            "UPDATE sessions SET \
             total_cost_usd = total_cost_usd + ?1, \
             total_input_tok = total_input_tok + ?2, \
             total_output_tok = total_output_tok + ?3, \
             total_cached_tok = total_cached_tok + ?4 \
             WHERE id = ?5",
            params![
                call.cost_usd,
                call.input_tokens as i64,
                call.output_tokens as i64,
                call.cached_tokens as i64,
                call.session_id.to_string(),
            ],
        )?;
        Ok(row_id)
    }

    /// Records a single intercepted MCP JSON-RPC frame.
    pub fn record_mcp_frame(&self, frame: &McpFrameRecord) -> Result<i64, StorageError> {
        let conn = self.lock_conn()?;
        let now_ms = Utc::now().timestamp_millis();
        conn.execute(
            "INSERT INTO mcp_frames \
             (session_id, event_id, server_name, direction, method, tool_name, args_sha256, \
              latency_ms, is_error, payload_json, created_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                frame.session_id.to_string(),
                frame.event_id.map(|e| e.0),
                frame.server_name,
                frame.direction,
                frame.method,
                frame.tool_name,
                frame.args_sha256,
                frame.latency_ms.map(|v| v as i64),
                i64::from(frame.is_error),
                frame.payload_json,
                now_ms,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Records a zero-PII policy verdict (`allow`, `redact`, `block`, `halt_session`).
    pub fn record_policy_decision(
        &self,
        decision: &PolicyDecisionRecord,
    ) -> Result<i64, StorageError> {
        let conn = self.lock_conn()?;
        let now_ms = Utc::now().timestamp_millis();
        conn.execute(
            "INSERT INTO policy_decisions \
             (session_id, event_id, stage, rule_id, action, reason, redacted_diff, created_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                decision.session_id.to_string(),
                decision.event_id.map(|e| e.0),
                decision.stage,
                decision.rule_id,
                decision.action,
                decision.reason,
                decision.redacted_diff,
                now_ms,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Marks a session as finished with its final status and exit code.
    pub fn finish_session(
        &self,
        id: SessionId,
        exit_code: Option<i32>,
        status: &str,
    ) -> Result<(), StorageError> {
        let conn = self.lock_conn()?;
        let now_ms = Utc::now().timestamp_millis();
        conn.execute(
            "UPDATE sessions SET ended_at_ms = ?1, exit_code = ?2, status = ?3 WHERE id = ?4",
            params![now_ms, exit_code.map(i64::from), status, id.to_string()],
        )?;
        Ok(())
    }

    /// Lists all events recorded for `id` in sequence order.
    pub fn list_events(&self, id: SessionId) -> Result<Vec<FlightEvent>, StorageError> {
        self.load_steps(id, 0)
    }

    /// Records Lazy MCP Tool Hydration token savings for a session.
    pub fn record_token_savings(&self, record: &TokenSavingsRecord) -> Result<i64, StorageError> {
        let conn = self.lock_conn()?;
        let now_ms = Utc::now().timestamp_millis();
        conn.execute(
            "INSERT INTO token_savings \
             (session_id, baseline_tokens, hydrated_tokens, tools_total, tools_hydrated, \
              routing_latency_us, recorded_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                record.session_id.to_string(),
                record.baseline_tokens as i64,
                record.hydrated_tokens as i64,
                record.tools_total as i64,
                record.tools_hydrated as i64,
                record.routing_latency_us as i64,
                now_ms,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Resolves a full UUID string or unique UUID prefix against persisted sessions.
    pub fn resolve_session_id(&self, raw: &str) -> Result<SessionId, StorageError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(StorageError::Io("session id cannot be empty".to_string()));
        }
        if let Ok(uuid) = Uuid::parse_str(trimmed) {
            let id = SessionId(uuid);
            let _ = self.get_session(id)?;
            return Ok(id);
        }
        if !trimmed.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(StorageError::Io(format!(
                "no recorded session matches `{raw}`"
            )));
        }
        let conn = self.lock_conn()?;
        let escaped = trimmed
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let pattern = format!("{escaped}%");
        let mut stmt =
            conn.prepare("SELECT id FROM sessions WHERE id LIKE ?1 ESCAPE '\\' LIMIT 2")?;
        let mut rows = stmt.query(params![pattern])?;
        let mut matches = Vec::new();
        while let Some(row) = rows.next()? {
            let id_str: String = row.get(0)?;
            matches.push(id_str);
        }
        match matches.as_slice() {
            [only] => Uuid::parse_str(only)
                .map(SessionId)
                .map_err(|err| StorageError::Io(err.to_string())),
            [] => Err(StorageError::Io(format!(
                "no recorded session matches `{raw}`"
            ))),
            _ => Err(StorageError::Io(format!(
                "ambiguous session prefix `{raw}`; pass the full UUID"
            ))),
        }
    }

    /// Lists all recorded policy decisions for `id` in insertion order.
    pub fn list_policy_decisions(
        &self,
        id: SessionId,
    ) -> Result<Vec<PolicyDecisionRecord>, StorageError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT event_id, stage, rule_id, action, reason, redacted_diff \
             FROM policy_decisions WHERE session_id = ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![id.to_string()], |row| {
            let ev_id: Option<i64> = row.get(0)?;
            Ok(PolicyDecisionRecord {
                session_id: id,
                event_id: ev_id.map(EventId),
                stage: row.get(1)?,
                rule_id: row.get(2)?,
                action: row.get(3)?,
                reason: row.get(4)?,
                redacted_diff: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Returns all non-null LLM call latencies (in ms) recorded for `id`.
    pub fn list_llm_latencies_ms(&self, id: SessionId) -> Result<Vec<u64>, StorageError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT latency_ms FROM llm_calls WHERE session_id = ?1 AND latency_ms IS NOT NULL",
        )?;
        let rows = stmt.query_map(params![id.to_string()], |row| {
            let ms: i64 = row.get(0)?;
            Ok(ms.max(0) as u64)
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Returns all non-null MCP frame latencies (in ms) recorded for `id`.
    pub fn list_mcp_latencies_ms(&self, id: SessionId) -> Result<Vec<u64>, StorageError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT latency_ms FROM mcp_frames WHERE session_id = ?1 AND latency_ms IS NOT NULL",
        )?;
        let rows = stmt.query_map(params![id.to_string()], |row| {
            let ms: i64 = row.get(0)?;
            Ok(ms.max(0) as u64)
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Returns aggregate counts and cost totals for a session.
    pub fn session_summary(&self, id: SessionId) -> Result<SessionSummary, StorageError> {
        let session = self.get_session(id)?;
        let conn = self.lock_conn()?;
        let id_str = id.to_string();

        let events_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM events WHERE session_id = ?1",
            params![id_str],
            |row| row.get(0),
        )?;
        let llm_calls_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM llm_calls WHERE session_id = ?1",
            params![id_str],
            |row| row.get(0),
        )?;
        let mcp_frames_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM mcp_frames WHERE session_id = ?1",
            params![id_str],
            |row| row.get(0),
        )?;
        let redactions_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM policy_decisions WHERE session_id = ?1 AND action = 'redact'",
            params![id_str],
            |row| row.get(0),
        )?;
        let blocks_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM policy_decisions WHERE session_id = ?1 AND action = 'block'",
            params![id_str],
            |row| row.get(0),
        )?;
        let halts_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM policy_decisions WHERE session_id = ?1 AND action = 'halt_session'",
            params![id_str],
            |row| row.get(0),
        )?;

        Ok(SessionSummary {
            session_id: session.id,
            status: session.status,
            total_cost_usd: session.total_cost_usd,
            events_count: events_count as u64,
            llm_calls_count: llm_calls_count as u64,
            mcp_frames_count: mcp_frames_count as u64,
            redactions_count: redactions_count as u64,
            blocks_count: blocks_count as u64,
            halts_count: halts_count as u64,
        })
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StorageError> {
        self.conn
            .lock()
            .map_err(|_| StorageError::Io("sqlite connection mutex poisoned".to_string()))
    }
}

impl FlightRecorder for SqliteFlightRecorder {
    fn create_session(
        &self,
        id: SessionId,
        command: &str,
        budget_cap_usd: Option<f64>,
    ) -> Result<(), StorageError> {
        let conn = self.lock_conn()?;
        let now_ms = Utc::now().timestamp_millis();
        conn.execute(
            "INSERT INTO sessions (id, command, started_at_ms, budget_cap_usd, status) \
             VALUES (?1, ?2, ?3, ?4, 'running')",
            params![id.to_string(), command, now_ms, budget_cap_usd],
        )?;
        Ok(())
    }

    fn record_event(&self, event: &FlightEvent) -> Result<EventId, StorageError> {
        let conn = self.lock_conn()?;
        let payload_json = serde_json::to_string(&event.payload)
            .map_err(|err| StorageError::Io(err.to_string()))?;
        conn.execute(
            "INSERT INTO events (session_id, seq, kind, timestamp_ms, summary, payload_json) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                event.session_id.to_string(),
                event.seq as i64,
                event.kind,
                event.timestamp.timestamp_millis(),
                event.summary,
                payload_json,
            ],
        )?;
        Ok(EventId(conn.last_insert_rowid()))
    }

    fn get_session(&self, id: SessionId) -> Result<SessionRecord, StorageError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, command, budget_cap_usd, total_cost_usd, status \
             FROM sessions WHERE id = ?1",
        )?;
        let mut rows = stmt.query(params![id.to_string()])?;
        let Some(row) = rows.next()? else {
            return Err(StorageError::SessionNotFound(id));
        };
        let raw_id: String = row.get(0)?;
        let parsed = Uuid::parse_str(&raw_id).map(SessionId).unwrap_or(id);
        Ok(SessionRecord {
            id: parsed,
            command: row.get(1)?,
            budget_cap_usd: row.get(2)?,
            total_cost_usd: row.get(3)?,
            status: row.get(4)?,
        })
    }
}

impl ReplayEngine for SqliteFlightRecorder {
    fn load_steps(&self, id: SessionId, from_step: u64) -> Result<Vec<FlightEvent>, StorageError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT seq, kind, timestamp_ms, summary, payload_json \
             FROM events WHERE session_id = ?1 AND seq >= ?2 ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map(params![id.to_string(), from_step as i64], |row| {
            let seq: i64 = row.get(0)?;
            let kind: String = row.get(1)?;
            let ts_ms: i64 = row.get(2)?;
            let summary: String = row.get(3)?;
            let payload_str: String = row.get(4)?;
            let payload: Value = serde_json::from_str(&payload_str).unwrap_or(Value::Null);
            let timestamp = DateTime::<Utc>::from_timestamp_millis(ts_ms).unwrap_or_else(Utc::now);
            Ok(FlightEvent {
                session_id: id,
                seq: seq.max(0) as u64,
                kind,
                timestamp,
                summary,
                payload,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}
