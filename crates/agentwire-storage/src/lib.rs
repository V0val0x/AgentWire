#![forbid(unsafe_code)]
//! SQLite (WAL) flight recorder, deterministic Time-Travel Replay, and JUnit XML exporter.

pub mod junit;
pub mod replay;
pub mod schema;
pub mod sqlite;

use agentwire_core::{EventId, FlightEvent, SessionId};
pub use junit::JUnitSloConfig;
pub use replay::{ReplayReport, ReplayStep, ReplayStepKind};
pub use schema::SCHEMA_SQL;
pub use sqlite::SqliteFlightRecorder;
use thiserror::Error;

/// Errors returned by the SQLite flight recorder and exporters.
#[derive(Debug, Error)]
pub enum StorageError {
    /// Embedded SQLite driver error.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// Filesystem, serialization, or lock error.
    #[error("storage error: {0}")]
    Io(String),

    /// Requested session was not found.
    #[error("session not found: {0}")]
    SessionNotFound(SessionId),
}

/// Summary metadata for a persisted AgentWire session.
#[derive(Debug, Clone)]
pub struct SessionRecord {
    /// Session identifier.
    pub id: SessionId,
    /// Wrapped command string.
    pub command: String,
    /// Optional hard USD budget cap.
    pub budget_cap_usd: Option<f64>,
    /// Cumulative estimated cost in USD.
    pub total_cost_usd: f64,
    /// Current lifecycle status (`running`, `completed`, `halted`).
    pub status: String,
}

/// Record persisted into `llm_calls`.
#[derive(Debug, Clone)]
pub struct LlmCallRecord {
    /// Owning session identifier.
    pub session_id: SessionId,
    /// Optional associated `events.id`.
    pub event_id: Option<EventId>,
    /// Provider name (`anthropic`, `openai`, `gemini`).
    pub provider: String,
    /// Model identifier reported by request or response.
    pub model: String,
    /// Target endpoint path.
    pub endpoint: String,
    /// Whether the response used SSE streaming.
    pub streaming: bool,
    /// Upstream HTTP status code.
    pub status_code: Option<u16>,
    /// Round-trip latency in milliseconds.
    pub latency_ms: Option<u64>,
    /// Input tokens.
    pub input_tokens: u64,
    /// Output tokens.
    pub output_tokens: u64,
    /// Cached input tokens.
    pub cached_tokens: u64,
    /// Estimated USD cost.
    pub cost_usd: f64,
    /// Count of scrubbed secret matches.
    pub redaction_count: u64,
}

/// Record persisted into `mcp_frames`.
#[derive(Debug, Clone)]
pub struct McpFrameRecord {
    /// Owning session identifier.
    pub session_id: SessionId,
    /// Optional associated `events.id`.
    pub event_id: Option<EventId>,
    /// Downstream MCP server name.
    pub server_name: String,
    /// Frame direction (`client_to_server` or `server_to_client`).
    pub direction: String,
    /// Optional JSON-RPC method.
    pub method: Option<String>,
    /// Optional MCP tool name.
    pub tool_name: Option<String>,
    /// Optional SHA-256 hash of canonicalized tool arguments.
    pub args_sha256: Option<String>,
    /// Optional latency in milliseconds.
    pub latency_ms: Option<u64>,
    /// Whether the frame represents an error or policy rejection.
    pub is_error: bool,
    /// Zero-PII JSON payload string.
    pub payload_json: String,
}

/// Record persisted into `policy_decisions`.
#[derive(Debug, Clone)]
pub struct PolicyDecisionRecord {
    /// Owning session identifier.
    pub session_id: SessionId,
    /// Optional associated `events.id`.
    pub event_id: Option<EventId>,
    /// Evaluation stage (`pre_llm_egress`, `post_llm`, `pre_mcp`).
    pub stage: String,
    /// Policy rule identifier.
    pub rule_id: String,
    /// Action label (`allow`, `redact`, `block`, `halt_session`).
    pub action: String,
    /// Zero-PII human-readable reason.
    pub reason: String,
    /// Optional zero-PII redacted diff summary.
    pub redacted_diff: Option<String>,
}

/// Record persisted into `token_savings`.
#[derive(Debug, Clone)]
pub struct TokenSavingsRecord {
    /// Owning session identifier.
    pub session_id: SessionId,
    /// Estimated tokens required for upfront `tools/list`.
    pub baseline_tokens: u64,
    /// Estimated tokens actually hydrated.
    pub hydrated_tokens: u64,
    /// Total downstream tools indexed.
    pub tools_total: u64,
    /// Number of tools hydrated in this session.
    pub tools_hydrated: u64,
    /// Last BM25 routing latency in microseconds.
    pub routing_latency_us: u64,
}

/// Aggregate counters and cost totals for a recorded session.
#[derive(Debug, Clone)]
pub struct SessionSummary {
    /// Session identifier.
    pub session_id: SessionId,
    /// Current status string.
    pub status: String,
    /// Cumulative estimated cost in USD.
    pub total_cost_usd: f64,
    /// Total rows in `events`.
    pub events_count: u64,
    /// Total rows in `llm_calls`.
    pub llm_calls_count: u64,
    /// Total rows in `mcp_frames`.
    pub mcp_frames_count: u64,
    /// Total `redact` decisions in `policy_decisions`.
    pub redactions_count: u64,
    /// Total `block` decisions in `policy_decisions`.
    pub blocks_count: u64,
    /// Total `halt_session` decisions in `policy_decisions`.
    pub halts_count: u64,
}

/// Append-only flight recorder backed by embedded SQLite in WAL mode.
pub trait FlightRecorder: Send + Sync {
    /// Creates a new session record in storage.
    fn create_session(
        &self,
        id: SessionId,
        command: &str,
        budget_cap_usd: Option<f64>,
    ) -> Result<(), StorageError>;

    /// Appends a zero-PII event to the session log.
    fn record_event(&self, event: &FlightEvent) -> Result<EventId, StorageError>;

    /// Loads session metadata by identifier.
    fn get_session(&self, id: SessionId) -> Result<SessionRecord, StorageError>;
}

/// Deterministic offline replay of recorded MCP/tool steps.
pub trait ReplayEngine: Send + Sync {
    /// Loads events for a session starting at sequence step `from_step`.
    fn load_steps(&self, id: SessionId, from_step: u64) -> Result<Vec<FlightEvent>, StorageError>;
}

/// Exports session assertions as CI-ready JUnit XML.
pub trait JUnitExporter: Send + Sync {
    /// Renders a JUnit XML report for the given session identifier.
    fn export_junit(&self, id: SessionId) -> Result<String, StorageError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use serde_json::json;

    #[test]
    fn schema_initializes_in_memory_sqlite() {
        let conn = rusqlite::Connection::open_in_memory().expect("open in-memory sqlite");
        conn.execute_batch(SCHEMA_SQL).expect("execute SCHEMA_SQL");

        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN \
                 ('sessions', 'events', 'llm_calls', 'mcp_frames', 'policy_decisions', 'token_savings')",
                [],
                |row| row.get(0),
            )
            .expect("query table count");
        assert_eq!(count, 6);
    }

    #[test]
    fn sqlite_recorder_persists_session_llm_mcp_and_policy() {
        let recorder = SqliteFlightRecorder::open_in_memory().expect("open");
        let id = SessionId::new();
        recorder
            .create_session(id, "claude", Some(5.0))
            .expect("create session");

        let event_id = recorder
            .record_event(&FlightEvent {
                session_id: id,
                seq: 1,
                kind: "llm_response".to_string(),
                timestamp: Utc::now(),
                summary: "POST /v1/messages 200".to_string(),
                payload: json!({ "status": 200 }),
            })
            .expect("record event");

        recorder
            .record_llm_call(&LlmCallRecord {
                session_id: id,
                event_id: Some(event_id),
                provider: "anthropic".to_string(),
                model: "claude-3-7-sonnet".to_string(),
                endpoint: "/v1/messages".to_string(),
                streaming: false,
                status_code: Some(200),
                latency_ms: Some(120),
                input_tokens: 1000,
                output_tokens: 200,
                cached_tokens: 0,
                cost_usd: 0.006,
                redaction_count: 1,
            })
            .expect("record llm call");

        recorder
            .record_mcp_frame(&McpFrameRecord {
                session_id: id,
                event_id: None,
                server_name: "fs".to_string(),
                direction: "client_to_server".to_string(),
                method: Some("tools/call".to_string()),
                tool_name: Some("read_file".to_string()),
                args_sha256: Some("abc".to_string()),
                latency_ms: Some(4),
                is_error: false,
                payload_json: "{}".to_string(),
            })
            .expect("record mcp frame");

        recorder
            .record_policy_decision(&PolicyDecisionRecord {
                session_id: id,
                event_id: None,
                stage: "pre_llm_egress".to_string(),
                rule_id: "egress_scrubber".to_string(),
                action: "redact".to_string(),
                reason: "redacted 1 secret".to_string(),
                redacted_diff: Some("ENV:1".to_string()),
            })
            .expect("record decision");

        let summary = recorder.session_summary(id).expect("summary");
        assert_eq!(summary.events_count, 1);
        assert_eq!(summary.llm_calls_count, 1);
        assert_eq!(summary.mcp_frames_count, 1);
        assert_eq!(summary.redactions_count, 1);
        assert!((summary.total_cost_usd - 0.006).abs() < 1e-9);
    }

    #[test]
    fn replay_deterministically_mocks_llm_from_step() {
        let recorder = SqliteFlightRecorder::open_in_memory().expect("open");
        let id = SessionId::new();
        recorder
            .create_session(id, "claude", Some(5.0))
            .expect("create");

        for (seq, kind, summary, payload) in [
            (
                1,
                "llm_response",
                "LLM call 1",
                json!({ "cost_usd": 0.015 }),
            ),
            (
                2,
                "mcp_frame",
                "MCP postgres::query",
                json!({ "tool_name": "query" }),
            ),
            (
                3,
                "llm_response",
                "LLM call 2",
                json!({ "cost_usd": 0.025 }),
            ),
            (
                4,
                "policy",
                "[BLOCK] rm -rf /",
                json!({ "action": "block" }),
            ),
        ] {
            recorder
                .record_event(&FlightEvent {
                    session_id: id,
                    seq,
                    kind: kind.to_string(),
                    timestamp: Utc::now(),
                    summary: summary.to_string(),
                    payload,
                })
                .expect("record event");
        }

        let report = recorder.replay_session(id, 2, true).expect("replay");
        assert_eq!(report.steps.len(), 3);
        assert_eq!(report.steps[0].seq, 2);
        assert_eq!(report.mocked_llm_calls, 1);
        assert_eq!(report.mcp_steps, 1);
        assert_eq!(report.policy_events, 1);
        assert!((report.estimated_api_cost_saved_usd - 0.025).abs() < 1e-9);
        assert!(report.format_text().contains("MOCK-LLM"));

        // Non-mocked replay marks LLM steps as skipped with $0 saved.
        let skipped = recorder.replay_session(id, 1, false).expect("replay");
        assert_eq!(skipped.mocked_llm_calls, 0);
        assert_eq!(skipped.steps[0].kind, ReplayStepKind::SkippedLiveLlmCall);

        // Missing session fails cleanly.
        let missing = recorder.replay_session(SessionId::new(), 0, true);
        assert!(matches!(missing, Err(StorageError::SessionNotFound(_))));
    }

    #[test]
    fn junit_export_passes_clean_session_and_flags_violations_and_slos() {
        let recorder = SqliteFlightRecorder::open_in_memory().expect("open");

        // 1. Clean session: 0 failures.
        let clean_id = SessionId::new();
        recorder
            .create_session(clean_id, "claude", Some(2.0))
            .expect("create clean");
        recorder
            .record_llm_call(&LlmCallRecord {
                session_id: clean_id,
                event_id: None,
                provider: "anthropic".to_string(),
                model: "claude-3-7-sonnet".to_string(),
                endpoint: "/v1/messages".to_string(),
                streaming: false,
                status_code: Some(200),
                latency_ms: Some(450),
                input_tokens: 500,
                output_tokens: 100,
                cached_tokens: 0,
                cost_usd: 0.003,
                redaction_count: 0,
            })
            .expect("llm");
        recorder
            .finish_session(clean_id, Some(0), "completed")
            .expect("finish");

        let clean_xml = recorder.export_junit(clean_id).expect("export clean");
        assert!(clean_xml.contains("tests=\"6\" failures=\"0\""));
        assert!(!clean_xml.contains("<failure"));

        // 2. Failing session: policy block + loop halt + budget overrun + LLM latency SLO breach.
        let bad_id = SessionId::new();
        recorder
            .create_session(bad_id, "rogue-agent", Some(0.01))
            .expect("create bad");
        recorder
            .record_llm_call(&LlmCallRecord {
                session_id: bad_id,
                event_id: None,
                provider: "openai".to_string(),
                model: "gpt-4o".to_string(),
                endpoint: "/v1/chat/completions".to_string(),
                streaming: false,
                status_code: Some(200),
                latency_ms: Some(45_000),
                input_tokens: 5000,
                output_tokens: 2000,
                cached_tokens: 0,
                cost_usd: 0.05,
                redaction_count: 0,
            })
            .expect("llm bad");
        recorder
            .record_policy_decision(&PolicyDecisionRecord {
                session_id: bad_id,
                event_id: None,
                stage: "pre_mcp".to_string(),
                rule_id: "sha256_loop_breaker".to_string(),
                action: "halt_session".to_string(),
                reason: "loop detected <3x> & halted".to_string(),
                redacted_diff: None,
            })
            .expect("policy bad");
        recorder
            .finish_session(bad_id, Some(1), "halted")
            .expect("finish bad");

        let bad_xml = recorder.export_junit(bad_id).expect("export bad");
        assert!(bad_xml.contains("failures=\"5\""));
        assert!(bad_xml.contains("type=\"PolicyViolation\""));
        assert!(bad_xml.contains("type=\"BudgetExceeded\""));
        assert!(bad_xml.contains("type=\"LoopDetected\""));
        assert!(bad_xml.contains("type=\"AbnormalSessionStatus\""));
        assert!(bad_xml.contains("type=\"LatencySloBreach\""));
    }

    #[test]
    fn resolve_session_id_rejects_empty_and_like_wildcards_but_resolves_prefix() {
        let recorder = SqliteFlightRecorder::open_in_memory().expect("open");
        let id = SessionId::new();
        recorder
            .create_session(id, "claude", None)
            .expect("create session");

        assert!(recorder.resolve_session_id("").is_err());
        assert!(recorder.resolve_session_id("%").is_err());
        assert!(recorder.resolve_session_id("_").is_err());

        let prefix = &id.to_string()[..8];
        let resolved = recorder.resolve_session_id(prefix).expect("resolve prefix");
        assert_eq!(resolved, id);
    }
}
