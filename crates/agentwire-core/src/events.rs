//! Session identifiers, policy verdicts, and flight-recorder events.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// Unique identifier for a wrapped AgentWire session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionId(pub Uuid);

impl SessionId {
    /// Generates a new random session identifier (UUID v4).
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for SessionId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Monotonic identifier for a recorded flight event within storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EventId(pub i64);

/// Enforcement decision emitted by the policy engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    /// Request or tool call may proceed unchanged.
    Allow,
    /// Sensitive data was replaced with deterministic `[REDACTED:TYPE]` tokens.
    Redact,
    /// Individual request or tool call is blocked.
    Block,
    /// Action requires explicit human approval before executing.
    RequireConfirmation,
    /// Session is immediately terminated (e.g., hard budget cap or infinite loop).
    HaltSession,
}

/// Structured outcome of a fail-closed policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyVerdict {
    /// Pipeline stage (`pre_llm_egress`, `post_llm`, or `pre_mcp`).
    pub stage: String,
    /// Rule identifier that produced this verdict.
    pub rule_id: String,
    /// Action enforced by AgentWire.
    pub action: PolicyAction,
    /// Zero-PII human-readable explanation.
    pub reason: String,
}

/// Normalized event persisted by the flight recorder and rendered in the TUI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlightEvent {
    /// Owning session identifier.
    pub session_id: SessionId,
    /// Monotonic sequence number within the session.
    pub seq: u64,
    /// Event category (`llm_request`, `llm_response`, `mcp_frame`, `policy`, `process`).
    pub kind: String,
    /// Event timestamp (UTC).
    pub timestamp: DateTime<Utc>,
    /// Short single-line summary for TUI stream display.
    pub summary: String,
    /// Zero-PII structured JSON payload.
    pub payload: Value,
}
