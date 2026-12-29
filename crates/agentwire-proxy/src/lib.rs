#![forbid(unsafe_code)]
//! Loopback HTTP reverse proxy for LLM APIs and transparent MCP `stdio` JSON-RPC proxy.

pub mod llm;
pub mod mcp;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use agentwire_core::{EventId, FlightEvent, LlmProvider, SessionId};
use agentwire_otel::OtlpHttpExporter;
use agentwire_policy::DefaultPolicyEngine;
use agentwire_storage::{FlightRecorder, SqliteFlightRecorder};
use chrono::Utc;
pub use llm::start_llm_proxy;
pub use mcp::{run_mcp_stdio_proxy, spawn_and_proxy_mcp_stdio};
use serde_json::Value;
use thiserror::Error;
use tokio::sync::{mpsc, watch};

/// Errors returned by the LLM HTTP proxy or MCP stdio proxy.
#[derive(Debug, Error)]
pub enum ProxyError {
    /// Failed to bind the loopback TCP listener.
    #[error("failed to bind loopback proxy: {0}")]
    Bind(String),

    /// Upstream HTTP request or streaming relay failed.
    #[error("upstream error: {0}")]
    Upstream(String),

    /// Fail-closed policy rejected a request or tool frame.
    #[error("blocked by policy: {0}")]
    PolicyBlocked(String),
}

/// Configuration for the local loopback LLM reverse proxy.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// Loopback bind address (defaults to `127.0.0.1:0` ephemeral port).
    pub bind_addr: SocketAddr,
    /// Optional upstream override for Anthropic Messages API.
    pub anthropic_upstream: Option<String>,
    /// Optional upstream override for OpenAI API.
    pub openai_upstream: Option<String>,
    /// Optional upstream override for Gemini API.
    pub gemini_upstream: Option<String>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            anthropic_upstream: None,
            openai_upstream: None,
            gemini_upstream: None,
        }
    }
}

/// Shared runtime state passed into the LLM HTTP proxy and MCP stdio proxy.
pub struct ProxyRuntime {
    /// Active session identifier.
    pub session_id: SessionId,
    /// Fail-closed policy engine.
    pub policy: Arc<DefaultPolicyEngine>,
    /// Embedded SQLite flight recorder.
    pub storage: Arc<SqliteFlightRecorder>,
    /// Optional event stream sender feeding the live `ratatui` TUI.
    pub event_tx: Option<mpsc::UnboundedSender<FlightEvent>>,
    /// Optional zero-PII OTLP/HTTP telemetry exporter.
    pub otel: Option<Arc<OtlpHttpExporter>>,
    halt_tx: watch::Sender<Option<String>>,
    seq: AtomicU64,
    pub(crate) http_client: reqwest::Client,
    anthropic_upstream: String,
    openai_upstream: String,
    gemini_upstream: String,
}

impl ProxyRuntime {
    /// Constructs a new `ProxyRuntime` using the given upstreams and policy/storage handles.
    pub fn new(
        session_id: SessionId,
        config: &ProxyConfig,
        policy: Arc<DefaultPolicyEngine>,
        storage: Arc<SqliteFlightRecorder>,
        event_tx: Option<mpsc::UnboundedSender<FlightEvent>>,
    ) -> (Self, watch::Receiver<Option<String>>) {
        let (halt_tx, halt_rx) = watch::channel(None);
        let runtime = Self {
            session_id,
            policy,
            storage,
            event_tx,
            otel: None,
            halt_tx,
            seq: AtomicU64::new(0),
            http_client: reqwest::Client::new(),
            anthropic_upstream: config
                .anthropic_upstream
                .clone()
                .unwrap_or_else(|| "https://api.anthropic.com".to_string()),
            openai_upstream: config
                .openai_upstream
                .clone()
                .unwrap_or_else(|| "https://api.openai.com".to_string()),
            gemini_upstream: config
                .gemini_upstream
                .clone()
                .unwrap_or_else(|| "https://generativelanguage.googleapis.com".to_string()),
        };
        (runtime, halt_rx)
    }

    /// Attaches a zero-PII OTLP/HTTP exporter to this proxy runtime.
    pub fn with_otel(mut self, otel: Option<Arc<OtlpHttpExporter>>) -> Self {
        self.otel = otel;
        self
    }

    pub(crate) fn upstream_for(&self, provider: LlmProvider) -> &str {
        match provider {
            LlmProvider::Anthropic => &self.anthropic_upstream,
            LlmProvider::OpenAi => &self.openai_upstream,
            LlmProvider::Gemini => &self.gemini_upstream,
        }
    }

    /// Emits a zero-PII `FlightEvent` to both SQLite storage and the optional TUI channel.
    pub fn emit_event(&self, kind: &str, summary: String, payload: Value) -> Option<EventId> {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let event = FlightEvent {
            session_id: self.session_id,
            seq,
            kind: kind.to_string(),
            timestamp: Utc::now(),
            summary,
            payload,
        };
        if let Some(tx) = &self.event_tx {
            let _ = tx.send(event.clone());
        }
        self.storage.record_event(&event).ok()
    }

    /// Signals supervisors and TUI loops to halt the session cleanly.
    pub fn trigger_halt(&self, reason: String) {
        let _ = self.halt_tx.send(Some(reason));
    }
}

/// Environment variables injected into a wrapped agent subprocess.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvInjectionPlan {
    /// Key-value overrides applied to the child process environment.
    pub vars: BTreeMap<String, String>,
}

impl EnvInjectionPlan {
    /// Builds the standard loopback proxy environment overrides for `port` and `session_id`.
    pub fn for_port(port: u16, session_id: SessionId) -> Self {
        let base = format!("http://127.0.0.1:{port}");
        let mut vars = BTreeMap::new();
        vars.insert(
            "ANTHROPIC_BASE_URL".to_string(),
            format!("{base}/v1/anthropic"),
        );
        vars.insert("OPENAI_BASE_URL".to_string(), format!("{base}/v1/openai"));
        vars.insert("GEMINI_API_BASE".to_string(), format!("{base}/v1/gemini"));
        vars.insert("GEMINI_BASE_URL".to_string(), format!("{base}/v1/gemini"));
        vars.insert("AGENTWIRE_SESSION_ID".to_string(), session_id.to_string());
        vars.insert("AGENTWIRE_PROXY_ADDR".to_string(), base);
        Self { vars }
    }
}

/// Handle representing a bound loopback proxy instance.
#[derive(Debug, Clone, Copy)]
pub struct BoundProxy {
    /// Local loopback address assigned by the OS.
    pub local_addr: SocketAddr,
}

/// Loopback HTTP reverse proxy intercepting Anthropic, OpenAI, and Gemini calls.
pub trait LlmReverseProxy: Send + Sync {
    /// Binds the proxy listener and prepares routing for the active session.
    fn bind(&self, config: &ProxyConfig, session_id: SessionId) -> Result<BoundProxy, ProxyError>;
}

/// Transparent MCP `stdio` JSON-RPC 2.0 proxy enforcing Stage 3 pre-MCP gates.
pub trait McpStdioProxy: Send + Sync {
    /// Proxies newline-delimited JSON-RPC frames until EOF or policy halt.
    fn run_stdio(&self) -> Result<(), ProxyError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_injection_plan_rewrites_all_provider_urls() {
        let session_id = SessionId::new();
        let plan = EnvInjectionPlan::for_port(43123, session_id);
        assert_eq!(
            plan.vars.get("ANTHROPIC_BASE_URL").map(String::as_str),
            Some("http://127.0.0.1:43123/v1/anthropic")
        );
        assert_eq!(
            plan.vars.get("OPENAI_BASE_URL").map(String::as_str),
            Some("http://127.0.0.1:43123/v1/openai")
        );
        assert_eq!(
            plan.vars.get("GEMINI_API_BASE").map(String::as_str),
            Some("http://127.0.0.1:43123/v1/gemini")
        );
        assert_eq!(
            plan.vars.get("GEMINI_BASE_URL").map(String::as_str),
            Some("http://127.0.0.1:43123/v1/gemini")
        );
        assert_eq!(
            plan.vars.get("AGENTWIRE_SESSION_ID").map(String::as_str),
            Some(session_id.to_string().as_str())
        );
    }
}
