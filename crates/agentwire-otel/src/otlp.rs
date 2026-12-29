//! Native async OTLP/HTTP (`application/json`) exporter adhering to OpenTelemetry `gen_ai.*` conventions.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentwire_core::SessionId;
use chrono::Utc;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::{GenAiSpanAttributes, OtelError, OtlpConfig, TelemetryExporter};

/// Typed OTLP AnyValue attribute.
#[derive(Debug, Clone, PartialEq)]
pub enum OtelValue {
    /// UTF-8 string value (never PII or raw secret).
    String(String),
    /// 64-bit integer value.
    Int(i64),
    /// 64-bit floating-point value.
    Double(f64),
    /// Boolean value.
    Bool(bool),
}

impl OtelValue {
    fn to_otlp_json(&self) -> Value {
        match self {
            Self::String(s) => json!({ "stringValue": s }),
            Self::Int(i) => json!({ "intValue": i.to_string() }),
            Self::Double(d) => json!({ "doubleValue": d }),
            Self::Bool(b) => json!({ "boolValue": b }),
        }
    }
}

/// Zero-PII OpenTelemetry span event (e.g., policy redaction, block, or loop halt).
#[derive(Debug, Clone, PartialEq)]
pub struct OtelSpanEvent {
    /// Event name (e.g., `agentwire.policy.block`).
    pub name: String,
    /// Event timestamp in Unix nanoseconds.
    pub time_unix_nano: u64,
    /// Structured zero-PII event attributes.
    pub attributes: BTreeMap<String, OtelValue>,
}

/// Zero-PII OpenTelemetry span ready for OTLP/HTTP JSON serialization.
#[derive(Debug, Clone, PartialEq)]
pub struct OtelSpan {
    /// 32-char lowercase hex W3C trace ID.
    pub trace_id: String,
    /// 16-char lowercase hex W3C span ID.
    pub span_id: String,
    /// Optional 16-char lowercase hex parent span ID.
    pub parent_span_id: Option<String>,
    /// Span operation name.
    pub name: String,
    /// OTLP SpanKind (`1` = INTERNAL, `3` = CLIENT).
    pub kind: u8,
    /// Start timestamp in Unix nanoseconds.
    pub start_time_unix_nano: u64,
    /// End timestamp in Unix nanoseconds.
    pub end_time_unix_nano: u64,
    /// Zero-PII span attributes.
    pub attributes: BTreeMap<String, OtelValue>,
    /// Zero-PII span events.
    pub events: Vec<OtelSpanEvent>,
    /// Whether the span ended in an error (`status.code = 2`).
    pub is_error: bool,
    /// Optional zero-PII error message.
    pub error_message: Option<String>,
}

/// Generates a random 32-hex-character W3C trace ID.
pub fn new_trace_id() -> String {
    Uuid::new_v4().simple().to_string()
}

/// Generates a random 16-hex-character W3C span ID.
pub fn new_span_id() -> String {
    Uuid::new_v4().simple().to_string()[..16].to_string()
}

/// Current UTC timestamp in Unix nanoseconds.
pub fn now_unix_nano() -> u64 {
    Utc::now()
        .timestamp_nanos_opt()
        .unwrap_or_else(|| Utc::now().timestamp_millis() * 1_000_000)
        .max(0) as u64
}

impl OtelSpan {
    /// Builds the root `agentwire.session` span for a wrapped agent run.
    #[allow(clippy::too_many_arguments)]
    pub fn session_root(
        trace_id: String,
        span_id: String,
        session_id: SessionId,
        command: &str,
        start_ns: u64,
        end_ns: u64,
        status: &str,
        total_cost_usd: f64,
    ) -> Self {
        // Strip raw CLI arguments to guarantee zero PII/secrets in telemetry.
        let executable = command
            .split_whitespace()
            .next()
            .and_then(|p| Path::new(p).file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("agent");

        let mut attributes = BTreeMap::new();
        attributes.insert(
            "session.id".to_string(),
            OtelValue::String(session_id.to_string()),
        );
        attributes.insert(
            "agentwire.command".to_string(),
            OtelValue::String(executable.to_string()),
        );
        attributes.insert(
            "agentwire.status".to_string(),
            OtelValue::String(status.to_string()),
        );
        attributes.insert(
            "agentwire.total_cost_usd".to_string(),
            OtelValue::Double(total_cost_usd),
        );

        Self {
            trace_id,
            span_id,
            parent_span_id: None,
            name: "agentwire.session".to_string(),
            kind: 1, // SPAN_KIND_INTERNAL
            start_time_unix_nano: start_ns,
            end_time_unix_nano: end_ns.max(start_ns),
            attributes,
            events: Vec::new(),
            is_error: status == "halted",
            error_message: (status == "halted").then(|| "session halted by policy".to_string()),
        }
    }

    /// Builds a zero-PII LLM client span adhering to OpenTelemetry `gen_ai.*` semantic conventions.
    pub fn llm_call(
        trace_id: String,
        parent_span_id: Option<String>,
        attrs: &GenAiSpanAttributes,
        start_ns: u64,
        end_ns: u64,
        status_code: Option<u16>,
    ) -> Self {
        let mut attributes = BTreeMap::new();
        attributes.insert(
            "gen_ai.system".to_string(),
            OtelValue::String(attrs.system.clone()),
        );
        attributes.insert(
            "gen_ai.operation.name".to_string(),
            OtelValue::String("chat".to_string()),
        );
        attributes.insert(
            "gen_ai.request.model".to_string(),
            OtelValue::String(attrs.request_model.clone()),
        );
        attributes.insert(
            "gen_ai.usage.input_tokens".to_string(),
            OtelValue::Int(attrs.input_tokens as i64),
        );
        attributes.insert(
            "gen_ai.usage.output_tokens".to_string(),
            OtelValue::Int(attrs.output_tokens as i64),
        );
        attributes.insert(
            "agentwire.cost_usd".to_string(),
            OtelValue::Double(attrs.cost_usd),
        );
        attributes.insert(
            "agentwire.redaction_count".to_string(),
            OtelValue::Int(attrs.redaction_count as i64),
        );
        if let Some(code) = status_code {
            attributes.insert(
                "http.response.status_code".to_string(),
                OtelValue::Int(i64::from(code)),
            );
        }

        let mut events = Vec::new();
        if attrs.redaction_count > 0 {
            let mut ev_attrs = BTreeMap::new();
            ev_attrs.insert(
                "agentwire.policy.action".to_string(),
                OtelValue::String("redact".to_string()),
            );
            ev_attrs.insert(
                "agentwire.redaction_count".to_string(),
                OtelValue::Int(attrs.redaction_count as i64),
            );
            events.push(OtelSpanEvent {
                name: "agentwire.policy.redaction".to_string(),
                time_unix_nano: start_ns,
                attributes: ev_attrs,
            });
        }

        let is_error = status_code.is_some_and(|c| c >= 400);
        Self {
            trace_id,
            span_id: new_span_id(),
            parent_span_id,
            name: format!("chat {}", attrs.request_model),
            kind: 3, // SPAN_KIND_CLIENT
            start_time_unix_nano: start_ns,
            end_time_unix_nano: end_ns.max(start_ns),
            attributes,
            events,
            is_error,
            error_message: is_error
                .then(|| format!("http status {}", status_code.unwrap_or_default())),
        }
    }

    /// Builds a zero-PII MCP tool execution span (never includes raw tool arguments).
    #[allow(clippy::too_many_arguments)]
    pub fn mcp_tool_call(
        trace_id: String,
        parent_span_id: Option<String>,
        server_name: &str,
        tool_name: &str,
        args_sha256: Option<&str>,
        start_ns: u64,
        end_ns: u64,
        policy_rule_and_action: Option<(&str, &str)>,
    ) -> Self {
        let mut attributes = BTreeMap::new();
        attributes.insert(
            "gen_ai.operation.name".to_string(),
            OtelValue::String("execute_tool".to_string()),
        );
        attributes.insert(
            "gen_ai.tool.name".to_string(),
            OtelValue::String(tool_name.to_string()),
        );
        attributes.insert(
            "mcp.server.name".to_string(),
            OtelValue::String(server_name.to_string()),
        );
        if let Some(hash) = args_sha256 {
            attributes.insert(
                "agentwire.args.sha256".to_string(),
                OtelValue::String(hash.to_string()),
            );
        }

        let mut events = Vec::new();
        let mut is_error = false;
        let mut error_message = None;
        if let Some((rule_id, action)) = policy_rule_and_action {
            let mut ev_attrs = BTreeMap::new();
            ev_attrs.insert(
                "agentwire.policy.rule_id".to_string(),
                OtelValue::String(rule_id.to_string()),
            );
            ev_attrs.insert(
                "agentwire.policy.action".to_string(),
                OtelValue::String(action.to_string()),
            );
            events.push(OtelSpanEvent {
                name: format!("agentwire.policy.{action}"),
                time_unix_nano: end_ns,
                attributes: ev_attrs,
            });
            if matches!(action, "block" | "halt_session") {
                is_error = true;
                error_message = Some(format!("policy {action}: {rule_id}"));
            }
        }

        Self {
            trace_id,
            span_id: new_span_id(),
            parent_span_id,
            name: format!("execute_tool {tool_name}"),
            kind: 3, // SPAN_KIND_CLIENT
            start_time_unix_nano: start_ns,
            end_time_unix_nano: end_ns.max(start_ns),
            attributes,
            events,
            is_error,
            error_message,
        }
    }

    /// Builds a zero-PII policy guardrail span (for pre-LLM / post-LLM blocks or halts).
    pub fn policy_event(
        trace_id: String,
        parent_span_id: Option<String>,
        stage: &str,
        rule_id: &str,
        action: &str,
        tool_name: Option<&str>,
        time_ns: u64,
    ) -> Self {
        let mut attributes = BTreeMap::new();
        attributes.insert(
            "agentwire.policy.stage".to_string(),
            OtelValue::String(stage.to_string()),
        );
        attributes.insert(
            "agentwire.policy.rule_id".to_string(),
            OtelValue::String(rule_id.to_string()),
        );
        attributes.insert(
            "agentwire.policy.action".to_string(),
            OtelValue::String(action.to_string()),
        );
        if let Some(tool) = tool_name {
            attributes.insert(
                "gen_ai.tool.name".to_string(),
                OtelValue::String(tool.to_string()),
            );
        }

        let mut ev_attrs = BTreeMap::new();
        ev_attrs.insert(
            "agentwire.policy.rule_id".to_string(),
            OtelValue::String(rule_id.to_string()),
        );
        ev_attrs.insert(
            "agentwire.policy.action".to_string(),
            OtelValue::String(action.to_string()),
        );
        let events = vec![OtelSpanEvent {
            name: format!("agentwire.policy.{action}"),
            time_unix_nano: time_ns,
            attributes: ev_attrs,
        }];

        let is_error = matches!(action, "block" | "halt_session");
        Self {
            trace_id,
            span_id: new_span_id(),
            parent_span_id,
            name: format!("policy.{action} {rule_id}"),
            kind: 1, // SPAN_KIND_INTERNAL
            start_time_unix_nano: time_ns,
            end_time_unix_nano: time_ns,
            attributes,
            events,
            is_error,
            error_message: is_error.then(|| format!("policy {action}: {rule_id}")),
        }
    }
}

/// Serializes spans into a spec-compliant OTLP/HTTP v1 JSON `ExportTraceServiceRequest`.
pub fn build_otlp_trace_payload(service_name: &str, spans: &[OtelSpan]) -> Value {
    let encoded_spans: Vec<Value> = spans
        .iter()
        .map(|s| {
            let attrs: Vec<Value> = s
                .attributes
                .iter()
                .map(|(k, v)| json!({ "key": k, "value": v.to_otlp_json() }))
                .collect();
            let events: Vec<Value> = s
                .events
                .iter()
                .map(|ev| {
                    let ev_attrs: Vec<Value> = ev
                        .attributes
                        .iter()
                        .map(|(k, v)| json!({ "key": k, "value": v.to_otlp_json() }))
                        .collect();
                    json!({
                        "name": ev.name,
                        "timeUnixNano": ev.time_unix_nano.to_string(),
                        "attributes": ev_attrs,
                    })
                })
                .collect();

            let mut obj = json!({
                "traceId": s.trace_id,
                "spanId": s.span_id,
                "name": s.name,
                "kind": s.kind,
                "startTimeUnixNano": s.start_time_unix_nano.to_string(),
                "endTimeUnixNano": s.end_time_unix_nano.to_string(),
                "attributes": attrs,
                "events": events,
                "status": {
                    "code": if s.is_error { 2 } else { 1 },
                    "message": s.error_message.clone().unwrap_or_default(),
                }
            });
            if let Some(parent) = &s.parent_span_id
                && let Some(map) = obj.as_object_mut()
            {
                map.insert("parentSpanId".to_string(), Value::String(parent.clone()));
            }
            obj
        })
        .collect();

    json!({
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        { "key": "service.name", "value": { "stringValue": service_name } },
                        { "key": "service.version", "value": { "stringValue": env!("CARGO_PKG_VERSION") } },
                        { "key": "telemetry.sdk.name", "value": { "stringValue": "agentwire-otel" } },
                        { "key": "telemetry.sdk.language", "value": { "stringValue": "rust" } }
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {
                            "name": "agentwire.gen_ai",
                            "version": env!("CARGO_PKG_VERSION")
                        },
                        "spans": encoded_spans
                    }
                ]
            }
        ]
    })
}

/// Native async OTLP/HTTP (`application/json`) exporter for zero-PII `gen_ai.*` traces.
#[derive(Clone)]
pub struct OtlpHttpExporter {
    endpoint: String,
    headers: HeaderMap,
    client: reqwest::Client,
    service_name: String,
    trace_id: String,
    root_span_id: String,
    session_start_ns: u64,
    pending: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl OtlpHttpExporter {
    /// Builds an `OtlpHttpExporter` from validated `OtlpConfig`.
    ///
    /// Returns `Ok(None)` when `config.endpoint` is `None`.
    pub fn from_config(config: &OtlpConfig) -> Result<Option<Self>, OtelError> {
        let Some(endpoint) = config.endpoint.as_ref().map(|s| s.trim()) else {
            return Ok(None);
        };
        if !(endpoint.starts_with("http://") || endpoint.starts_with("https://")) {
            return Err(OtelError::Config(format!(
                "otlp endpoint must start with http:// or https://: `{endpoint}`"
            )));
        }

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        for (k, v) in &config.headers {
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|err| {
                OtelError::Config(format!("invalid otlp header name `{k}`: {err}"))
            })?;
            let value = HeaderValue::from_str(v).map_err(|err| {
                OtelError::Config(format!("invalid otlp header value for `{k}`: {err}"))
            })?;
            headers.insert(name, value);
        }

        Ok(Some(Self {
            endpoint: endpoint.to_string(),
            headers,
            client: reqwest::Client::new(),
            service_name: "agentwire".to_string(),
            trace_id: new_trace_id(),
            root_span_id: new_span_id(),
            session_start_ns: now_unix_nano(),
            pending: Arc::new(Mutex::new(Vec::new())),
        }))
    }

    /// Returns the trace ID for this session.
    pub fn trace_id(&self) -> &str {
        &self.trace_id
    }

    /// Returns the root session span ID used as `parent_span_id` for child LLM/MCP spans.
    pub fn root_span_id(&self) -> &str {
        &self.root_span_id
    }

    /// Returns the session start timestamp in Unix nanoseconds.
    pub fn session_start_ns(&self) -> u64 {
        self.session_start_ns
    }

    /// Sends a batch of zero-PII spans over OTLP/HTTP (`application/json`).
    pub async fn export_spans(&self, spans: &[OtelSpan]) -> Result<(), OtelError> {
        if spans.is_empty() {
            return Ok(());
        }
        let payload = build_otlp_trace_payload(&self.service_name, spans);
        let resp = self
            .client
            .post(&self.endpoint)
            .headers(self.headers.clone())
            .json(&payload)
            .send()
            .await
            .map_err(|err| OtelError::Export(err.to_string()))?;

        if !resp.status().is_success() {
            return Err(OtelError::Export(format!(
                "otlp collector returned HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }

    /// Emits a child LLM span asynchronously without blocking the proxy hot path.
    pub fn spawn_llm_span(
        &self,
        attrs: GenAiSpanAttributes,
        start_ns: u64,
        end_ns: u64,
        status_code: Option<u16>,
    ) {
        let span = OtelSpan::llm_call(
            self.trace_id.clone(),
            Some(self.root_span_id.clone()),
            &attrs,
            start_ns,
            end_ns,
            status_code,
        );
        self.spawn_span(span);
    }

    /// Emits a child MCP tool span asynchronously without blocking the proxy hot path.
    pub fn spawn_mcp_span(
        &self,
        server_name: String,
        tool_name: String,
        args_sha256: Option<String>,
        start_ns: u64,
        end_ns: u64,
        policy_rule_and_action: Option<(String, String)>,
    ) {
        let policy_ref = policy_rule_and_action
            .as_ref()
            .map(|(r, a)| (r.as_str(), a.as_str()));
        let span = OtelSpan::mcp_tool_call(
            self.trace_id.clone(),
            Some(self.root_span_id.clone()),
            &server_name,
            &tool_name,
            args_sha256.as_deref(),
            start_ns,
            end_ns,
            policy_ref,
        );
        self.spawn_span(span);
    }

    /// Emits a zero-PII policy guardrail span asynchronously without blocking the proxy hot path.
    pub fn spawn_policy_span(
        &self,
        stage: &str,
        rule_id: &str,
        action: &str,
        tool_name: Option<&str>,
    ) {
        let span = OtelSpan::policy_event(
            self.trace_id.clone(),
            Some(self.root_span_id.clone()),
            stage,
            rule_id,
            action,
            tool_name,
            now_unix_nano(),
        );
        self.spawn_span(span);
    }

    /// Awaits all in-flight asynchronous span exports up to `timeout`.
    pub async fn flush(&self, timeout: Duration) {
        let handles: Vec<JoinHandle<()>> = self
            .pending
            .lock()
            .map(|mut guard| std::mem::take(&mut *guard))
            .unwrap_or_default();
        if handles.is_empty() {
            return;
        }
        let _ = tokio::time::timeout(timeout, async move {
            for handle in handles {
                let _ = handle.await;
            }
        })
        .await;
    }

    /// Flushes all pending child spans and emits the root session span when a wrapped session finishes.
    pub async fn finish_session_span(
        &self,
        session_id: SessionId,
        command: &str,
        status: &str,
        total_cost_usd: f64,
    ) -> Result<(), OtelError> {
        self.flush(Duration::from_secs(5)).await;
        let span = OtelSpan::session_root(
            self.trace_id.clone(),
            self.root_span_id.clone(),
            session_id,
            command,
            self.session_start_ns,
            now_unix_nano(),
            status,
            total_cost_usd,
        );
        self.export_spans(&[span]).await
    }

    fn spawn_span(&self, span: OtelSpan) {
        let exporter = self.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let task = rt.spawn(async move {
                let _ = exporter.export_spans(&[span]).await;
            });
            if let Ok(mut guard) = self.pending.lock() {
                guard.retain(|h| !h.is_finished());
                guard.push(task);
            }
        }
    }
}

impl TelemetryExporter for OtlpHttpExporter {
    fn export_gen_ai_span(&self, span: &GenAiSpanAttributes) -> Result<(), OtelError> {
        let now = now_unix_nano();
        self.spawn_llm_span(span.clone(), now, now, Some(200));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::{Json, Router};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn otlp_payload_adheres_to_gen_ai_conventions_and_contains_zero_pii() {
        let trace_id = new_trace_id();
        let root_id = new_span_id();
        let session_id = SessionId::new();

        let root = OtelSpan::session_root(
            trace_id.clone(),
            root_id.clone(),
            session_id,
            "/usr/local/bin/claude --api-key super-secret-value",
            1_000,
            2_000,
            "completed",
            0.012,
        );
        let llm = OtelSpan::llm_call(
            trace_id.clone(),
            Some(root_id.clone()),
            &GenAiSpanAttributes {
                system: "anthropic".to_string(),
                request_model: "claude-3-7-sonnet".to_string(),
                input_tokens: 1500,
                output_tokens: 300,
                cost_usd: 0.009,
                redaction_count: 2,
            },
            1_100,
            1_500,
            Some(200),
        );
        let mcp = OtelSpan::mcp_tool_call(
            trace_id,
            Some(root_id),
            "filesystem",
            "read_file",
            Some("deadbeef"),
            1_600,
            1_700,
            Some(("destructive_command", "block")),
        );

        let payload = build_otlp_trace_payload("agentwire", &[root, llm, mcp]);
        let serialized = payload.to_string();

        // Zero raw CLI args or secrets leaked.
        assert!(!serialized.contains("super-secret-value"));
        assert!(serialized.contains("gen_ai.system"));
        assert!(serialized.contains("gen_ai.request.model"));
        assert!(serialized.contains("gen_ai.usage.input_tokens"));
        assert!(serialized.contains("gen_ai.usage.output_tokens"));
        assert!(serialized.contains("agentwire.policy.redaction"));
        assert!(serialized.contains("agentwire.policy.block"));
    }

    type CapturedRequest = Arc<Mutex<Option<(String, Value)>>>;

    #[tokio::test]
    async fn otlp_http_exporter_posts_json_with_auth_header() {
        let captured: CapturedRequest = Arc::new(Mutex::new(None));
        let state = Arc::clone(&captured);

        let app = Router::new()
            .route(
                "/v1/traces",
                post(
                    |State(store): State<CapturedRequest>,
                     headers: HeaderMap,
                     Json(body): Json<Value>| async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        *store.lock().unwrap() = Some((auth, body));
                        StatusCode::OK
                    },
                ),
            )
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cfg = OtlpConfig::from_cli(
            Some(format!("http://{addr}/v1/traces")),
            &["Authorization=Api-Token dt0c01.test".to_string()],
        )
        .expect("valid otlp config");
        let exporter = OtlpHttpExporter::from_config(&cfg)
            .expect("build exporter")
            .expect("exporter enabled");

        let span = OtelSpan::llm_call(
            exporter.trace_id().to_string(),
            Some(exporter.root_span_id().to_string()),
            &GenAiSpanAttributes {
                system: "openai".to_string(),
                request_model: "gpt-4o".to_string(),
                input_tokens: 500,
                output_tokens: 100,
                cost_usd: 0.00225,
                redaction_count: 0,
            },
            10_000,
            20_000,
            Some(200),
        );
        exporter.export_spans(&[span]).await.expect("export spans");

        let guard = captured.lock().unwrap();
        let (auth, body) = guard.as_ref().expect("collector received request");
        assert_eq!(auth, "Api-Token dt0c01.test");
        assert_eq!(
            body["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["name"],
            "chat gpt-4o"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn finish_session_span_flushes_spawned_child_spans_before_returning() {
        let received: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let state = Arc::clone(&received);

        let app = Router::new()
            .route(
                "/v1/traces",
                post(
                    |State(store): State<Arc<Mutex<Vec<String>>>>, Json(body): Json<Value>| async move {
                        if let Some(spans) =
                            body["resourceSpans"][0]["scopeSpans"][0]["spans"].as_array()
                        {
                            let mut guard = store.lock().unwrap();
                            for s in spans {
                                if let Some(name) = s["name"].as_str() {
                                    guard.push(name.to_string());
                                }
                            }
                        }
                        StatusCode::OK
                    },
                ),
            )
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cfg = OtlpConfig::from_cli(Some(format!("http://{addr}/v1/traces")), &[])
            .expect("valid config");
        let exporter = OtlpHttpExporter::from_config(&cfg)
            .expect("build")
            .expect("enabled");

        exporter.spawn_llm_span(
            GenAiSpanAttributes {
                system: "anthropic".to_string(),
                request_model: "claude-3-7-sonnet".to_string(),
                input_tokens: 120,
                output_tokens: 30,
                cost_usd: 0.0008,
                redaction_count: 0,
            },
            1_000,
            2_000,
            Some(200),
        );
        exporter.spawn_policy_span(
            "post_llm",
            "destructive_command",
            "block",
            Some("run_shell"),
        );

        exporter
            .finish_session_span(SessionId::new(), "claude --help", "completed", 0.0008)
            .await
            .expect("finish session span");

        let names = received.lock().unwrap().clone();
        assert!(names.contains(&"chat claude-3-7-sonnet".to_string()));
        assert!(names.contains(&"policy.block destructive_command".to_string()));
        assert!(names.contains(&"agentwire.session".to_string()));

        handle.abort();
    }

    #[test]
    fn dynatrace_dashboard_dql_matches_emitted_otlp_attributes() {
        let raw = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/dashboards/dynatrace-gen-ai.json"
        ))
        .expect("read dynatrace-gen-ai.json");
        let dashboard: Value = serde_json::from_str(&raw).expect("valid dashboard json");
        assert!(dashboard.get("version").is_some());
        let tiles = dashboard["tiles"].as_object().expect("tiles object");

        // Build representative spans covering every AgentWire OTel span kind.
        let trace_id = new_trace_id();
        let root_id = new_span_id();
        let spans = vec![
            OtelSpan::session_root(
                trace_id.clone(),
                root_id.clone(),
                SessionId::new(),
                "claude",
                1_000,
                2_000,
                "completed",
                0.01,
            ),
            OtelSpan::llm_call(
                trace_id.clone(),
                Some(root_id.clone()),
                &GenAiSpanAttributes {
                    system: "anthropic".to_string(),
                    request_model: "claude-3-7-sonnet".to_string(),
                    input_tokens: 100,
                    output_tokens: 50,
                    cost_usd: 0.001,
                    redaction_count: 1,
                },
                1_100,
                1_500,
                Some(200),
            ),
            OtelSpan::mcp_tool_call(
                trace_id.clone(),
                Some(root_id.clone()),
                "github",
                "get_issue",
                Some("abc123def456"),
                1_600,
                1_700,
                None,
            ),
            OtelSpan::policy_event(
                trace_id,
                Some(root_id),
                "pre_mcp",
                "destructive_rm_rf",
                "block",
                Some("shell_exec"),
                1_800,
            ),
        ];

        let payload = build_otlp_trace_payload("agentwire", &spans);
        let mut emitted_attrs = std::collections::BTreeSet::new();
        let mut emitted_events = std::collections::BTreeSet::new();
        for scope in payload["resourceSpans"][0]["scopeSpans"]
            .as_array()
            .unwrap()
        {
            for span in scope["spans"].as_array().unwrap() {
                if let Some(attrs) = span["attributes"].as_array() {
                    for attr in attrs {
                        if let Some(k) = attr["key"].as_str() {
                            emitted_attrs.insert(k.to_string());
                        }
                    }
                }
                if let Some(events) = span["events"].as_array() {
                    for ev in events {
                        if let Some(name) = ev["name"].as_str() {
                            emitted_events.insert(name.to_string());
                        }
                    }
                }
            }
        }

        // Verify every DQL data tile queries valid emitted attribute keys & event prefixes.
        let required_attrs = [
            "gen_ai.system",
            "gen_ai.request.model",
            "gen_ai.operation.name",
            "gen_ai.usage.input_tokens",
            "gen_ai.usage.output_tokens",
            "agentwire.cost_usd",
            "mcp.server.name",
            "gen_ai.tool.name",
        ];
        for key in required_attrs {
            assert!(
                emitted_attrs.contains(key),
                "dashboard DQL attribute `{key}` is not emitted in OTLP payload: {emitted_attrs:?}"
            );
        }
        assert!(
            emitted_events
                .iter()
                .any(|e| e.starts_with("agentwire.policy.")),
            "expected agentwire.policy.* span event, got: {emitted_events:?}"
        );

        let mut data_tiles = 0;
        for tile in tiles.values() {
            if tile["type"] == "data" {
                data_tiles += 1;
                let query = tile["query"].as_str().expect("data tile query");
                assert!(query.starts_with("fetch spans"), "query: {query}");
                assert!(
                    query.contains("service.name == $service_name"),
                    "query missing $service_name filter: {query}"
                );
            }
        }
        assert!(data_tiles >= 5, "expected >=5 data tiles, got {data_tiles}");
    }
}
