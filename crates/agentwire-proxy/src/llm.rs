//! Loopback HTTP reverse proxy for Anthropic, OpenAI, and Gemini APIs.
//!
//! Supports zero-buffer SSE streaming relay, pre-LLM egress secret scrubbing,
//! token/USD accounting, post-LLM tool-call guarding, and SHA-256 loop breaking.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use agentwire_core::{LlmProvider, PolicyAction, TokenUsage, estimate_cost_usd};
use agentwire_otel::{GenAiSpanAttributes, now_unix_nano};
use agentwire_policy::{
    BudgetTracker, EgressScrubber, LoopBreaker, LoopCheckResult, PolicyError, ToolGuard,
};
use agentwire_storage::{LlmCallRecord, PolicyDecisionRecord};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use futures_util::StreamExt;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::{BoundProxy, ProxyConfig, ProxyError, ProxyRuntime};

/// Binds the loopback HTTP reverse proxy and spawns its Axum server task.
pub async fn start_llm_proxy(
    config: ProxyConfig,
    runtime: Arc<ProxyRuntime>,
) -> Result<(BoundProxy, JoinHandle<()>), ProxyError> {
    let listener = TcpListener::bind(config.bind_addr)
        .await
        .map_err(|err| ProxyError::Bind(err.to_string()))?;
    let local_addr = listener
        .local_addr()
        .map_err(|err| ProxyError::Bind(err.to_string()))?;

    let app = Router::new()
        .route("/v1/anthropic/{*path}", any(handle_anthropic_wildcard))
        .route("/v1/openai/{*path}", any(handle_openai_wildcard))
        .route("/v1/gemini/{*path}", any(handle_gemini_wildcard))
        .route("/v1/messages", any(handle_anthropic_messages))
        .route("/v1/chat/completions", any(handle_openai_chat))
        .route("/v1/responses", any(handle_openai_responses))
        .with_state(runtime);

    let handle = tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, app).await {
            tracing::error!("agentwire llm proxy terminated with error: {err}");
        }
    });

    Ok((BoundProxy { local_addr }, handle))
}

async fn handle_anthropic_wildcard(
    State(runtime): State<Arc<ProxyRuntime>>,
    Path(path): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    forward_request(
        runtime,
        LlmProvider::Anthropic,
        &format!("/{path}"),
        uri.query(),
        method,
        headers,
        body,
    )
    .await
}

async fn handle_openai_wildcard(
    State(runtime): State<Arc<ProxyRuntime>>,
    Path(path): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    forward_request(
        runtime,
        LlmProvider::OpenAi,
        &format!("/{path}"),
        uri.query(),
        method,
        headers,
        body,
    )
    .await
}

async fn handle_gemini_wildcard(
    State(runtime): State<Arc<ProxyRuntime>>,
    Path(path): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    forward_request(
        runtime,
        LlmProvider::Gemini,
        &format!("/{path}"),
        uri.query(),
        method,
        headers,
        body,
    )
    .await
}

async fn handle_anthropic_messages(
    State(runtime): State<Arc<ProxyRuntime>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    forward_request(
        runtime,
        LlmProvider::Anthropic,
        "/v1/messages",
        uri.query(),
        method,
        headers,
        body,
    )
    .await
}

async fn handle_openai_chat(
    State(runtime): State<Arc<ProxyRuntime>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    forward_request(
        runtime,
        LlmProvider::OpenAi,
        "/v1/chat/completions",
        uri.query(),
        method,
        headers,
        body,
    )
    .await
}

async fn handle_openai_responses(
    State(runtime): State<Arc<ProxyRuntime>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    forward_request(
        runtime,
        LlmProvider::OpenAi,
        "/v1/responses",
        uri.query(),
        method,
        headers,
        body,
    )
    .await
}

async fn forward_request(
    runtime: Arc<ProxyRuntime>,
    provider: LlmProvider,
    endpoint_path: &str,
    query: Option<&str>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // Stage 0: fail closed if budget cap is already exhausted.
    if let Err(PolicyError::BudgetExceeded { spent_usd, cap_usd }) = runtime.policy.check_budget() {
        let reason = format!("budget cap exceeded: spent ${spent_usd:.4} >= cap ${cap_usd:.4}");
        record_halt(&runtime, "pre_llm_egress", "budget_cap", &reason);
        return json_error(StatusCode::TOO_MANY_REQUESTS, "budget_exceeded", &reason);
    }

    // Stage 1: pre-LLM egress redaction.
    let mut redaction_count: u64 = 0;
    let mut req_model = "unknown".to_string();
    let outbound_body = if let Ok(text) = std::str::from_utf8(&body) {
        if let Ok(val) = serde_json::from_str::<Value>(text)
            && let Some(m) = val.get("model").and_then(Value::as_str)
        {
            req_model = m.to_string();
        }
        match runtime.policy.scrub(text) {
            Ok(result) => {
                if !result.matches.is_empty() {
                    redaction_count = result.matches.len() as u64;
                    let summary = result
                        .matches
                        .iter()
                        .map(|m| m.kind.as_str())
                        .collect::<Vec<_>>()
                        .join(",");
                    let event_id = runtime.emit_event(
                        "policy",
                        format!("[REDACT] {redaction_count} secret(s) scrubbed ({summary})"),
                        json!({
                            "stage": "pre_llm_egress",
                            "action": "redact",
                            "redaction_count": redaction_count,
                            "types": summary,
                        }),
                    );
                    let _ = runtime
                        .storage
                        .record_policy_decision(&PolicyDecisionRecord {
                            session_id: runtime.session_id,
                            event_id,
                            stage: "pre_llm_egress".to_string(),
                            rule_id: "egress_scrubber".to_string(),
                            action: "redact".to_string(),
                            reason: format!("scrubbed {redaction_count} secret(s) before egress"),
                            redacted_diff: Some(summary),
                        });
                }
                Bytes::from(result.scrubbed)
            }
            Err(err) => {
                let reason = format!("egress scrubber failed (fail-closed): {err}");
                return json_error(StatusCode::FORBIDDEN, "policy_error", &reason);
            }
        }
    } else {
        body
    };

    let base = runtime.upstream_for(provider);
    let base_trimmed = base.trim_end_matches('/');
    let url = match query {
        Some(q) if !q.is_empty() => format!("{base_trimmed}{endpoint_path}?{q}"),
        _ => format!("{base_trimmed}{endpoint_path}"),
    };

    let start = Instant::now();
    let req_method =
        reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap_or(reqwest::Method::POST);
    let mut builder = runtime.http_client.request(req_method, &url);

    for (name, value) in &headers {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "accept-encoding" | "connection" | "transfer-encoding"
        ) {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_bytes());
    }
    builder = builder.body(outbound_body);

    let upstream = match builder.send().await {
        Ok(resp) => resp,
        Err(err) => {
            let msg = format!("upstream {provider:?} request failed: {err}");
            return json_error(StatusCode::BAD_GATEWAY, "upstream_error", &msg);
        }
    };

    let status =
        StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let resp_headers = copy_response_headers(upstream.headers());
    let is_sse = upstream
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));

    if is_sse {
        let endpoint_owned = endpoint_path.to_string();
        let tap = Arc::new(Mutex::new(SseTap::new(provider, req_model)));
        let tap_for_stream = Arc::clone(&tap);
        let rt_for_stream = Arc::clone(&runtime);

        let stream = upstream.bytes_stream().map(move |chunk| {
            if let Ok(bytes) = &chunk
                && let Ok(mut guard) = tap_for_stream.lock()
            {
                guard.push_bytes(bytes);
            }
            chunk.map_err(std::io::Error::other)
        });

        let final_stream =
            futures_util::stream::unfold((Box::pin(stream), false), move |(mut inner, done)| {
                let tap_end = Arc::clone(&tap);
                let rt_end = Arc::clone(&rt_for_stream);
                let endpoint_end = endpoint_owned.clone();
                async move {
                    if done {
                        return None;
                    }
                    match inner.next().await {
                        Some(item) => Some((item, (inner, false))),
                        None => {
                            let (model, usage) = tap_end
                                .lock()
                                .map(|mut g| g.finish())
                                .unwrap_or_else(|_| ("unknown".to_string(), TokenUsage::default()));
                            finalize_llm_call(
                                &rt_end,
                                provider,
                                &model,
                                &endpoint_end,
                                true,
                                status.as_u16(),
                                start.elapsed().as_millis() as u64,
                                usage,
                                redaction_count,
                            );
                            None
                        }
                    }
                }
            });

        let mut response = Response::new(Body::from_stream(final_stream));
        *response.status_mut() = status;
        *response.headers_mut() = resp_headers;
        return response;
    }

    // Non-streaming path: inspect usage, budget, tool calls, and loop breaker.
    let resp_bytes = match upstream.bytes().await {
        Ok(b) => b,
        Err(err) => {
            return json_error(
                StatusCode::BAD_GATEWAY,
                "upstream_read_error",
                &err.to_string(),
            );
        }
    };

    let latency_ms = start.elapsed().as_millis() as u64;
    let mut usage = TokenUsage::default();
    let mut model = req_model;
    let mut tool_calls: Vec<(String, Value)> = Vec::new();

    if let Ok(val) = serde_json::from_slice::<Value>(&resp_bytes) {
        if let Some(m) = val.get("model").and_then(Value::as_str) {
            model = m.to_string();
        }
        usage = extract_usage(provider, &val);
        tool_calls = extract_tool_calls(provider, &val);
    }

    let budget_exceeded = finalize_llm_call(
        &runtime,
        provider,
        &model,
        endpoint_path,
        false,
        status.as_u16(),
        latency_ms,
        usage,
        redaction_count,
    );
    if let Some(reason) = budget_exceeded {
        return json_error(StatusCode::TOO_MANY_REQUESTS, "budget_exceeded", &reason);
    }

    // Stage 2: post-LLM tool-call inspection and SHA-256 loop breaker.
    for (tool_name, args) in tool_calls {
        match runtime.policy.inspect_tool_call(&tool_name, &args) {
            Ok(verdict) if verdict.action == PolicyAction::Block => {
                let event_id = runtime.emit_event(
                    "policy",
                    format!("[BLOCK] {tool_name}: {}", verdict.reason),
                    json!({
                        "stage": "post_llm",
                        "rule_id": verdict.rule_id,
                        "action": "block",
                        "tool_name": tool_name,
                        "reason": verdict.reason,
                    }),
                );
                let _ = runtime
                    .storage
                    .record_policy_decision(&PolicyDecisionRecord {
                        session_id: runtime.session_id,
                        event_id,
                        stage: "post_llm".to_string(),
                        rule_id: verdict.rule_id.clone(),
                        action: "block".to_string(),
                        reason: verdict.reason.clone(),
                        redacted_diff: None,
                    });
                if let Some(otel) = &runtime.otel {
                    otel.spawn_policy_span("post_llm", &verdict.rule_id, "block", Some(&tool_name));
                }
                return json_error(StatusCode::FORBIDDEN, "policy_blocked", &verdict.reason);
            }
            Ok(_) => {}
            Err(err) => {
                let reason = format!("post-llm policy error: {err}");
                return json_error(StatusCode::FORBIDDEN, "policy_error", &reason);
            }
        }

        match runtime.policy.check_and_record(&tool_name, &args) {
            Ok(LoopCheckResult::LoopDetected {
                fingerprint,
                repeat_count,
            }) => {
                let reason = format!(
                    "loop breaker halted session: {tool_name} repeated {repeat_count}x (sha256={})",
                    &fingerprint[..12.min(fingerprint.len())]
                );
                record_halt(&runtime, "post_llm", "sha256_loop_breaker", &reason);
                return json_error(StatusCode::TOO_MANY_REQUESTS, "loop_detected", &reason);
            }
            Ok(LoopCheckResult::Ok { .. }) => {}
            Err(err) => {
                let reason = format!("loop breaker error: {err}");
                return json_error(StatusCode::FORBIDDEN, "policy_error", &reason);
            }
        }
    }

    let mut response = Response::new(Body::from(resp_bytes));
    *response.status_mut() = status;
    *response.headers_mut() = resp_headers;
    response
}

#[allow(clippy::too_many_arguments)]
fn finalize_llm_call(
    runtime: &ProxyRuntime,
    provider: LlmProvider,
    model: &str,
    endpoint: &str,
    streaming: bool,
    status_code: u16,
    latency_ms: u64,
    usage: TokenUsage,
    redaction_count: u64,
) -> Option<String> {
    let cost_usd = estimate_cost_usd(provider, model, &usage);
    let event_id = runtime.emit_event(
        "llm_response",
        format!(
            "[LLM] {} {status_code} {model} ({}/{} tok, ${cost_usd:.5}, {latency_ms}ms)",
            provider.otel_system(),
            usage.input_tokens,
            usage.output_tokens,
        ),
        json!({
            "provider": provider.otel_system(),
            "model": model,
            "endpoint": endpoint,
            "streaming": streaming,
            "status_code": status_code,
            "latency_ms": latency_ms,
            "input_tokens": usage.input_tokens,
            "output_tokens": usage.output_tokens,
            "cached_tokens": usage.cached_tokens,
            "cost_usd": cost_usd,
            "redaction_count": redaction_count,
        }),
    );

    let _ = runtime.storage.record_llm_call(&LlmCallRecord {
        session_id: runtime.session_id,
        event_id,
        provider: provider.otel_system().to_string(),
        model: model.to_string(),
        endpoint: endpoint.to_string(),
        streaming,
        status_code: Some(status_code),
        latency_ms: Some(latency_ms),
        input_tokens: usage.input_tokens,
        output_tokens: usage.output_tokens,
        cached_tokens: usage.cached_tokens,
        cost_usd,
        redaction_count,
    });

    if let Some(otel) = &runtime.otel {
        let end_ns = now_unix_nano();
        let start_ns = end_ns.saturating_sub(latency_ms.saturating_mul(1_000_000));
        otel.spawn_llm_span(
            GenAiSpanAttributes {
                system: provider.otel_system().to_string(),
                request_model: model.to_string(),
                input_tokens: usage.input_tokens,
                output_tokens: usage.output_tokens,
                cost_usd,
                redaction_count,
            },
            start_ns,
            end_ns,
            Some(status_code),
        );
    }

    if let Err(PolicyError::BudgetExceeded { spent_usd, cap_usd }) =
        runtime.policy.record_usage(&usage, cost_usd)
    {
        let reason = format!("budget cap exceeded: spent ${spent_usd:.4} >= cap ${cap_usd:.4}");
        record_halt(runtime, "post_llm", "budget_cap", &reason);
        return Some(reason);
    }
    None
}

fn record_halt(runtime: &ProxyRuntime, stage: &str, rule_id: &str, reason: &str) {
    let event_id = runtime.emit_event(
        "policy",
        format!("[HALT] {reason}"),
        json!({
            "stage": stage,
            "rule_id": rule_id,
            "action": "halt_session",
            "reason": reason,
        }),
    );
    let _ = runtime
        .storage
        .record_policy_decision(&PolicyDecisionRecord {
            session_id: runtime.session_id,
            event_id,
            stage: stage.to_string(),
            rule_id: rule_id.to_string(),
            action: "halt_session".to_string(),
            reason: reason.to_string(),
            redacted_diff: None,
        });
    if let Some(otel) = &runtime.otel {
        otel.spawn_policy_span(stage, rule_id, "halt_session", None);
    }
    runtime.trigger_halt(reason.to_string());
}

fn copy_response_headers(src: &reqwest::header::HeaderMap) -> HeaderMap {
    let mut dst = HeaderMap::new();
    for (name, val) in src {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "content-length" | "transfer-encoding" | "connection" | "content-encoding"
        ) {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(name.as_str().as_bytes()),
            HeaderValue::from_bytes(val.as_bytes()),
        ) {
            dst.insert(hn, hv);
        }
    }
    dst
}

fn json_error(status: StatusCode, code: &str, message: &str) -> Response {
    let body = json!({
        "error": {
            "type": code,
            "message": message,
        }
    });
    (status, axum::Json(body)).into_response()
}

fn extract_usage(provider: LlmProvider, val: &Value) -> TokenUsage {
    let Some(usage) = val.get("usage") else {
        return TokenUsage::default();
    };
    match provider {
        LlmProvider::Anthropic => TokenUsage {
            input_tokens: usage
                .get("input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            output_tokens: usage
                .get("output_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            cached_tokens: usage
                .get("cache_read_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        },
        LlmProvider::OpenAi => TokenUsage {
            input_tokens: usage
                .get("prompt_tokens")
                .or_else(|| usage.get("input_tokens"))
                .and_then(Value::as_u64)
                .unwrap_or(0),
            output_tokens: usage
                .get("completion_tokens")
                .or_else(|| usage.get("output_tokens"))
                .and_then(Value::as_u64)
                .unwrap_or(0),
            cached_tokens: 0,
        },
        LlmProvider::Gemini => TokenUsage::default(),
    }
}

fn extract_tool_calls(provider: LlmProvider, val: &Value) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    match provider {
        LlmProvider::Anthropic => {
            if let Some(items) = val.get("content").and_then(Value::as_array) {
                for item in items {
                    if item.get("type").and_then(Value::as_str) == Some("tool_use")
                        && let Some(name) = item.get("name").and_then(Value::as_str)
                    {
                        let args = item.get("input").cloned().unwrap_or_else(|| json!({}));
                        out.push((name.to_string(), args));
                    }
                }
            }
        }
        LlmProvider::OpenAi => {
            if let Some(choices) = val.get("choices").and_then(Value::as_array) {
                for choice in choices {
                    if let Some(tcs) = choice
                        .get("message")
                        .and_then(|m| m.get("tool_calls"))
                        .and_then(Value::as_array)
                    {
                        for tc in tcs {
                            if let Some(func) = tc.get("function")
                                && let Some(name) = func.get("name").and_then(Value::as_str)
                            {
                                let args = func
                                    .get("arguments")
                                    .and_then(Value::as_str)
                                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                                    .unwrap_or_else(|| json!({}));
                                out.push((name.to_string(), args));
                            }
                        }
                    }
                }
            }
        }
        LlmProvider::Gemini => {}
    }
    out
}

struct SseTap {
    provider: LlmProvider,
    model: String,
    usage: TokenUsage,
    buffer: String,
}

impl SseTap {
    fn new(provider: LlmProvider, model: String) -> Self {
        Self {
            provider,
            model,
            usage: TokenUsage::default(),
            buffer: String::new(),
        }
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        if let Ok(chunk) = std::str::from_utf8(bytes) {
            self.buffer.push_str(chunk);
            while let Some(pos) = self.buffer.find('\n') {
                let line = self.buffer[..pos].trim().to_string();
                self.buffer.drain(..=pos);
                self.parse_line(&line);
            }
        }
    }

    fn finish(&mut self) -> (String, TokenUsage) {
        let trailing = self.buffer.trim().to_string();
        self.buffer.clear();
        if !trailing.is_empty() {
            self.parse_line(&trailing);
        }
        (self.model.clone(), self.usage)
    }

    fn parse_line(&mut self, line: &str) {
        let Some(data) = line.strip_prefix("data:") else {
            return;
        };
        let data = data.trim();
        if data.is_empty() || data == "[DONE]" {
            return;
        }
        let Ok(val) = serde_json::from_str::<Value>(data) else {
            return;
        };
        match self.provider {
            LlmProvider::Anthropic => {
                if let Some(msg) = val.get("message") {
                    if let Some(m) = msg.get("model").and_then(Value::as_str) {
                        self.model = m.to_string();
                    }
                    if let Some(u) = msg.get("usage") {
                        self.usage.input_tokens = self
                            .usage
                            .input_tokens
                            .max(u.get("input_tokens").and_then(Value::as_u64).unwrap_or(0));
                    }
                }
                if let Some(u) = val.get("usage") {
                    self.usage.output_tokens = self
                        .usage
                        .output_tokens
                        .max(u.get("output_tokens").and_then(Value::as_u64).unwrap_or(0));
                }
            }
            LlmProvider::OpenAi => {
                if let Some(m) = val.get("model").and_then(Value::as_str) {
                    self.model = m.to_string();
                }
                if let Some(u) = val.get("usage") {
                    self.usage.input_tokens = self
                        .usage
                        .input_tokens
                        .max(u.get("prompt_tokens").and_then(Value::as_u64).unwrap_or(0));
                    self.usage.output_tokens = self.usage.output_tokens.max(
                        u.get("completion_tokens")
                            .and_then(Value::as_u64)
                            .unwrap_or(0),
                    );
                }
            }
            LlmProvider::Gemini => {}
        }
    }
}
