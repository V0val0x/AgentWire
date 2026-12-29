//! Transparent MCP `stdio` JSON-RPC 2.0 proxy enforcing Stage 3 pre-MCP gates.

use std::process::Stdio;
use std::sync::Arc;

use agentwire_core::PolicyAction;
use agentwire_otel::now_unix_nano;
use agentwire_policy::{DefaultLoopBreaker, LoopBreaker, LoopCheckResult, PolicyError, ToolGuard};
use agentwire_storage::{McpFrameRecord, PolicyDecisionRecord};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::Command;

use crate::{ProxyError, ProxyRuntime};

/// Proxies newline-delimited JSON-RPC 2.0 frames between client and MCP server streams.
pub async fn run_mcp_stdio_proxy<R1, W1, R2, W2>(
    client_in: R1,
    mut client_out: W1,
    mut server_in: W2,
    server_out: R2,
    server_name: String,
    runtime: Arc<ProxyRuntime>,
) -> Result<(), ProxyError>
where
    R1: AsyncBufRead + Unpin + Send + 'static,
    W1: AsyncWrite + Unpin + Send + 'static,
    R2: AsyncBufRead + Unpin + Send + 'static,
    W2: AsyncWrite + Unpin + Send + 'static,
{
    let (client_reply_tx, mut client_reply_rx) = tokio::sync::mpsc::unbounded_channel::<String>();

    // Single writer task for `client_out` so both server replies and policy errors stay atomic.
    let writer_handle = tokio::spawn(async move {
        while let Some(line) = client_reply_rx.recv().await {
            if client_out.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if !line.ends_with('\n') && client_out.write_all(b"\n").await.is_err() {
                break;
            }
            let _ = client_out.flush().await;
        }
    });

    // Server -> Client relay.
    let rt_s2c = Arc::clone(&runtime);
    let server_s2c = server_name.clone();
    let reply_tx_s2c = client_reply_tx.clone();
    let s2c_handle = tokio::spawn(async move {
        let mut lines = server_out.lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let is_error = serde_json::from_str::<Value>(trimmed)
                .ok()
                .is_some_and(|v| v.get("error").is_some());
            let _ = rt_s2c.storage.record_mcp_frame(&McpFrameRecord {
                session_id: rt_s2c.session_id,
                event_id: None,
                server_name: server_s2c.clone(),
                direction: "server_to_client".to_string(),
                method: None,
                tool_name: None,
                args_sha256: None,
                latency_ms: None,
                is_error,
                payload_json: trimmed.to_string(),
            });
            if reply_tx_s2c.send(line).is_err() {
                break;
            }
        }
    });

    // Client -> Server relay with Stage 3 pre-MCP policy gate.
    let mut client_lines = client_in.lines();
    while let Ok(Some(line)) = client_lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed = serde_json::from_str::<Value>(trimmed);
        let Ok(val) = parsed else {
            let err = json_rpc_error(None, -32700, "AgentWire rejected malformed JSON-RPC frame");
            let _ = client_reply_tx.send(err);
            continue;
        };

        let method = val
            .get("method")
            .and_then(Value::as_str)
            .map(str::to_string);
        let id = val.get("id").cloned();

        if method.as_deref() == Some("tools/call") {
            let tool_name = val
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let args = val
                .get("params")
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let fp = DefaultLoopBreaker::fingerprint(tool_name, &args).ok();

            if let Err(PolicyError::BudgetExceeded { spent_usd, cap_usd }) =
                runtime.policy.check_budget()
            {
                let msg = format!(
                    "AgentWire halted session: budget cap exceeded (${spent_usd:.4} >= ${cap_usd:.4})"
                );
                let _ = runtime.storage.record_mcp_frame(&McpFrameRecord {
                    session_id: runtime.session_id,
                    event_id: None,
                    server_name: server_name.clone(),
                    direction: "client_to_server".to_string(),
                    method,
                    tool_name: Some(tool_name.to_string()),
                    args_sha256: fp,
                    latency_ms: None,
                    is_error: true,
                    payload_json: json!({ "blocked": true, "reason": "budget_exceeded" })
                        .to_string(),
                });
                runtime.trigger_halt(msg.clone());
                let _ = client_reply_tx.send(json_rpc_error(id, -32002, &msg));
                break;
            }

            // Destructive tool guard.
            match runtime.policy.inspect_tool_call(tool_name, &args) {
                Ok(verdict) if verdict.action == PolicyAction::Block => {
                    let msg = format!(
                        "AgentWire policy blocked tool call `{tool_name}`: {}",
                        verdict.reason
                    );
                    let event_id = runtime.emit_event(
                        "policy",
                        format!(
                            "[BLOCK] mcp:{server_name} {tool_name} ({})",
                            verdict.rule_id
                        ),
                        json!({
                            "stage": "pre_mcp",
                            "server": server_name,
                            "tool_name": tool_name,
                            "rule_id": verdict.rule_id,
                            "action": "block",
                            "reason": verdict.reason,
                        }),
                    );
                    let _ = runtime
                        .storage
                        .record_policy_decision(&PolicyDecisionRecord {
                            session_id: runtime.session_id,
                            event_id,
                            stage: "pre_mcp".to_string(),
                            rule_id: verdict.rule_id.clone(),
                            action: "block".to_string(),
                            reason: verdict.reason.clone(),
                            redacted_diff: None,
                        });
                    let _ = runtime.storage.record_mcp_frame(&McpFrameRecord {
                        session_id: runtime.session_id,
                        event_id,
                        server_name: server_name.clone(),
                        direction: "client_to_server".to_string(),
                        method,
                        tool_name: Some(tool_name.to_string()),
                        args_sha256: fp.clone(),
                        latency_ms: None,
                        is_error: true,
                        payload_json: json!({ "blocked": true, "rule": verdict.reason })
                            .to_string(),
                    });
                    if let Some(otel) = &runtime.otel {
                        let now = now_unix_nano();
                        otel.spawn_mcp_span(
                            server_name.clone(),
                            tool_name.to_string(),
                            fp,
                            now,
                            now,
                            Some((verdict.rule_id, "block".to_string())),
                        );
                    }
                    let _ = client_reply_tx.send(json_rpc_error(id, -32001, &msg));
                    continue;
                }
                Ok(_) => {}
                Err(err) => {
                    let msg = format!("AgentWire policy error (fail-closed): {err}");
                    let _ = client_reply_tx.send(json_rpc_error(id, -32001, &msg));
                    continue;
                }
            }

            // SHA-256 loop breaker.
            match runtime.policy.check_and_record(tool_name, &args) {
                Ok(LoopCheckResult::LoopDetected {
                    fingerprint,
                    repeat_count,
                }) => {
                    let short = &fingerprint[..12.min(fingerprint.len())];
                    let msg = format!(
                        "AgentWire halted session: loop detected on `{tool_name}` ({repeat_count}x, sha256={short})"
                    );
                    let event_id = runtime.emit_event(
                        "policy",
                        format!("[HALT] mcp:{server_name} loop on {tool_name} ({repeat_count}x)"),
                        json!({
                            "stage": "pre_mcp",
                            "server": server_name,
                            "tool_name": tool_name,
                            "rule_id": "sha256_loop_breaker",
                            "action": "halt_session",
                            "fingerprint": fingerprint,
                            "repeat_count": repeat_count,
                        }),
                    );
                    let _ = runtime
                        .storage
                        .record_policy_decision(&PolicyDecisionRecord {
                            session_id: runtime.session_id,
                            event_id,
                            stage: "pre_mcp".to_string(),
                            rule_id: "sha256_loop_breaker".to_string(),
                            action: "halt_session".to_string(),
                            reason: msg.clone(),
                            redacted_diff: None,
                        });
                    let _ = runtime.storage.record_mcp_frame(&McpFrameRecord {
                        session_id: runtime.session_id,
                        event_id,
                        server_name: server_name.clone(),
                        direction: "client_to_server".to_string(),
                        method,
                        tool_name: Some(tool_name.to_string()),
                        args_sha256: Some(fingerprint.clone()),
                        latency_ms: None,
                        is_error: true,
                        payload_json: json!({ "halted": true, "repeat_count": repeat_count })
                            .to_string(),
                    });
                    if let Some(otel) = &runtime.otel {
                        let now = now_unix_nano();
                        otel.spawn_mcp_span(
                            server_name.clone(),
                            tool_name.to_string(),
                            Some(fingerprint),
                            now,
                            now,
                            Some((
                                "sha256_loop_breaker".to_string(),
                                "halt_session".to_string(),
                            )),
                        );
                    }
                    runtime.trigger_halt(msg.clone());
                    let _ = client_reply_tx.send(json_rpc_error(id, -32002, &msg));
                    break;
                }
                Ok(LoopCheckResult::Ok { .. }) => {}
                Err(err) => {
                    let msg = format!("AgentWire loop breaker error (fail-closed): {err}");
                    let _ = client_reply_tx.send(json_rpc_error(id, -32002, &msg));
                    break;
                }
            }

            let event_id = runtime.emit_event(
                "mcp_frame",
                format!("[MCP] {server_name} -> {tool_name}"),
                json!({ "server": server_name, "tool_name": tool_name, "args_sha256": fp }),
            );
            let _ = runtime.storage.record_mcp_frame(&McpFrameRecord {
                session_id: runtime.session_id,
                event_id,
                server_name: server_name.clone(),
                direction: "client_to_server".to_string(),
                method,
                tool_name: Some(tool_name.to_string()),
                args_sha256: fp.clone(),
                latency_ms: None,
                is_error: false,
                payload_json: trimmed.to_string(),
            });
            if let Some(otel) = &runtime.otel {
                let now = now_unix_nano();
                otel.spawn_mcp_span(
                    server_name.clone(),
                    tool_name.to_string(),
                    fp,
                    now,
                    now,
                    None,
                );
            }
        }

        if server_in.write_all(trimmed.as_bytes()).await.is_err()
            || server_in.write_all(b"\n").await.is_err()
        {
            break;
        }
        let _ = server_in.flush().await;
    }

    drop(server_in);
    drop(client_reply_tx);
    let _ = s2c_handle.await;
    let _ = writer_handle.await;
    Ok(())
}

/// Spawns a downstream MCP stdio server and proxies it through `run_mcp_stdio_proxy`.
pub async fn spawn_and_proxy_mcp_stdio(
    cmd: &[String],
    runtime: Arc<ProxyRuntime>,
) -> Result<(), ProxyError> {
    let Some((program, args)) = cmd.split_first() else {
        return Err(ProxyError::PolicyBlocked(
            "mcp-proxy requires a downstream command after `--`".to_string(),
        ));
    };

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .map_err(|err| ProxyError::Upstream(format!("failed spawning {program}: {err}")))?;

    let server_in = child
        .stdin
        .take()
        .ok_or_else(|| ProxyError::Upstream("missing child stdin".to_string()))?;
    let server_out = child
        .stdout
        .take()
        .ok_or_else(|| ProxyError::Upstream("missing child stdout".to_string()))?;

    let client_in = BufReader::new(tokio::io::stdin());
    let client_out = tokio::io::stdout();

    let result = run_mcp_stdio_proxy(
        client_in,
        client_out,
        server_in,
        BufReader::new(server_out),
        program.clone(),
        runtime,
    )
    .await;

    let _ = child.kill().await;
    result
}

fn json_rpc_error(id: Option<Value>, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": {
            "code": code,
            "message": message,
        }
    })
    .to_string()
}
