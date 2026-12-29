use std::sync::{Arc, Mutex};

use agentwire_core::SessionId;
use agentwire_policy::{DefaultPolicyEngine, PolicyConfig};
use agentwire_proxy::{ProxyConfig, ProxyRuntime, run_mcp_stdio_proxy, start_llm_proxy};
use agentwire_storage::{FlightRecorder, SqliteFlightRecorder};
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::Response;
use axum::routing::post;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

async fn start_mock_llm(
    captured: Arc<Mutex<Vec<String>>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock llm");
    let addr = listener.local_addr().expect("mock addr");

    let app = Router::new()
        .route(
            "/v1/messages",
            post(|State(cap): State<Arc<Mutex<Vec<String>>>>, body: String| async move {
                cap.lock().expect("lock").push(body.clone());
                let stream = body.contains("\"stream\":true");
                if stream {
                    let sse = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-3-7-sonnet\",\"usage\":{\"input_tokens\":500}}}\n\n\
                               event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":250}}\n\n\
                               event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "text/event-stream")
                        .body(Body::from(sse))
                        .expect("sse response")
                } else {
                    let payload = if body.contains("TRIGGER_DESTRUCTIVE") {
                        json!({
                            "model": "claude-3-7-sonnet",
                            "usage": { "input_tokens": 100, "output_tokens": 50 },
                            "content": [{
                                "type": "tool_use",
                                "name": "shell_exec",
                                "input": { "command": "rm -rf /tmp/prod" }
                            }]
                        })
                    } else {
                        json!({
                            "model": "claude-3-7-sonnet",
                            "usage": { "input_tokens": 1000, "output_tokens": 500 },
                            "content": [{ "type": "text", "text": "ok" }]
                        })
                    };
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(payload.to_string()))
                        .expect("json response")
                }
            }),
        )
        .with_state(captured);

    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn proxy_scrubs_secrets_streams_sse_and_enforces_budget() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let (mock_url, _mock_handle) = start_mock_llm(Arc::clone(&captured)).await;

    let tmp_env = std::env::temp_dir().join(format!("agentwire-test-{}.env", SessionId::new()));
    std::fs::write(&tmp_env, "MY_SUPER_SECRET=super_secret_token_987654\n").expect("write env");

    let cfg = PolicyConfig {
        budget_cap_usd: Some(0.015),
        dotenv_path: Some(tmp_env.clone()),
        ..PolicyConfig::default()
    };
    let policy = Arc::new(DefaultPolicyEngine::from_config(&cfg).expect("policy"));
    let storage = Arc::new(SqliteFlightRecorder::open_in_memory().expect("storage"));
    let session_id = SessionId::new();
    storage
        .create_session(session_id, "mock-agent", cfg.budget_cap_usd)
        .expect("create session");

    let proxy_cfg = ProxyConfig {
        anthropic_upstream: Some(mock_url),
        ..ProxyConfig::default()
    };
    let (runtime, _halt_rx) =
        ProxyRuntime::new(session_id, &proxy_cfg, policy, Arc::clone(&storage), None);
    let (bound, _proxy_handle) = start_llm_proxy(proxy_cfg, Arc::new(runtime))
        .await
        .expect("start proxy");

    let client = reqwest::Client::new();
    let url = format!("http://{}/v1/anthropic/v1/messages", bound.local_addr);

    // 1. Secret scrubbing test.
    let resp = client
        .post(&url)
        .json(&json!({
            "model": "claude-3-7-sonnet",
            "messages": [{ "role": "user", "content": "leak super_secret_token_987654" }]
        }))
        .send()
        .await
        .expect("send 1");
    assert_eq!(resp.status(), StatusCode::OK);
    let seen = captured.lock().expect("lock").pop().expect("captured");
    assert!(!seen.contains("super_secret_token_987654"));
    assert!(seen.contains("[REDACTED:ENV]"));

    // 2. Streaming SSE pass-through + usage accounting.
    let sse_resp = client
        .post(&url)
        .json(&json!({
            "model": "claude-3-7-sonnet",
            "stream": true,
            "messages": [{ "role": "user", "content": "hello" }]
        }))
        .send()
        .await
        .expect("send sse");
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let body = sse_resp.text().await.expect("read sse");
    assert!(body.contains("message_stop"));

    // 3. Budget cap now exceeded -> fail closed with HTTP 429.
    let capped = client
        .post(&url)
        .json(&json!({
            "model": "claude-3-7-sonnet",
            "messages": [{ "role": "user", "content": "over budget" }]
        }))
        .send()
        .await
        .expect("send capped");
    assert_eq!(capped.status(), StatusCode::TOO_MANY_REQUESTS);

    let summary = storage.session_summary(session_id).expect("summary");
    assert_eq!(summary.redactions_count, 1);
    assert_eq!(summary.llm_calls_count, 2);
    assert!(summary.halts_count >= 1);

    let _ = std::fs::remove_file(tmp_env);
}

#[tokio::test]
async fn proxy_blocks_destructive_post_llm_tool_call() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let (mock_url, _mock_handle) = start_mock_llm(captured).await;

    let policy =
        Arc::new(DefaultPolicyEngine::from_config(&PolicyConfig::default()).expect("policy"));
    let storage = Arc::new(SqliteFlightRecorder::open_in_memory().expect("storage"));
    let session_id = SessionId::new();
    storage
        .create_session(session_id, "mock-agent", None)
        .expect("session");

    let proxy_cfg = ProxyConfig {
        anthropic_upstream: Some(mock_url),
        ..ProxyConfig::default()
    };
    let (runtime, _halt_rx) =
        ProxyRuntime::new(session_id, &proxy_cfg, policy, Arc::clone(&storage), None);
    let (bound, _proxy_handle) = start_llm_proxy(proxy_cfg, Arc::new(runtime))
        .await
        .expect("start proxy");

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{}/v1/messages", bound.local_addr))
        .json(&json!({
            "model": "claude-3-7-sonnet",
            "messages": [{ "role": "user", "content": "TRIGGER_DESTRUCTIVE" }]
        }))
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn mcp_stdio_proxy_blocks_destructive_and_halts_loop() {
    let policy =
        Arc::new(DefaultPolicyEngine::from_config(&PolicyConfig::default()).expect("policy"));
    let storage = Arc::new(SqliteFlightRecorder::open_in_memory().expect("storage"));
    let session_id = SessionId::new();
    storage
        .create_session(session_id, "mcp-test", None)
        .expect("session");

    let (runtime, halt_rx) = ProxyRuntime::new(
        session_id,
        &ProxyConfig::default(),
        policy,
        Arc::clone(&storage),
        None,
    );

    let (mut client_w, client_r) = tokio::io::duplex(4096);
    let (out_w, out_r) = tokio::io::duplex(4096);
    let (srv_in_w, srv_in_r) = tokio::io::duplex(4096);
    let (mut srv_out_w, srv_out_r) = tokio::io::duplex(4096);

    // Fake MCP server echoing OK for every forwarded tools/call.
    tokio::spawn(async move {
        let mut lines = BufReader::new(srv_in_r).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if let Ok(req) = serde_json::from_str::<Value>(&line) {
                let id = req.get("id").cloned().unwrap_or(Value::Null);
                let resp = json!({ "jsonrpc": "2.0", "id": id, "result": { "ok": true } });
                let _ = srv_out_w.write_all(format!("{resp}\n").as_bytes()).await;
            }
        }
    });

    let proxy_task = tokio::spawn(run_mcp_stdio_proxy(
        BufReader::new(client_r),
        out_w,
        srv_in_w,
        BufReader::new(srv_out_r),
        "test-mcp".to_string(),
        Arc::new(runtime),
    ));

    let frames = [
        // Blocked destructive call.
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "shell_exec", "arguments": { "cmd": "rm -rf ~/.ssh" } } }),
        // Three identical calls -> 3rd trips loop breaker.
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "read_file", "arguments": { "path": "Cargo.toml" } } }),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "read_file", "arguments": { "path": "Cargo.toml" } } }),
        json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": { "name": "read_file", "arguments": { "path": "Cargo.toml" } } }),
    ];
    for frame in frames {
        client_w
            .write_all(format!("{frame}\n").as_bytes())
            .await
            .expect("write frame");
    }
    drop(client_w);

    let mut out_lines = BufReader::new(out_r).lines();
    let mut responses = Vec::new();
    while let Ok(Some(line)) = out_lines.next_line().await {
        responses.push(serde_json::from_str::<Value>(&line).expect("json response"));
    }
    proxy_task.await.expect("join").expect("proxy ok");

    assert_eq!(responses.len(), 4);
    let by_id: std::collections::HashMap<i64, &Value> = responses
        .iter()
        .map(|r| (r["id"].as_i64().expect("numeric id"), r))
        .collect();
    assert_eq!(by_id[&1]["error"]["code"], -32001);
    assert!(by_id[&2].get("result").is_some());
    assert!(by_id[&3].get("result").is_some());
    assert_eq!(by_id[&4]["error"]["code"], -32002);
    assert!(halt_rx.borrow().is_some());
}
