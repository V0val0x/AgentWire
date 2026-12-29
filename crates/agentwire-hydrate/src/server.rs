//! Virtual 3-tool stdio MCP server (`agentwire mcp-proxy --hydrate`) and downstream MCP client pool.

use std::collections::BTreeMap;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use agentwire_core::McpToolDefinition;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;

use crate::engine::{HydrationEngine, meta_tools_schema};
use crate::{DownstreamServerConfig, HydrateError, ToolHydrator};

struct DownstreamIo {
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

/// Live stdio connection to a single downstream MCP server.
pub struct DownstreamMcpClient {
    name: String,
    io: Mutex<DownstreamIo>,
    next_id: AtomicI64,
    rpc_timeout: Duration,
    _child: Mutex<Child>,
}

impl DownstreamMcpClient {
    /// Spawns the configured downstream MCP server and completes the MCP handshake.
    pub async fn connect(config: &DownstreamServerConfig) -> Result<Self, HydrateError> {
        let mut cmd = Command::new(&config.command);
        cmd.args(&config.args)
            .envs(&config.env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|err| {
            HydrateError::Downstream(format!(
                "failed spawning downstream server `{}` (`{}`): {err}",
                config.name, config.command
            ))
        })?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| HydrateError::Downstream("missing downstream stdin".to_string()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| HydrateError::Downstream("missing downstream stdout".to_string()))?;

        let rpc_timeout = Duration::from_millis(
            config
                .rpc_timeout_ms
                .unwrap_or(crate::DEFAULT_RPC_TIMEOUT_MS)
                .max(1),
        );

        let client = Self {
            name: config.name.clone(),
            io: Mutex::new(DownstreamIo {
                stdin,
                stdout: BufReader::new(stdout),
            }),
            next_id: AtomicI64::new(1),
            rpc_timeout,
            _child: Mutex::new(child),
        };

        // MCP initialize handshake.
        let _ = client
            .rpc_call(
                "initialize",
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "agentwire-hydrate", "version": env!("CARGO_PKG_VERSION") }
                }),
            )
            .await?;

        client
            .send_notification("notifications/initialized", json!({}))
            .await?;

        Ok(client)
    }

    /// Queries `tools/list` on the downstream server and normalizes into `McpToolDefinition`s.
    pub async fn list_tools(&self) -> Result<Vec<McpToolDefinition>, HydrateError> {
        let result = self.rpc_call("tools/list", json!({})).await?;
        let Some(tools_arr) = result.get("tools").and_then(Value::as_array) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(tools_arr.len());
        for entry in tools_arr {
            let Some(name) = entry.get("name").and_then(Value::as_str) else {
                continue;
            };
            let description = entry
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let input_schema = entry
                .get("inputSchema")
                .cloned()
                .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
            out.push(McpToolDefinition {
                server_name: self.name.clone(),
                name: name.to_string(),
                description,
                input_schema,
                tags: Vec::new(),
            });
        }
        Ok(out)
    }

    /// Forwards a `tools/call` invocation to the downstream MCP server.
    pub async fn call_tool(
        &self,
        tool_name: &str,
        arguments: &Value,
    ) -> Result<Value, HydrateError> {
        self.rpc_call(
            "tools/call",
            json!({
                "name": tool_name,
                "arguments": arguments,
            }),
        )
        .await
    }

    async fn send_notification(&self, method: &str, params: Value) -> Result<(), HydrateError> {
        let frame = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let mut io = self.io.lock().await;
        let line = format!("{frame}\n");
        io.stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|err| HydrateError::Downstream(err.to_string()))?;
        io.stdin
            .flush()
            .await
            .map_err(|err| HydrateError::Downstream(err.to_string()))
    }

    async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, HydrateError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let frame = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let timeout_ms = self.rpc_timeout.as_millis();
        let fut = async {
            // Hold the combined stdio lock across write+read so concurrent callers
            // cannot interleave and discard each other's responses.
            let mut io = self.io.lock().await;
            let line = format!("{frame}\n");
            io.stdin
                .write_all(line.as_bytes())
                .await
                .map_err(|err| HydrateError::Downstream(err.to_string()))?;
            io.stdin
                .flush()
                .await
                .map_err(|err| HydrateError::Downstream(err.to_string()))?;

            let mut buf = String::new();
            loop {
                buf.clear();
                let read = io
                    .stdout
                    .read_line(&mut buf)
                    .await
                    .map_err(|err| HydrateError::Downstream(err.to_string()))?;
                if read == 0 {
                    return Err(HydrateError::Downstream(format!(
                        "downstream server `{}` closed stdout unexpectedly",
                        self.name
                    )));
                }
                let trimmed = buf.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let parsed: Value = serde_json::from_str(trimmed).map_err(|err| {
                    HydrateError::Downstream(format!("invalid downstream json: {err}"))
                })?;
                if parsed.get("id").and_then(Value::as_i64) != Some(id) {
                    continue;
                }
                if let Some(err_obj) = parsed.get("error") {
                    return Err(HydrateError::Downstream(err_obj.to_string()));
                }
                return Ok(parsed.get("result").cloned().unwrap_or(Value::Null));
            }
        };

        tokio::time::timeout(self.rpc_timeout, fut)
            .await
            .map_err(|_| {
                HydrateError::Downstream(format!(
                    "downstream server `{}` timed out on `{method}` after {timeout_ms}ms",
                    self.name
                ))
            })?
    }
}

/// Pool of connected downstream MCP servers indexed by logical server name.
#[derive(Default)]
pub struct DownstreamPool {
    clients: BTreeMap<String, Arc<DownstreamMcpClient>>,
}

impl DownstreamPool {
    /// Connects to all configured downstream servers and aggregates their tool catalogs.
    pub async fn connect_all(
        configs: &[DownstreamServerConfig],
    ) -> Result<(Self, Vec<McpToolDefinition>), HydrateError> {
        let mut clients = BTreeMap::new();
        let mut all_tools = Vec::new();
        for cfg in configs {
            let client = Arc::new(DownstreamMcpClient::connect(cfg).await?);
            let tools = client.list_tools().await?;
            all_tools.extend(tools);
            clients.insert(cfg.name.clone(), client);
        }
        Ok((Self { clients }, all_tools))
    }

    /// Invokes a tool on a connected downstream server by name.
    pub async fn call(
        &self,
        server_name: &str,
        tool_name: &str,
        arguments: &Value,
    ) -> Result<Value, HydrateError> {
        let Some(client) = self.clients.get(server_name) else {
            return Err(HydrateError::Downstream(format!(
                "downstream server `{server_name}` is not connected"
            )));
        };
        client.call_tool(tool_name, arguments).await
    }
}

/// Runs the virtual 3-tool hydrating MCP stdio server over arbitrary async streams.
pub async fn run_hydrating_mcp_stdio<R, W>(
    client_in: R,
    mut client_out: W,
    engine: Arc<HydrationEngine>,
    pool: Option<Arc<DownstreamPool>>,
) -> Result<(), HydrateError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut lines = client_in.lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
            write_json_line(
                &mut client_out,
                &json_rpc_error(None, -32700, "AgentWire rejected malformed JSON-RPC frame"),
            )
            .await?;
            continue;
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications without an `id` do not receive responses.
        if id.is_none() && method.starts_with("notifications/") {
            continue;
        }

        let response = match method {
            "initialize" => json_rpc_result(
                id,
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "agentwire-hydrate",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }),
            ),
            "ping" => json_rpc_result(id, json!({})),
            "tools/list" => json_rpc_result(id, json!({ "tools": meta_tools_schema() })),
            "tools/call" => handle_meta_tool_call(id, &params, &engine, pool.as_deref()).await,
            other => json_rpc_error(id, -32601, &format!("unsupported MCP method `{other}`")),
        };

        write_json_line(&mut client_out, &response).await?;
    }
    Ok(())
}

async fn handle_meta_tool_call(
    id: Option<Value>,
    params: &Value,
    engine: &HydrationEngine,
    pool: Option<&DownstreamPool>,
) -> Value {
    let tool_name = params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    match tool_name {
        "wire_search_tools" => {
            let query = arguments
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let top_k = arguments
                .get("top_k")
                .and_then(Value::as_u64)
                .unwrap_or(5)
                .clamp(1, 20) as usize;
            let matches = engine.search_tools(query, top_k);
            let stats = engine.stats();
            let body = json!({
                "matches": matches,
                "stats": stats,
            });
            json_rpc_result(id, mcp_text_content(&body))
        }
        "wire_describe_tool" => {
            let mut ids: Vec<String> = Vec::new();
            if let Some(single) = arguments.get("tool_id").and_then(Value::as_str) {
                ids.push(single.to_string());
            }
            if let Some(many) = arguments.get("tool_ids").and_then(Value::as_array) {
                for item in many {
                    if let Some(s) = item.as_str() {
                        ids.push(s.to_string());
                    }
                }
            }
            if ids.is_empty() {
                return json_rpc_error(
                    id,
                    -32602,
                    "wire_describe_tool requires `tool_id` or `tool_ids`",
                );
            }

            // Validate all requested tool_ids before mutating hydration accounting.
            for tid in &ids {
                if !engine.contains_tool(tid) {
                    return json_rpc_error(
                        id,
                        -32602,
                        &HydrateError::UnknownTool(tid.clone()).to_string(),
                    );
                }
            }

            let mut described = Vec::with_capacity(ids.len());
            for tid in &ids {
                match engine.describe_tool(tid) {
                    Ok(def) => described.push(def),
                    Err(err) => return json_rpc_error(id, -32602, &err.to_string()),
                }
            }
            let stats = engine.stats();
            let body = json!({
                "tools": described,
                "stats": stats,
            });
            json_rpc_result(id, mcp_text_content(&body))
        }
        "wire_call_tool" => {
            let Some(tool_id) = arguments.get("tool_id").and_then(Value::as_str) else {
                return json_rpc_error(id, -32602, "wire_call_tool requires `tool_id`");
            };
            let tool_args = arguments
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            // Stage 3 fail-closed policy evaluation before routing downstream.
            if let Err(err) = engine.check_policy(tool_id, &tool_args) {
                return json_rpc_error(id, -32001, &err.to_string());
            }

            let (server_name, downstream_tool) = match engine.resolve_tool(tool_id) {
                Ok(pair) => pair,
                Err(err) => return json_rpc_error(id, -32602, &err.to_string()),
            };

            let result = if let Some(pool) = pool {
                pool.call(&server_name, &downstream_tool, &tool_args).await
            } else {
                // Synchronous fallback executor (used in tests / embedded tooling).
                engine.execute_resolved(&server_name, &downstream_tool, &tool_args)
            };

            match result {
                Ok(val) => {
                    if val.get("content").is_some() {
                        json_rpc_result(id, val)
                    } else {
                        json_rpc_result(id, mcp_text_content(&val))
                    }
                }
                Err(err) => json_rpc_error(id, -32000, &err.to_string()),
            }
        }
        other => json_rpc_error(
            id,
            -32602,
            &format!(
                "unknown hydrated meta-tool `{other}`; use wire_search_tools, wire_describe_tool, or wire_call_tool"
            ),
        ),
    }
}

fn mcp_text_content(value: &Value) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": serde_json::to_string(value).unwrap_or_default(),
            }
        ]
    })
}

fn json_rpc_result(id: Option<Value>, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "result": result,
    })
}

fn json_rpc_error(id: Option<Value>, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": {
            "code": code,
            "message": message,
        }
    })
}

async fn write_json_line<W: AsyncWrite + Unpin>(
    out: &mut W,
    val: &Value,
) -> Result<(), HydrateError> {
    let line = format!("{val}\n");
    out.write_all(line.as_bytes())
        .await
        .map_err(|err| HydrateError::Downstream(err.to_string()))?;
    out.flush()
        .await
        .map_err(|err| HydrateError::Downstream(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bench::bundled_manifests;
    use crate::engine::ToolExecutor;
    use agentwire_policy::{DefaultPolicyEngine, PolicyConfig};

    struct MockExecutor;

    impl ToolExecutor for MockExecutor {
        fn execute(
            &self,
            server_name: &str,
            tool_name: &str,
            arguments: &Value,
        ) -> Result<Value, HydrateError> {
            Ok(json!({ "ok": true, "server": server_name, "tool": tool_name, "args": arguments }))
        }
    }

    #[tokio::test]
    async fn virtual_mcp_server_exposes_three_tools_and_routes_with_policy() {
        let tools = bundled_manifests();
        let policy =
            Arc::new(DefaultPolicyEngine::from_config(&PolicyConfig::default()).expect("policy"));
        let engine = Arc::new(HydrationEngine::new(tools, policy, Arc::new(MockExecutor)));

        let (client_read, mut server_write) = tokio::io::duplex(32 * 1024);
        let (mut client_write, server_read) = tokio::io::duplex(32 * 1024);

        let srv_engine = Arc::clone(&engine);
        let server_task = tokio::spawn(async move {
            run_hydrating_mcp_stdio(
                BufReader::new(server_read),
                &mut server_write,
                srv_engine,
                None,
            )
            .await
            .expect("server ok");
        });

        let mut reader = BufReader::new(client_read).lines();

        // 1. tools/list returns strictly 3 meta-tools.
        client_write
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}\n")
            .await
            .unwrap();
        let list_resp: Value =
            serde_json::from_str(&reader.next_line().await.unwrap().unwrap()).unwrap();
        let listed = list_resp["result"]["tools"].as_array().unwrap();
        assert_eq!(listed.len(), 3);
        assert_eq!(listed[0]["name"], "wire_search_tools");
        assert_eq!(listed[1]["name"], "wire_describe_tool");
        assert_eq!(listed[2]["name"], "wire_call_tool");

        // 2. wire_search_tools finds postgres::query.
        client_write
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"wire_search_tools\",\"arguments\":{\"query\":\"postgres sql query\",\"top_k\":3}}}\n",
            )
            .await
            .unwrap();
        let search_resp: Value =
            serde_json::from_str(&reader.next_line().await.unwrap().unwrap()).unwrap();
        let text = search_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(text.contains("postgres::query"));

        // 3. wire_describe_tool hydrates schema and records savings.
        client_write
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"wire_describe_tool\",\"arguments\":{\"tool_id\":\"postgres::query\"}}}\n",
            )
            .await
            .unwrap();
        let desc_resp: Value =
            serde_json::from_str(&reader.next_line().await.unwrap().unwrap()).unwrap();
        assert!(desc_resp.get("error").is_none());
        let stats = engine.stats();
        assert_eq!(stats.tools_hydrated, 1);
        assert!(stats.reduction_pct() > 90.0);

        // 4. wire_call_tool routes safe call through policy.
        client_write
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"wire_call_tool\",\"arguments\":{\"tool_id\":\"postgres::query\",\"arguments\":{\"sql\":\"SELECT 1\"}}}}\n",
            )
            .await
            .unwrap();
        let call_resp: Value =
            serde_json::from_str(&reader.next_line().await.unwrap().unwrap()).unwrap();
        assert!(call_resp.get("error").is_none());
        let call_text = call_resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(call_text.contains("\"server\":\"postgres\""));

        // 5. wire_call_tool blocks destructive command via agentwire-policy.
        client_write
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"wire_call_tool\",\"arguments\":{\"tool_id\":\"docker::exec_command\",\"arguments\":{\"container_id\":\"web\",\"command\":\"rm -rf /\"}}}}\n",
            )
            .await
            .unwrap();
        let blocked_resp: Value =
            serde_json::from_str(&reader.next_line().await.unwrap().unwrap()).unwrap();
        assert!(blocked_resp.get("error").is_some());
        assert_eq!(blocked_resp["error"]["code"], -32001);

        drop(client_write);
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn wire_describe_tool_with_mixed_valid_and_invalid_ids_does_not_mutate_stats() {
        let tools = bundled_manifests();
        let policy =
            Arc::new(DefaultPolicyEngine::from_config(&PolicyConfig::default()).expect("policy"));
        let engine = Arc::new(HydrationEngine::new(tools, policy, Arc::new(MockExecutor)));

        let resp = handle_meta_tool_call(
            Some(json!(1)),
            &json!({
                "name": "wire_describe_tool",
                "arguments": {
                    "tool_ids": ["postgres::query", "nonexistent::tool"]
                }
            }),
            &engine,
            None,
        )
        .await;
        assert_eq!(resp["error"]["code"], -32602);
        assert_eq!(engine.stats().tools_hydrated, 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn downstream_pool_spawns_real_stdio_mcp_subprocess_and_handles_concurrency() {
        // Minimal POSIX /bin/sh MCP stdio server speaking JSON-RPC 2.0:
        // handles initialize, tools/list (with an interleaved notification), and tools/call.
        let script = r#"
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}}}}\n' "$id"
      ;;
    *'"method":"tools/list"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      printf '{"jsonrpc":"2.0","method":"notifications/progress","params":{"step":1}}\n'
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"echo_msg","description":"Echo a message back","inputSchema":{"type":"object","properties":{"text":{"type":"string"}}}}]}}\n' "$id"
      ;;
    *'"method":"tools/call"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"echo-ok-%s"}]}}\n' "$id" "$id"
      ;;
  esac
done
"#;
        let cfg = DownstreamServerConfig {
            name: "mock_sh".to_string(),
            command: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), script.to_string()],
            env: BTreeMap::new(),
            rpc_timeout_ms: None,
        };

        let (pool, tools) = DownstreamPool::connect_all(&[cfg])
            .await
            .expect("connect to real subprocess");
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].server_name, "mock_sh");
        assert_eq!(tools[0].name, "echo_msg");

        // Exercise concurrent calls against the same DownstreamMcpClient.
        let pool = Arc::new(pool);
        let p1 = Arc::clone(&pool);
        let p2 = Arc::clone(&pool);
        let arg1 = json!({ "text": "one" });
        let arg2 = json!({ "text": "two" });
        let (r1, r2) = tokio::join!(
            p1.call("mock_sh", "echo_msg", &arg1),
            p2.call("mock_sh", "echo_msg", &arg2),
        );
        let v1 = r1.expect("concurrent call 1");
        let v2 = r2.expect("concurrent call 2");
        assert!(
            v1["content"][0]["text"]
                .as_str()
                .unwrap()
                .starts_with("echo-ok-")
        );
        assert!(
            v2["content"][0]["text"]
                .as_str()
                .unwrap()
                .starts_with("echo-ok-")
        );
        assert_ne!(v1["content"][0]["text"], v2["content"][0]["text"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn downstream_client_returns_error_on_unexpected_eof() {
        let cfg = DownstreamServerConfig {
            name: "exits_immediately".to_string(),
            command: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "IFS= read -r _line; exit 0".to_string()],
            env: BTreeMap::new(),
            rpc_timeout_ms: None,
        };
        let err = DownstreamMcpClient::connect(&cfg)
            .await
            .err()
            .expect("must fail on EOF");
        assert!(
            err.to_string().contains("closed stdout unexpectedly"),
            "unexpected error: {err}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn downstream_client_enforces_rpc_timeout_on_hung_server() {
        let cfg = DownstreamServerConfig {
            name: "hung_server".to_string(),
            command: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "sleep 5".to_string()],
            env: BTreeMap::new(),
            rpc_timeout_ms: Some(150),
        };
        let err = DownstreamMcpClient::connect(&cfg)
            .await
            .err()
            .expect("must fail on timeout");
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err}"
        );
    }
}
