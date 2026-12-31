#![forbid(unsafe_code)]
//! End-to-end CLI tests for `agentwire bench`, `agentwire replay`, and `agentwire export`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use agentwire_core::{FlightEvent, SessionId};
use agentwire_storage::{FlightRecorder, LlmCallRecord, SqliteFlightRecorder};
use chrono::Utc;
use serde_json::json;

fn temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "agentwire-e2e-{prefix}-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn cli_bench_hydration_outputs_markdown_table() {
    let bin = env!("CARGO_BIN_EXE_agentwire");
    let output = Command::new(bin)
        .args(["bench", "--hydration"])
        .output()
        .expect("run agentwire bench --hydration");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Baseline Schema Tokens"));
    assert!(stdout.contains("AgentWire Hydrated Tokens"));
    assert!(stdout.contains("| **Average** |"));
}

#[test]
fn cli_audit_reports_token_bloat_and_security_risks() {
    let dir = temp_dir("audit");
    let cfg_path = dir.join("mcp.json");
    fs::write(
        &cfg_path,
        r#"{
            "mcpServers": {
                "filesystem": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"] },
                "postgres": { "command": "uvx", "args": ["mcp-server-postgres"] },
                "github": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"] }
            }
        }"#,
    )
    .expect("write mcp.json");

    let bin = env!("CARGO_BIN_EXE_agentwire");
    let md_out = Command::new(bin)
        .args(["audit", cfg_path.to_str().expect("utf8")])
        .output()
        .expect("run agentwire audit");
    assert!(
        md_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&md_out.stderr)
    );
    let md = String::from_utf8_lossy(&md_out.stdout);
    assert!(md.contains("AgentWire MCP Audit:"));
    assert!(md.contains("Security Posture Warnings (3)"));
    assert!(md.contains("Estimated savings"));

    let json_out = Command::new(bin)
        .args(["audit", cfg_path.to_str().expect("utf8"), "--json"])
        .output()
        .expect("run agentwire audit --json");
    assert!(json_out.status.success());
    let parsed: serde_json::Value =
        serde_json::from_slice(&json_out.stdout).expect("valid audit json");
    assert_eq!(parsed["high_risk_count"], 3);
    assert!(parsed["reduction_pct"].as_f64().unwrap_or(0.0) > 75.0);
}

#[test]
fn cli_replay_and_export_junit_work_end_to_end() {
    let dir = temp_dir("replay-junit");
    let db_path = dir.join("flight_recorder.db");
    let report_path = dir.join("report.xml");

    let storage = SqliteFlightRecorder::open(&db_path).expect("open db");
    let session_id = SessionId::new();
    storage
        .create_session(session_id, "claude --help", Some(1.0))
        .expect("create session");
    storage
        .record_event(&FlightEvent {
            session_id,
            seq: 1,
            kind: "llm_response".to_string(),
            timestamp: Utc::now(),
            summary: "[LLM] anthropic 200 claude-3-7-sonnet".to_string(),
            payload: json!({ "cost_usd": 0.0045 }),
        })
        .expect("record event 1");
    storage
        .record_event(&FlightEvent {
            session_id,
            seq: 2,
            kind: "mcp_frame".to_string(),
            timestamp: Utc::now(),
            summary: "[MCP] github -> get_pull_request".to_string(),
            payload: json!({ "tool_name": "get_pull_request" }),
        })
        .expect("record event 2");
    storage
        .record_llm_call(&LlmCallRecord {
            session_id,
            event_id: None,
            provider: "anthropic".to_string(),
            model: "claude-3-7-sonnet".to_string(),
            endpoint: "/v1/messages".to_string(),
            streaming: false,
            status_code: Some(200),
            latency_ms: Some(320),
            input_tokens: 1000,
            output_tokens: 100,
            cached_tokens: 0,
            cost_usd: 0.0045,
            redaction_count: 0,
        })
        .expect("record llm");
    storage
        .finish_session(session_id, Some(0), "completed")
        .expect("finish");

    let bin = env!("CARGO_BIN_EXE_agentwire");

    // 1. Replay from step 1 with --mock-llm.
    let replay_out = Command::new(bin)
        .env("AGENTWIRE_DB_PATH", &db_path)
        .args([
            "replay",
            &session_id.to_string(),
            "--from-step",
            "1",
            "--mock-llm",
        ])
        .output()
        .expect("run replay");
    assert!(
        replay_out.status.success(),
        "replay stderr: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );
    let replay_stdout = String::from_utf8_lossy(&replay_out.stdout);
    assert!(replay_stdout.contains("MOCK-LLM"));
    assert!(replay_stdout.contains("MCP-TOOL"));
    assert!(replay_stdout.contains("api_cost_saved=$0.00450"));

    // 2. Export JUnit XML.
    let export_out = Command::new(bin)
        .env("AGENTWIRE_DB_PATH", &db_path)
        .args([
            "export",
            &session_id.to_string(),
            "--format",
            "junit",
            "-o",
            report_path.to_str().unwrap(),
        ])
        .output()
        .expect("run export");
    assert!(
        export_out.status.success(),
        "export stderr: {}",
        String::from_utf8_lossy(&export_out.stderr)
    );

    let xml = fs::read_to_string(&report_path).expect("read report.xml");
    assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
    assert!(xml.contains("tests=\"6\" failures=\"0\""));
    assert!(xml.contains("zero_policy_violations"));
    assert!(xml.contains("within_budget"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_mcp_proxy_hydrate_rejects_missing_config() {
    let bin = env!("CARGO_BIN_EXE_agentwire");
    let dir = temp_dir("missing-cfg");
    let missing = dir.join("does-not-exist.json");
    let output = Command::new(bin)
        .env("AGENTWIRE_DB_PATH", dir.join("flight_recorder.db"))
        .args([
            "mcp-proxy",
            "--hydrate",
            "--config",
            missing.to_str().unwrap(),
        ])
        .output()
        .expect("run mcp-proxy --hydrate");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("mcp config file not found"),
        "unexpected stderr: {stderr}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn cli_wrap_exports_zero_pii_otlp_session_span_with_auth_header() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock otlp collector");
    let addr = listener.local_addr().expect("local addr");
    let captured = Arc::new(Mutex::new(String::new()));
    let captured_srv = Arc::clone(&captured);

    let srv_thread = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
            let mut buf = [0u8; 16384];
            if let Ok(n) = stream.read(&mut buf) {
                let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                *captured_srv.lock().unwrap() = raw;
            }
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
        }
    });

    let dir = temp_dir("wrap-otlp");
    let db_path = dir.join("flight_recorder.db");
    let bin = env!("CARGO_BIN_EXE_agentwire");
    let output = Command::new(bin)
        .env("AGENTWIRE_DB_PATH", &db_path)
        .args([
            "wrap",
            "--no-tui",
            "--otlp-endpoint",
            &format!("http://{addr}/v1/traces"),
            "--otlp-header",
            "Authorization=Api-Token dt0c01.e2e",
            "--",
            "/bin/sh",
            "-c",
            "true --api-key super-secret-e2e-token",
        ])
        .output()
        .expect("run agentwire wrap");
    assert!(
        output.status.success(),
        "wrap stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    srv_thread.join().expect("collector thread");
    let raw_req = captured.lock().unwrap().clone();
    assert!(
        raw_req
            .to_ascii_lowercase()
            .contains("authorization: api-token dt0c01.e2e"),
        "missing auth header in request: {raw_req}"
    );
    assert!(
        raw_req.contains("agentwire.session"),
        "missing session span in request: {raw_req}"
    );
    assert!(
        !raw_req.contains("super-secret-e2e-token"),
        "PII/secret leaked in OTLP payload: {raw_req}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn cli_wrap_interactive_tui_renders_and_quits_cleanly_in_pty() {
    let dir = temp_dir("pty-tui");
    let db_path = dir.join("flight_recorder.db");
    let bin = env!("CARGO_BIN_EXE_agentwire");

    let script = r#"
import fcntl, os, pty, re, select, struct, subprocess, sys, termios, time

ANSI_RE = re.compile(rb"\x1b\[[0-9;?]*[a-zA-Z]")

bin_path = sys.argv[1]
master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 100, 0, 0))
proc = subprocess.Popen(
    [bin_path, "wrap", "--", "/bin/sh", "-c", "sleep 5"],
    stdin=slave, stdout=slave, stderr=slave, close_fds=True,
)
os.close(slave)

buf = bytearray()
deadline = time.time() + 5.0
sent_q = False
while time.time() < deadline:
    r, _, _ = select.select([master], [], [], 0.1)
    if master in r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf.extend(chunk)
        plain = ANSI_RE.sub(b"", bytes(buf))
        if not sent_q and b"Flight" in plain and b"Recorder" in plain:
            os.write(master, b"q")
            sent_q = True
    if proc.poll() is not None and not r:
        break

if not sent_q and proc.poll() is None:
    try:
        os.write(master, b"q")
    except OSError:
        pass
try:
    rc = proc.wait(timeout=4)
except subprocess.TimeoutExpired:
    proc.kill()
    rc = proc.wait()

os.close(master)
plain = ANSI_RE.sub(b"", bytes(buf))
assert b"Flight" in plain and b"Recorder" in plain, f"TUI did not render; len={len(buf)}, sample={plain[:200]!r}"
assert rc == 0, f"expected exit 0, got {rc}"
"#;

    let output = Command::new("python3")
        .env("AGENTWIRE_DB_PATH", &db_path)
        .args(["-c", script, bin])
        .output()
        .expect("run pty harness");
    assert!(
        output.status.success(),
        "pty test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}
