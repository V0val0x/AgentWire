# AgentWire Architecture

AgentWire is a single-binary, zero-SDK, local firewall, MCP token optimizer, live TUI flight recorder, and zero-PII OpenTelemetry (`gen_ai.*`) observability proxy for CLI/IDE coding agents (Claude Code, Codex, Cursor, Antigravity) and MCP servers.

```text
agentwire wrap -- claude
```

---

## 1. Core Invariants

1. **Memory Safety (`#![forbid(unsafe_code)]`):** Enforced both in `[workspace.lints.rust]` and at the crate root of every `lib.rs` and `main.rs`. Process-group isolation uses safe wrappers (`nix` on Unix, Win32 Job Objects on Windows).
2. **Loopback-Only Interception:** The local HTTP reverse proxy binds strictly to `127.0.0.1:0` (ephemeral port). External traffic only leaves through the outbound client after policy evaluation and redaction.
3. **Single Static Binary:** Embedded SQLite via `rusqlite` (`bundled` feature) and TLS via `rustls-tls`. End users need no Docker, Python, or Node runtime.
4. **Fail-Closed Policy:** Any policy parse failure, scanner error, loop breach, or hard budget overrun blocks execution (HTTP `429` for LLM requests, JSON-RPC error for MCP tool calls, or clean PGID shutdown on halt).
5. **Zero-PII Storage & Telemetry:** Secrets and PII are scrubbed before HTTP egress and before OTLP/HTTP export. OTel spans carry only `gen_ai.*` metadata, token counts, costs, latencies, and policy verdict codes.

---

## 2. Cargo Workspace DAG

```mermaid
flowchart TD
    CLI["agentwire-cli"] --> PROXY["agentwire-proxy"]
    CLI --> SUP["agentwire-supervisor"]
    CLI --> TUI["agentwire-tui"]
    CLI --> STORE["agentwire-storage"]
    CLI --> POLICY["agentwire-policy"]
    CLI --> HYDRATE["agentwire-hydrate"]
    CLI --> OTEL["agentwire-otel"]
    CLI --> CORE["agentwire-core"]

    PROXY --> CORE
    PROXY --> POLICY
    PROXY --> HYDRATE
    PROXY --> STORE
    PROXY --> OTEL

    HYDRATE --> CORE
    HYDRATE --> POLICY

    TUI --> CORE
    STORE --> CORE
    POLICY --> CORE
    SUP --> CORE
    OTEL --> CORE

    DEMO["examples/rogue-agent-demo"] --> CORE
```

| Crate | Responsibility |
| --- | --- |
| `agentwire-core` | Shared domain types, JSON-RPC / MCP frames, LLM provider parsers (Anthropic, OpenAI, Gemini), model pricing table, policy verdict enums. |
| `agentwire-supervisor` | Process-group isolation (`setsid`/`setpgid` on Unix, Job Objects on Windows), atomic PID/PGID registry, orphan-free `SIGTERM -> SIGKILL` teardown. |
| `agentwire-policy` | Fail-closed policy engine: `.env`/secret/PII redactor (regex + Shannon entropy), destructive command/tool blocker, SHA-256 loop breaker, USD/token budget caps. |
| `agentwire-hydrate` | Virtual MCP aggregator & Lazy Tool Hydration engine (BM25 + lexical/tag router exposing `wire_search_tools`, `wire_describe_tool`, `wire_call_tool`). |
| `agentwire-storage` | Embedded SQLite (WAL) flight recorder, deterministic Time-Travel Replay engine, and CI-ready JUnit XML exporter. |
| `agentwire-proxy` | Loopback HTTP reverse proxy for LLM streaming (SSE) & non-streaming calls + transparent MCP `stdio` JSON-RPC 2.0 proxy. |
| `agentwire-otel` | Native zero-PII OTLP/HTTP exporter adhering to OpenTelemetry `gen_ai.*` semantic conventions (`Agent -> LLM -> MCP -> Subprocess`). |
| `agentwire-tui` | Live `ratatui` flight recorder (event stream, cost/token burn, hydration savings meter, blocked security alerts, live process tree). |
| `agentwire-cli` | Binary entrypoint (`agentwire`): `wrap`, `mcp-proxy`, `replay`, `export`, `bench`, `doctor`. |
| `examples/rogue-agent-demo` | Self-contained offline demo simulating `.env` exfiltration, destructive tool calls, and an infinite tool-call loop. |

---

## 3. Environment-Variable Injection Flow (`agentwire wrap -- <command>`)

When a developer invokes `agentwire wrap [--budget USD] [--no-tui] [--policy path] -- <cmd...>`:

1. **Session & Storage Init:** Generate a `SessionId` (UUID v4) and open `~/.agentwire/flight_recorder.db` in WAL mode.
2. **Policy Load:** Load `agentwire.toml` (or sane defaults) and auto-ingest local `.env` values (`len >= 8` chars) into the in-memory redaction trie/regex set.
3. **Bind Ephemeral Loopback Proxy:** Bind `TcpListener` on `127.0.0.1:0`, obtaining an OS-assigned `<port>`.
4. **Capture Upstreams:** Record any pre-existing upstream base URLs (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `GEMINI_API_BASE`, `GEMINI_BASE_URL`) before overriding, falling back to official provider defaults.
5. **Inject Environment into Child Process:**
   - `ANTHROPIC_BASE_URL=http://127.0.0.1:<port>/v1/anthropic`
   - `OPENAI_BASE_URL=http://127.0.0.1:<port>/v1/openai`
   - `GEMINI_API_BASE=http://127.0.0.1:<port>/v1/gemini`
   - `GEMINI_BASE_URL=http://127.0.0.1:<port>/v1/gemini`
   - `AGENTWIRE_SESSION_ID=<uuid>`
   - `AGENTWIRE_PROXY_ADDR=http://127.0.0.1:<port>`
6. **Optional MCP Config Wrapping:** When configured (or invoked via `agentwire mcp-proxy --hydrate`), AgentWire rewrites or spawns a temporary MCP configuration pointing each downstream server through `agentwire mcp-proxy` (or consolidates them behind the 3-tool Lazy Hydration meta-interface).
7. **Isolated Spawn:** `agentwire-supervisor` spawns `<cmd...>` inside a new process group (`setsid`/`setpgid` on Unix; Job Object with `KILL_ON_JOB_CLOSE` on Windows) and tracks the PID/PGID atomically.
8. **Clean Teardown:** On `Ctrl+C`, TUI quit (`q`), panic hook, or budget/loop halt, the supervisor sends `SIGTERM` to the entire process group, waits for the grace window, and escalates to `SIGKILL` — guaranteeing zero orphaned MCP servers.

---

## 4. Fail-Closed Policy Evaluation Pipeline

```mermaid
flowchart LR
    A["Agent Request"] --> S1["Stage 1: Pre-LLM Egress Redaction"]
    S1 -->|"[REDACTED:TYPE]"| LLM["Upstream LLM API"]
    S1 -->|"Error / Fail-Closed"| B1["Block (HTTP 429/403)"]
    LLM -->|"SSE / JSON"| S2["Stage 2: Post-LLM Inspection"]
    S2 -->|"Budget / Loop OK"| AG["Agent Runtime"]
    S2 -->|"Cap / Loop Breach"| B2["HTTP 429 + Halt Session"]
    AG -->|"JSON-RPC tools/call"| S3["Stage 3: Pre-MCP Execution Gate"]
    S3 -->|"Allow"| MCP["Downstream MCP Server"]
    S3 -->|"Destructive / Loop / Error"| B3["JSON-RPC Policy Error"]
```

### Stage 1: Pre-LLM Egress Redaction
- Auto-loaded `.env` secret values (`>= 8` chars).
- Built-in credential regexes: Anthropic, OpenAI, AWS, GitHub tokens, Bearer headers, PEM private keys.
- Shannon entropy scanner for high-entropy secret-like literals.
- Deterministic replacement tokens: `[REDACTED:ENV]`, `[REDACTED:OPENAI_KEY]`, `[REDACTED:ANTHROPIC_KEY]`, `[REDACTED:AWS_KEY]`, `[REDACTED:GITHUB_TOKEN]`, `[REDACTED:PRIVATE_KEY]`, `[REDACTED:HIGH_ENTROPY]`.
- Records redacted payload diff metadata in `policy_decisions` without storing raw secrets.

### Stage 2: Post-LLM Tool-Call Inspection
- Parses both streaming SSE chunks and non-streaming JSON responses without buffering delays.
- Extracts `input_tokens`, `output_tokens`, and `cached_tokens`, updating the real-time USD cost ledger via `agentwire-core::estimate_cost_usd`.
- Evaluates hard budget cap and velocity limits; fails closed with HTTP `429` and terminates the session on breach.
- Inspects proposed tool calls through `ToolGuard` and `LoopBreaker`.

### Stage 3: Pre-MCP Execution Gate
- Intercepts JSON-RPC 2.0 `tools/call` frames before forwarding to downstream MCP servers.
- **Tool/Command Guard:** Blocks or marks `RequireConfirmation` for destructive invocations (`rm -rf`, `git push --force`, `curl|wget` secret piping, reading `~/.ssh`).
- **SHA-256 Loop Breaker:** Hashes `(tool_name, canonical_args)` across a sliding window; halts the session when consecutive repeats reach the configured threshold (default: `3`).
- Any malformed frame or internal policy error fails closed with a structured JSON-RPC error response.

---

## 5. SQLite Flight Recorder Schema (`~/.agentwire/flight_recorder.db`)

WAL mode (`PRAGMA journal_mode = WAL;`) with foreign keys enabled (`PRAGMA foreign_keys = ON;`). All raw secrets are scrubbed before insertion.

```sql
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS sessions (
    id                TEXT PRIMARY KEY,
    command           TEXT NOT NULL,
    started_at_ms     INTEGER NOT NULL,
    ended_at_ms       INTEGER,
    exit_code         INTEGER,
    budget_cap_usd    REAL,
    total_cost_usd    REAL NOT NULL DEFAULT 0.0,
    total_input_tok   INTEGER NOT NULL DEFAULT 0,
    total_output_tok  INTEGER NOT NULL DEFAULT 0,
    total_cached_tok  INTEGER NOT NULL DEFAULT 0,
    status            TEXT NOT NULL DEFAULT 'running'
);

CREATE TABLE IF NOT EXISTS events (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id        TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    seq               INTEGER NOT NULL,
    kind              TEXT NOT NULL,
    timestamp_ms      INTEGER NOT NULL,
    summary           TEXT NOT NULL,
    payload_json      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_session_seq
    ON events(session_id, seq);

CREATE TABLE IF NOT EXISTS llm_calls (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id        TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    event_id          INTEGER REFERENCES events(id) ON DELETE SET NULL,
    provider          TEXT NOT NULL,
    model             TEXT NOT NULL,
    endpoint          TEXT NOT NULL,
    streaming         INTEGER NOT NULL DEFAULT 0,
    status_code       INTEGER,
    latency_ms        INTEGER,
    input_tokens      INTEGER NOT NULL DEFAULT 0,
    output_tokens     INTEGER NOT NULL DEFAULT 0,
    cached_tokens     INTEGER NOT NULL DEFAULT 0,
    cost_usd          REAL NOT NULL DEFAULT 0.0,
    redaction_count   INTEGER NOT NULL DEFAULT 0,
    created_at_ms     INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_llm_calls_session
    ON llm_calls(session_id);

CREATE TABLE IF NOT EXISTS mcp_frames (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id        TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    event_id          INTEGER REFERENCES events(id) ON DELETE SET NULL,
    server_name       TEXT NOT NULL,
    direction         TEXT NOT NULL,
    method            TEXT,
    tool_name         TEXT,
    args_sha256       TEXT,
    latency_ms        INTEGER,
    is_error          INTEGER NOT NULL DEFAULT 0,
    payload_json      TEXT NOT NULL,
    created_at_ms     INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mcp_frames_session
    ON mcp_frames(session_id);

CREATE TABLE IF NOT EXISTS policy_decisions (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id        TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    event_id          INTEGER REFERENCES events(id) ON DELETE SET NULL,
    stage             TEXT NOT NULL,
    rule_id           TEXT NOT NULL,
    action            TEXT NOT NULL,
    reason            TEXT NOT NULL,
    redacted_diff     TEXT,
    created_at_ms     INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_policy_decisions_session
    ON policy_decisions(session_id);

CREATE TABLE IF NOT EXISTS token_savings (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id        TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    baseline_tokens   INTEGER NOT NULL,
    hydrated_tokens   INTEGER NOT NULL,
    tools_total       INTEGER NOT NULL,
    tools_hydrated    INTEGER NOT NULL,
    routing_latency_us INTEGER NOT NULL DEFAULT 0,
    recorded_at_ms    INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_token_savings_session
    ON token_savings(session_id);
```

---

## 6. Zero-PII OpenTelemetry Trace Hierarchy (Phase 3)

```text
Agent Session Span (agentwire.session)
├── LLM Call Span (gen_ai.system, gen_ai.request.model, gen_ai.usage.*)
│   └── Policy Event (redaction_count, action)
├── MCP Tool Span (mcp.server, tool.name, args.sha256)
│   └── Policy Event (block / loop_break)
└── Subprocess Span (process.pgid, exit_code)
```

Activated with `--otlp-endpoint <url>` and optional `--otlp-header "Authorization=Api-Token ..."`. No prompts, completions, raw arguments, or secrets are emitted.

---

## 7. Phased Roadmap

- **Phase 0 (Current):** Architecture spec (`docs/ARCHITECTURE.md`) and full Cargo workspace scaffold with clean trait boundaries.
- **Phase 1 (MVP v0.1):** Process supervisor, streaming LLM/MCP proxy, fail-closed policy engine, SQLite recorder, live `ratatui` TUI, and offline `rogue-agent-demo`.
- **Phase 2 (v0.2):** `agentwire-hydrate` BM25 Lazy Tool Hydration (`>= 65%` token reduction) + `agentwire bench --hydration` across 10 MCP manifests (~120 tools).
- **Phase 3 (v0.3):** Native zero-PII OTLP/HTTP exporter, Dynatrace dashboard template, Time-Travel Replay, and JUnit XML CI export.
