//! Embedded SQLite (WAL) schema matching `docs/ARCHITECTURE.md`.

/// DDL statements initializing the AgentWire flight-recorder database.
pub const SCHEMA_SQL: &str = r#"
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
"#;
