# Changelog

All notable changes to **AgentWire** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-29

### Added
- **Fail-Closed Firewall (`agentwire-policy`)**:
  - Pre-LLM egress scrubber with `.env` secret auto-loading (`>= 8` chars), regex detection for Anthropic/OpenAI/AWS/GitHub/Bearer/PEM credentials, and Shannon entropy scanning (`[REDACTED:<TYPE>]`).
  - Destructive tool/command guard blocking `rm -rf`, `git push --force`, `curl`/`wget` secret piping, and sensitive path access (`~/.ssh`, `/etc/shadow`).
  - Canonical SHA-256 loop breaker halting repeated identical tool calls (default threshold: 3x).
  - Hard USD budget cap returning HTTP `429` before forwarding requests.
- **Lazy MCP Tool Hydration (`agentwire-hydrate`, `agentwire mcp-proxy --hydrate`)**:
  - Aggregates multiple downstream MCP servers (`agentwire.toml` or Claude/Cursor `mcp.json`) behind a 3-tool meta-interface (`wire_search_tools`, `wire_describe_tool`, `wire_call_tool`).
  - Local BM25 + lexical/tag ranking with per-RPC timeouts and fail-closed policy routing.
  - Built-in benchmark (`agentwire bench --hydration`) achieving **94.1% schema token reduction** (11,074 -> 654 tokens) and **0.028 ms** average routing latency across 10 servers / 120 tools.
- **Orphan-Free Process-Group Supervisor (`agentwire-supervisor`)**:
  - Spawns wrapped agents in isolated process groups (`process_group(0)` / `nix::killpg`) with deterministic `SIGTERM -> grace -> SIGKILL` teardown.
- **Flight Recorder, TUI, Replay & CI Export (`agentwire-storage`, `agentwire-tui`, `agentwire-cli`)**:
  - Embedded SQLite WAL flight recorder (`~/.agentwire/flight_recorder.db`).
  - Live `ratatui` TUI with session telemetry, event inspection, and keyboard navigation (`j/k`, `Enter`, `Tab`/`1-3`, `q`).
  - Deterministic offline session `replay` and CI-ready `export --format junit`.
- **Zero-PII OpenTelemetry (`agentwire-otel`)**:
  - Async OTLP/HTTP (`application/json`) exporter emitting `gen_ai.*` semantic attributes without exporting prompts, secrets, or raw tool arguments.
  - Ready-to-import Dynatrace Grail GenAI dashboard (`docs/dashboards/dynatrace-gen-ai.json`) and 60-second setup guide (`docs/DYNATRACE.md`).
- **Offline Security Demo (`examples/rogue-agent-demo`)**:
  - Self-contained demonstration of `.env` exfiltration scrubbing, destructive command blocking (`-32001`), infinite-loop halting (`-32002`), and SQLite audit logging.
- **Quality & Safety**:
  - Workspace-wide `#![forbid(unsafe_code)]`, Rust 2024 edition, single static binary with `rustls` and bundled `rusqlite`, and GitHub Actions CI across Linux and macOS.
