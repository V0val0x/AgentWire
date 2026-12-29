# AgentWire

[![CI](https://github.com/V0val0x/AgentWire/actions/workflows/ci.yml/badge.svg)](https://github.com/V0val0x/AgentWire/actions/workflows/ci.yml)
[![License: Apache-2.0 OR MIT](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue.svg)](LICENSE-MIT)
[![Rust 1.85+](https://img.shields.io/badge/rust-1.85%2B%20(edition%202024)-orange.svg)](https://www.rust-lang.org/)
[![unsafe_code: forbid](https://img.shields.io/badge/unsafe__code-forbid-brightgreen.svg)](Cargo.toml)

Single-binary, zero-SDK, local firewall, **Lazy MCP Tool Hydration** optimizer, live `ratatui` flight recorder, and zero-PII OpenTelemetry (`gen_ai.*`) proxy for CLI/IDE coding agents (Claude Code, Codex, Cursor, Antigravity) and MCP servers.

```bash
agentwire wrap --budget 5.00 -- claude
```

Strictly `#![forbid(unsafe_code)]`, single static binary (~12 MB, embedded SQLite WAL via `rusqlite` bundled, TLS via `rustls`), zero Docker/Python/Node runtime required.

---

## Live Demo (Offline Security Guard + Hydration Benchmark)

![AgentWire Rogue Agent Demo and Lazy MCP Tool Hydration Benchmark](assets/demo.svg)

---

## Why AgentWire?

CLI and IDE coding agents hold real `.env` secrets, shell execution, and dozens of MCP servers at once. Without a local security & cost boundary:
- **Secret exfiltration:** `.env` keys and tokens silently leak into LLM prompts or `curl` commands.
- **Destructive commands & infinite loops:** One hallucinated `rm -rf` or repeated failing tool call can wipe local state or burn through API budgets.
- **MCP context bloat:** Connecting 10 MCP servers dumps `11,000+` schema tokens into every single prompt before you even ask a question.
- **Shadow AI blindness:** Platform teams have zero visibility into agent cost, latency, or policy blocks without sending sensitive prompts to third-party SaaS clouds.

AgentWire drops in front of any agent via a single `agentwire wrap` command — no SDK changes, no code modifications, no cloud account.

---

## Key Capabilities

1. **Lazy MCP Tool Hydration (`agentwire mcp-proxy --hydrate`)**
   Aggregates multiple downstream MCP servers (`agentwire.toml` or Claude/Cursor `mcp.json`) behind a 3-tool meta-interface (`wire_search_tools`, `wire_describe_tool`, `wire_call_tool`) powered by local BM25 + lexical/tag ranking, with per-RPC timeouts and fail-closed policy routing.
2. **Fail-Closed Firewall (`agentwire-policy`)**
   - Pre-LLM egress scrubber: auto-loads `.env` values (`>= 8` chars), regexes for Anthropic/OpenAI/AWS/GitHub/Bearer/PEM keys, and Shannon entropy scanning -> `[REDACTED:<TYPE>]`.
   - Destructive tool/command guard: blocks `rm -rf`, `git push --force`, `curl|wget` secret piping, and `~/.ssh` / `/etc/shadow` access.
   - SHA-256 loop breaker: canonicalizes tool arguments and halts on repeated identical loops (default: 3x).
   - Hard USD budget cap: fails closed with HTTP `429`.
3. **Orphan-Free Process-Group Isolation (`agentwire-supervisor`)**
   Spawns wrapped agents in isolated process groups (`process_group(0)` / `nix::killpg`), guaranteeing `SIGTERM -> grace -> SIGKILL` tears down the entire tree with zero orphaned MCP processes.
4. **Live `ratatui` Flight Recorder & SQLite Time-Travel (`agentwire-tui`, `agentwire-storage`)**
   Real-time terminal UI (`j/k`, `Enter`, `Tab`/`1-3`, `q`), WAL flight recorder (`~/.agentwire/flight_recorder.db`), deterministic offline `replay`, and CI-ready JUnit XML export.
5. **Zero-PII OpenTelemetry (`agentwire-otel`)**
   Native async OTLP/HTTP (`application/json`) exporter following `gen_ai.*` semantic conventions with zero prompts, secrets, or raw arguments exported.

---

## Installation

### Build from source (Rust 1.85+)

```bash
git clone https://github.com/V0val0x/AgentWire.git
cd AgentWire
cargo build --release --bin agentwire
./target/release/agentwire doctor
```

### Prebuilt release binaries

Tagged releases (`v*`) publish prebuilt `tar.gz` archives and `SHA256SUMS.txt` for Linux (`x86_64`) and macOS (`aarch64` / `x86_64`) on the [GitHub Releases](https://github.com/V0val0x/AgentWire/releases) page.

---

## Quickstart

```bash
# Diagnostics
./target/release/agentwire doctor

# Wrap a coding agent with budget cap and live TUI
./target/release/agentwire wrap --budget 2.00 -- claude

# Wrap headlessly with Dynatrace / OTLP export
./target/release/agentwire wrap --no-tui --budget 5.00 \
  --otlp-endpoint "https://<env-id>.live.dynatrace.com/api/v2/otlp/v1/traces" \
  --otlp-header "Authorization=Api-Token $DYNATRACE_TOKEN" \
  -- claude

# Run the offline rogue-agent security demo
cargo run --bin rogue-agent-demo

# Run the Lazy MCP Tool Hydration benchmark (10 servers / 120 tools)
./target/release/agentwire bench --hydration

# Replay or export a recorded session to CI JUnit XML
./target/release/agentwire replay <session_id> --from-step 0 --mock-llm
./target/release/agentwire export <session_id> --format junit -o report.xml
```

---

## Hydration Benchmark (`agentwire bench --hydration`)

Measured with the release binary (`target/release/agentwire`) across 10 realistic MCP server manifests (GitHub, Postgres, Filesystem, Slack, Docker, Linear, Playwright, Sentry, Notion, Stripe — **120 tools total**):

| Metric | Value | Target |
| --- | ---: | ---: |
| Baseline schema tokens (upfront `tools/list`) | 11,074 | — |
| Avg hydrated tokens (3-tool meta-interface) | 654 | — |
| **Token reduction** | **94.1%** | `>= 65%` |
| **Avg routing latency** | **0.028 ms** (max `0.049 ms`) | `< 5.0 ms` |
| Top-5 recall | 100% | — |

---

## Documentation & Community

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Workspace DAG, env-injection flow, fail-closed pipeline, SQLite schema
- [docs/DYNATRACE.md](docs/DYNATRACE.md) — 60-second Dynatrace Grail OTLP setup
- [docs/dashboards/dynatrace-gen-ai.json](docs/dashboards/dynatrace-gen-ai.json) — Ready-to-import Dynatrace GenAI dashboard
- [agentwire.toml.example](agentwire.toml.example) — Policy & MCP server configuration template
- [SECURITY.md](SECURITY.md) — Threat model, guarantees, and vulnerability reporting
- [CONTRIBUTING.md](CONTRIBUTING.md) — Workspace crates and PR quality gates
- [CHANGELOG.md](CHANGELOG.md) — Release history

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
