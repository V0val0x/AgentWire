<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/header-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="./assets/header-light.svg">
  <img alt="AgentWire: Local firewall, Lazy MCP Tool Hydration and zero-PII OTel proxy for coding agents" src="./assets/header-dark.svg" width="100%">
</picture>

# AgentWire
<!-- mcp-name: io.github.V0val0x/agentwire -->

**Stop leaking `.env` secrets and burning 11,000+ MCP schema tokens before your first prompt.** AgentWire is a single-binary, zero-SDK Rust firewall, **Lazy MCP Tool Hydration** proxy, live `ratatui` flight recorder, and zero-PII OpenTelemetry (`gen_ai.*`) exporter for CLI/IDE coding agents (Claude Code, Codex, Cursor, Antigravity). Strictly `#![forbid(unsafe_code)]`, dual-licensed Apache-2.0 / MIT.

[![GitHub Release](https://img.shields.io/github/v/release/V0val0x/AgentWire?label=release&labelColor=1F242D&color=2EA043)](https://github.com/V0val0x/AgentWire/releases)
[![CI](https://github.com/V0val0x/AgentWire/actions/workflows/ci.yml/badge.svg)](https://github.com/V0val0x/AgentWire/actions/workflows/ci.yml)
[![Stars](https://img.shields.io/github/stars/V0val0x/AgentWire?style=flat&labelColor=1F242D&color=E3B341)](https://github.com/V0val0x/AgentWire/stargazers)
[![unsafe_code: forbid](https://img.shields.io/badge/unsafe__code-forbid-brightgreen?labelColor=1F242D)](Cargo.toml)
[![License: Apache-2.0 OR MIT](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue?labelColor=1F242D)](LICENSE-MIT)

[Releases](https://github.com/V0val0x/AgentWire/releases) · [Architecture](docs/ARCHITECTURE.md) · [Dynatrace 60s Setup](docs/DYNATRACE.md) · [Config Template](agentwire.toml.example) · [Offline Demo](examples/rogue-agent-demo/src/main.rs)

![AgentWire Rogue Agent Demo and Lazy MCP Tool Hydration Benchmark](assets/demo.svg)

<sub>Offline security demo (`cargo run --bin rogue-agent-demo`) + reproducible 10-server / 120-tool hydration benchmark (`agentwire bench --hydration`): `.env` scrubbed pre-egress, `rm -rf ~/.ssh` blocked (`-32001`), 3x identical loop halted (`-32002`), and 94.1% MCP schema token reduction at 0.036 ms release avg routing latency.</sub>

---

## Why engineers wrap coding agents with AgentWire

| | Raw CLI/IDE agents & SaaS SDK proxies | AgentWire |
|---|---|---|
| **MCP schema overhead** | 10 MCP servers dump `11,074` schema tokens upfront into every prompt | 3-tool meta-interface + local BM25 cuts schema tokens to **`654` avg (`94.1%` reduction)** at `0.036 ms` release avg latency |
| **Secret exfiltration** | `.env` keys, API tokens, and PEM blocks leave the machine on prompt injection | Pre-LLM fail-closed scrubber (`.env` >= 8 chars + regex + Shannon entropy) -> `[REDACTED:<TYPE>]` |
| **Destructive calls & loops** | One hallucinated `rm -rf` or failing tool loop burns files and API credits | MCP guard blocks destructive patterns (`-32001`), canonical SHA-256 loop breaker halts on 3x repeat (`-32002`), USD cap fails closed (`HTTP 429`) |
| **Orphan MCP processes** | `Ctrl+C` or crashes leave zombie stdio MCP child servers behind | Isolated process groups (`process_group(0)` / `nix::killpg`), `SIGTERM -> grace -> SIGKILL` |
| **Observability & CI** | Requires Docker/SaaS stacks and code SDKs that ingest raw prompts | Single ~12 MB binary: embedded SQLite WAL, live `ratatui` TUI, offline `replay`, JUnit XML, and zero-PII OTLP/HTTP (`gen_ai.*`) |

---

## 60-second quickstart

Install via **Homebrew** (macOS / Linux):

```bash
brew install v0val0x/agentwire/agentwire
```

Or install the latest SHA-256-verified binary directly on macOS (`arm64`/`x86_64`) or Linux (`x86_64`):

```bash
curl -fsSL https://raw.githubusercontent.com/V0val0x/AgentWire/main/scripts/install.sh | bash
```

Read [scripts/install.sh](scripts/install.sh) first if you prefer inspecting before running.

<details>
<summary>Build from source (Rust 1.85+) or run the offline rogue-agent demo</summary>

```bash
git clone https://github.com/V0val0x/AgentWire.git
cd AgentWire
cargo build --release --bin agentwire

# Run the self-contained offline demo (no API keys required)
cargo run --bin rogue-agent-demo
```

</details>

Then wrap any coding agent:

```bash
# Diagnostics
agentwire doctor

# Wrap with hard USD cap and live ratatui flight recorder
agentwire wrap --budget 5.00 -- claude

# Wrap headlessly with zero-PII OTLP/HTTP export (Dynatrace / Jaeger / Tempo)
agentwire wrap --no-tui --budget 5.00 \
  --otlp-endpoint "https://<env-id>.live.dynatrace.com/api/v2/otlp/v1/traces" \
  --otlp-header "Authorization=Api-Token $DYNATRACE_TOKEN" \
  -- claude

# Aggregate multiple MCP servers behind 3 lazy-hydrated meta-tools
agentwire mcp-proxy --hydrate --config agentwire.toml

# Audit an MCP config (`mcp.json`, `~/.claude.json`, `~/.cursor/mcp.json`) for token bloat & security risks
agentwire audit ~/.claude.json
agentwire audit mcp.json --json

# Deterministic offline replay & CI JUnit XML report
agentwire replay <session_id> --from-step 0 --mock-llm
agentwire export <session_id> --format junit -o report.xml
```

---

## How it works

```text
AI Coding Agent ──► agentwire (Rust, #![forbid(unsafe_code)]) ──► Upstream LLM API (Anthropic / OpenAI / Gemini)
                      ├─ Pre-LLM egress scrubber (.env + regex + entropy)
                      ├─ Post-LLM budget & tool-call gate (HTTP 429 / 403)
                      ├─ Pre-MCP stdio guard + SHA-256 loop breaker (-32001 / -32002)
                      ├─ Lazy MCP Tool Hydration (BM25 + tag ranker -> 3 meta-tools)
                      ├─ Process-group supervisor (nix::killpg, zero orphans)
                      ├─ Embedded SQLite WAL + live ratatui TUI + replay + JUnit XML
                      └─ Native zero-PII OTLP/HTTP exporter (gen_ai.* spans)
```

1. **Loopback-only interception.** `agentwire wrap` binds `127.0.0.1:0`, injects `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `GEMINI_API_BASE`, and `GEMINI_BASE_URL`, and streams SSE responses with zero buffering delay.
2. **Fail-closed by default.** Any policy error, destructive tool pattern, repeated canonical SHA-256 loop, or USD budget overrun stops execution before damage happens.
3. **Zero-PII telemetry.** Only token counts, latencies, SHA-256 argument fingerprints, model names, and policy rule IDs are sent over OTLP/HTTP — never prompts, completions, `.env` values, or raw tool arguments.

---

## What we measured (with scripts & caveats)

All numbers below come from reproducible offline harnesses in this repository (`agentwire bench --hydration`, `cargo test --workspace`).

| Metric | Value | Target |
| --- | ---: | ---: |
| Servers / tools indexed | 10 servers / 120 tools | ~120 tools |
| Baseline schema tokens (upfront `tools/list`) | `11,074` | — |
| Avg hydrated tokens (3-tool meta-interface) | `654` | — |
| **Token reduction** | **`94.1%`** | `>= 65%` |
| **Avg routing latency (release)** | **`0.036 ms`** (max `0.088 ms`) | `< 5.0 ms` |
| Top-5 recall | `100%` | — |
| Workspace tests (`cargo test --workspace`) | `39 passed, 0 failed` | `100%` |

**Verification & notes:**
- Cross-platform CI runs on **`ubuntu-latest`**, **`macos-latest`**, and **`windows-latest`** (`fmt`, `clippy -D warnings`, `test`, `build --release`), including safe **Windows Job Objects** (`win32job` with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), Unix orphan-free process groups (`nix::killpg`), and a live PTY test for the interactive `ratatui` TUI.
- Dynatrace Grail DQL tiles in [docs/dashboards/dynatrace-gen-ai.json](docs/dashboards/dynatrace-gen-ai.json) are contract-tested against emitted OTLP attributes and `agentwire.policy.*` events offline; live tenant ingestion only requires your own `DYNATRACE_URL` and `openTelemetryTrace.ingest` token.

---

## Ecosystem

Part of the same Rust-first AI agent execution & observability toolkit:

- **[DroidPath](https://github.com/V0val0x/DroidPath)** — Rust + Kotlin MCP server and deterministic QA runner giving AI agents a live Android accessibility Shadow DOM, persistent A* routing, and zero-PII OTLP/HTTP tracing.
- **[AndOnMac](https://github.com/V0val0x/AndOnMac)** — Native 120 Hz macOS SwiftUI Android control with hardware `VideoToolbox`/Metal decoding, Apple Vision OCR recall, and MCP tools.

---

## Documentation & License

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Workspace DAG, env-injection flow, fail-closed pipeline, SQLite WAL schema
- [docs/DYNATRACE.md](docs/DYNATRACE.md) — 60-second Dynatrace Grail OTLP setup
- [docs/dashboards/dynatrace-gen-ai.json](docs/dashboards/dynatrace-gen-ai.json) — Ready-to-import Dynatrace GenAI dashboard
- [agentwire.toml.example](agentwire.toml.example) — Policy & MCP server configuration template
- [CHANGELOG.md](CHANGELOG.md) · [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md)

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT).
