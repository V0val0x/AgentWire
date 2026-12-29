# Contributing to AgentWire

Thanks for your interest in contributing to **AgentWire**!

## Workspace Layout

AgentWire is a Rust 2024 workspace with strict `#![forbid(unsafe_code)]` across all crates:

| Crate | Responsibility |
| --- | --- |
| `crates/agentwire-core` | Shared types, session IDs, pricing/cost helpers, errors |
| `crates/agentwire-policy` | Secret scrubber, destructive tool guard, SHA-256 loop breaker, USD budget cap |
| `crates/agentwire-hydrate` | Local BM25 + lexical/tag Lazy MCP Tool Hydration engine & benchmark |
| `crates/agentwire-supervisor` | Process-group isolated agent runner (`nix::killpg`) |
| `crates/agentwire-storage` | Bundled SQLite WAL flight recorder, replay & JUnit XML export |
| `crates/agentwire-proxy` | Local LLM HTTP proxy (`axum`/`rustls`) and MCP stdio/hydration proxy |
| `crates/agentwire-otel` | Async Zero-PII OTLP/HTTP (`gen_ai.*`) exporter |
| `crates/agentwire-tui` | Live `ratatui` flight recorder interface |
| `crates/agentwire-cli` | `agentwire` CLI entrypoint (`wrap`, `mcp-proxy`, `bench`, `replay`, `export`, `doctor`) |
| `examples/rogue-agent-demo` | Self-contained offline security demonstration |

## Development Prerequisites

- Rust `1.85+` (edition `2024`) with `rustfmt` and `clippy`.
- No Docker, Python, or Node.js runtime is required.

## Required Quality Gates

Before opening a pull request, all four checks must pass locally:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --bin agentwire
```

## Guidelines

1. **No `unsafe` code:** Keep `#![forbid(unsafe_code)]` intact in every crate.
2. **Fail-closed security:** Any new policy rule or proxy guard must fail closed on parse errors or timeouts.
3. **Offline tests:** Unit and integration tests must run offline without real LLM API keys or network calls.
4. **Zero-PII telemetry:** Never add prompt bodies, raw tool arguments, or `.env` values to `agentwire-otel` span attributes.
5. **Regression tests:** Every bug fix or policy bypass fix should include a targeted unit or integration test.

## Licensing

By contributing, you agree that your contributions will be dual-licensed under **Apache-2.0 OR MIT** (see `LICENSE-APACHE` and `LICENSE-MIT`).
