# Security Policy

## Security Guarantees & Design Principles

AgentWire is designed as a **local, fail-closed security boundary** for CLI/IDE coding agents and MCP servers:

- **Memory safety:** Every crate in the workspace enforces `#![forbid(unsafe_code)]`.
- **Fail-closed defaults:** Policy evaluation errors, budget exhaustion, destructive tool calls, and detected infinite loops block or halt execution rather than failing open.
- **Pre-LLM egress scrubbing:** Secrets loaded from `.env`, matched by credential regexes, or flagged by Shannon entropy analysis are replaced with `[REDACTED:<TYPE>]` before requests leave localhost.
- **Zero-PII telemetry:** The OpenTelemetry exporter (`agentwire-otel`) emits only structural metadata, latencies, token counts, and policy verdicts under `gen_ai.*` conventions — never prompts, completions, secrets, or raw tool arguments.
- **Local-only flight recorder:** Session traces are stored locally in SQLite WAL (`~/.agentwire/flight_recorder.db`) and never uploaded automatically.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities (such as egress scrubber bypasses, destructive-command guard evasions, or process-isolation escapes).

Instead, report vulnerabilities privately via GitHub Security Advisories:

1. Navigate to the repository **Security** tab -> **Advisories** -> **Report a vulnerability**.
2. Include:
   - Affected crate(s) and version / commit hash.
   - Minimal reproduction steps or failing test case.
   - Expected vs. actual behavior and security impact.

We aim to acknowledge reports within **48 hours** and provide a fix or mitigation plan within **7 days**.
