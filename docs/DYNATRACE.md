# 60-Second Dynatrace GenAI Observability Setup

AgentWire ships a native, zero-PII OpenTelemetry OTLP/HTTP (`application/json`) exporter adhering to `gen_ai.*` semantic conventions. No OpenTelemetry Collector sidecar, no Python/Node SDK, and **zero prompts or secrets** leave your machine.

## 1. Create a Dynatrace Ingest Token (15s)

1. Open your Dynatrace tenant (`https://<env-id>.live.dynatrace.com`).
2. Navigate to **Access Tokens -> Generate new token**.
3. Name it `agentwire-otlp` and enable the single scope:
   - `openTelemetryTrace.ingest`
4. Copy the generated token (`dt0c01.<public>.<secret>`).

## 2. Wrap Your Coding Agent with OTLP Export (15s)

```bash
export DYNATRACE_URL="https://<env-id>.live.dynatrace.com/api/v2/otlp/v1/traces"
export DYNATRACE_TOKEN="dt0c01.<public>.<secret>"

agentwire wrap \
  --budget 5.00 \
  --otlp-endpoint "$DYNATRACE_URL" \
  --otlp-header "Authorization=Api-Token $DYNATRACE_TOKEN" \
  -- claude
```

## 3. Import the Ready-Made GenAI Dashboard (30s)

1. In Dynatrace, open **Dashboards -> Upload**.
2. Select [`docs/dashboards/dynatrace-gen-ai.json`](dashboards/dynatrace-gen-ai.json).
3. You immediately get live Grail/DQL tiles for:
   - **Token Burn** (`gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`) by `gen_ai.system` & `gen_ai.request.model`
   - **USD Cost Burn** (`agentwire.cost_usd`)
   - **LLM P50/P95 Latency**
   - **Policy Guardrails** (`agentwire.policy.redaction`, `agentwire.policy.block`, `agentwire.policy.halt_session`)
   - **MCP Tool Calls & Error Rates** (`mcp.server.name`, `gen_ai.tool.name`, `agentwire.args.sha256`)

## Privacy Guarantee

AgentWire never exports prompt bodies, model completions, `.env` values, API keys, CLI arguments, or raw MCP tool arguments. Only numeric counters, latencies, SHA-256 argument fingerprints, model names, and policy rule IDs are sent.
