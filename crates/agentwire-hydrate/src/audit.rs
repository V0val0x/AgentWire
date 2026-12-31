//! MCP configuration auditor for token bloat, projected hydration savings, and security posture.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bm25::estimate_tokens;

/// Average tools per MCP server derived from the bundled 10-server / 120-tool benchmark.
pub const ESTIMATED_TOOLS_PER_SERVER: u64 = 12;
/// Average JSON schema tokens per tool derived from `agentwire bench --hydration` (11,074 / 120).
pub const ESTIMATED_TOKENS_PER_TOOL: u64 = 92;
/// Average hydrated token footprint of AgentWire's 3-tool meta-interface + 1-2 described tools.
pub const PROJECTED_HYDRATED_TOKENS: u64 = 654;
/// Input token price (USD / 1M tokens) used for illustrative monthly savings (Claude Sonnet 4).
pub const SONNET_INPUT_USD_PER_M: f64 = 3.00;
/// Assumed agent turns per day for monthly savings estimate.
pub const DEFAULT_TURNS_PER_DAY: u64 = 100;

const HIGH_RISK_KEYWORDS: &[(&str, &str)] = &[
    (
        "filesystem",
        "can read/write local files including `.env` and `~/.ssh` without egress guard",
    ),
    (
        "shell",
        "can execute arbitrary destructive shell commands (`rm -rf`, piped secrets)",
    ),
    (
        "bash",
        "can execute arbitrary destructive shell commands (`rm -rf`, piped secrets)",
    ),
    ("terminal", "can execute arbitrary local commands"),
    (
        "postgres",
        "direct database access — unguarded mutations or data exfiltration risk",
    ),
    (
        "sqlite",
        "direct database access — unguarded mutations risk",
    ),
    ("mysql", "direct database access — unguarded mutations risk"),
    (
        "github",
        "repository write access — risk of unguarded force-push or secret leak",
    ),
    (
        "stripe",
        "payment / billing API access — high financial blast radius",
    ),
    (
        "docker",
        "container runtime access — host privilege escalation risk",
    ),
];

/// Audit finding for a single MCP server or tool manifest entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditedServer {
    /// Server name from config or manifest.
    pub name: String,
    /// Executable command when parsed from `mcpServers`, or `"manifest"` for tool arrays.
    pub command: String,
    /// Exact tool count if schemas were present, or estimated count otherwise.
    pub tools: u64,
    /// Estimated or exact upfront schema tokens injected before turn 1.
    pub baseline_tokens: u64,
    /// Whether `baseline_tokens` was measured directly from tool schemas (`true`) or estimated.
    pub exact: bool,
    /// Optional security posture warning for unguarded high-risk servers.
    pub risk_warning: Option<String>,
}

/// Complete `agentwire audit` report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditReport {
    /// Path audited.
    pub source_path: String,
    /// Per-server breakdown.
    pub servers: Vec<AuditedServer>,
    /// Total upfront baseline tokens across all servers.
    pub total_baseline_tokens: u64,
    /// Projected tokens using AgentWire's 3-tool Lazy Hydration meta-interface.
    pub projected_hydrated_tokens: u64,
    /// Percentage reduction from baseline to hydrated tokens.
    pub reduction_pct: f64,
    /// Estimated monthly USD savings (100 turns/day, 30 days, $3/1M input tokens).
    pub est_monthly_savings_usd: f64,
    /// Number of high-risk unguarded servers flagged.
    pub high_risk_count: usize,
}

impl AuditReport {
    /// Serialize the report as pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| format!("failed to serialize report: {e}"))
    }

    /// Render a concise, human-readable Markdown report.
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "AgentWire MCP Audit: {}", self.source_path);
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "| Server | Command | Tools | Baseline Tokens | Mode | Risk |"
        );
        let _ = writeln!(out, "|---|---|---:|---:|---|---|");
        for s in &self.servers {
            let mode = if s.exact { "exact" } else { "est." };
            let risk = if s.risk_warning.is_some() {
                "HIGH"
            } else {
                "low"
            };
            let _ = writeln!(
                out,
                "| `{}` | `{}` | {} | {} | {} | {} |",
                s.name, s.command, s.tools, s.baseline_tokens, mode, risk
            );
        }
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Summary: {} baseline tokens -> {} projected with AgentWire ({:.1}% cut)",
            self.total_baseline_tokens, self.projected_hydrated_tokens, self.reduction_pct
        );
        let _ = writeln!(
            out,
            "Estimated savings (@ {DEFAULT_TURNS_PER_DAY} turns/day, Sonnet 4 input ${SONNET_INPUT_USD_PER_M:.2}/1M): ${:.2}/month",
            self.est_monthly_savings_usd
        );
        let warnings: Vec<&AuditedServer> = self
            .servers
            .iter()
            .filter(|s| s.risk_warning.is_some())
            .collect();
        if !warnings.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "Security Posture Warnings ({}):", warnings.len());
            for s in warnings {
                if let Some(msg) = &s.risk_warning {
                    let _ = writeln!(out, "  - `{}`: {msg}", s.name);
                }
            }
            let _ = writeln!(
                out,
                "Fix: wrap with `agentwire wrap -- <cmd>` or `agentwire mcp-proxy --hydrate`."
            );
        }
        out
    }
}

fn detect_risk(name: &str, command: &str) -> Option<String> {
    let hay = format!("{} {}", name.to_lowercase(), command.to_lowercase());
    for (kw, reason) in HIGH_RISK_KEYWORDS {
        if hay.contains(kw) {
            return Some((*reason).to_string());
        }
    }
    None
}

/// Audit a JSON MCP config file (`mcpServers` map or raw tool array).
pub fn audit_mcp_config_file(path: &Path) -> Result<AuditReport, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    audit_mcp_config_str(&raw, &path.display().to_string())
}

/// Audit a JSON MCP configuration string.
pub fn audit_mcp_config_str(raw_json: &str, source_label: &str) -> Result<AuditReport, String> {
    let val: Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("invalid JSON in {source_label}: {e}"))?;

    let mut servers = Vec::new();

    if let Some(map) = val.get("mcpServers").and_then(Value::as_object) {
        for (name, cfg) in map {
            let cmd = cfg
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or("stdio")
                .to_string();
            let args_joined = cfg
                .get("args")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            let (tools, baseline_tokens, exact) =
                if let Some(tool_arr) = cfg.get("tools").and_then(Value::as_array) {
                    let toks: u64 = tool_arr.iter().map(estimate_tokens).sum();
                    (tool_arr.len() as u64, toks, true)
                } else {
                    (
                        ESTIMATED_TOOLS_PER_SERVER,
                        ESTIMATED_TOOLS_PER_SERVER * ESTIMATED_TOKENS_PER_TOOL,
                        false,
                    )
                };
            let risk_warning = detect_risk(name, &format!("{cmd} {args_joined}"));
            servers.push(AuditedServer {
                name: name.clone(),
                command: cmd,
                tools,
                baseline_tokens,
                exact,
                risk_warning,
            });
        }
    } else if let Some(arr) = val.as_array() {
        let toks: u64 = arr.iter().map(estimate_tokens).sum();
        servers.push(AuditedServer {
            name: "manifest".to_string(),
            command: "json-array".to_string(),
            tools: arr.len() as u64,
            baseline_tokens: toks,
            exact: true,
            risk_warning: None,
        });
    } else {
        return Err(format!(
            "unrecognized MCP config format in {source_label}: expected `mcpServers` object or tool array"
        ));
    }

    let total_baseline_tokens: u64 = servers.iter().map(|s| s.baseline_tokens).sum();
    let projected_hydrated_tokens = total_baseline_tokens.min(PROJECTED_HYDRATED_TOKENS);
    let saved_per_turn = total_baseline_tokens.saturating_sub(projected_hydrated_tokens);
    let reduction_pct = if total_baseline_tokens == 0 {
        0.0
    } else {
        (saved_per_turn as f64 / total_baseline_tokens as f64) * 100.0
    };
    let monthly_tokens = saved_per_turn as f64 * (DEFAULT_TURNS_PER_DAY as f64) * 30.0;
    let est_monthly_savings_usd = (monthly_tokens / 1_000_000.0) * SONNET_INPUT_USD_PER_M;
    let high_risk_count = servers.iter().filter(|s| s.risk_warning.is_some()).count();

    Ok(AuditReport {
        source_path: source_label.to_string(),
        servers,
        total_baseline_tokens,
        projected_hydrated_tokens,
        reduction_pct,
        est_monthly_savings_usd,
        high_risk_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audits_standard_mcp_servers_json_and_flags_risks() {
        let json = r#"{
            "mcpServers": {
                "filesystem": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"] },
                "github": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"] },
                "notes": { "command": "my-notes-mcp" }
            }
        }"#;
        let report = audit_mcp_config_str(json, "test.json").expect("audit ok");
        assert_eq!(report.servers.len(), 3);
        assert_eq!(
            report.total_baseline_tokens,
            3 * ESTIMATED_TOOLS_PER_SERVER * ESTIMATED_TOKENS_PER_TOOL
        );
        assert!(report.reduction_pct > 75.0);
        assert_eq!(report.high_risk_count, 2);
        assert!(report.est_monthly_savings_usd > 20.0);
        let md = report.to_markdown();
        assert!(md.contains("AgentWire MCP Audit: test.json"));
        assert!(md.contains("filesystem"));
        assert!(md.contains("Security Posture Warnings (2)"));
    }

    #[test]
    fn audits_exact_tool_manifest_array() {
        let json = r#"[
            {"name":"a","description":"Read file contents","inputSchema":{"type":"object","properties":{"path":{"type":"string"}}}},
            {"name":"b","description":"Write file contents","inputSchema":{"type":"object","properties":{"path":{"type":"string"},"body":{"type":"string"}}}}
        ]"#;
        let report = audit_mcp_config_str(json, "tools.json").expect("audit ok");
        assert_eq!(report.servers.len(), 1);
        assert!(report.servers[0].exact);
        assert_eq!(report.servers[0].tools, 2);
        assert!(report.servers[0].baseline_tokens > 0);
    }

    #[test]
    fn rejects_unrecognized_json_shape() {
        let err = audit_mcp_config_str(r#"{"foo": 123}"#, "bad.json").expect_err("should fail");
        assert!(err.contains("unrecognized MCP config format"));
    }
}
