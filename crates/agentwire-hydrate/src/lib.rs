#![forbid(unsafe_code)]
//! Virtual MCP aggregator and Lazy Tool Hydration engine (BM25 / lexical+tag routing).

pub mod audit;
pub mod bench;
pub mod bm25;
pub mod config;
pub mod engine;
pub mod server;

use std::collections::BTreeMap;

use agentwire_core::McpToolDefinition;
pub use audit::{AuditReport, AuditedServer, audit_mcp_config_file, audit_mcp_config_str};
pub use bench::{
    HydrationBenchmarkReport, ScenarioBenchResult, bundled_manifests, run_hydration_benchmark,
};
pub use bm25::{Bm25ToolIndex, estimate_tokens, estimate_tool_tokens, tokenize};
pub use config::{load_downstream_configs, parse_agentwire_toml, parse_mcp_json};
pub use engine::{
    HydrationEngine, ToolExecutor, UnattachedExecutor, meta_interface_tokens, meta_tools_schema,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
pub use server::{DownstreamMcpClient, DownstreamPool, run_hydrating_mcp_stdio};
use thiserror::Error;

/// Errors returned by the Lazy MCP Tool Hydration engine.
#[derive(Debug, Error)]
pub enum HydrateError {
    /// Requested tool identifier was not found in the indexed catalog.
    #[error("unknown tool id: {0}")]
    UnknownTool(String),

    /// Downstream MCP server invocation failed.
    #[error("downstream server error: {0}")]
    Downstream(String),

    /// Policy gate rejected a hydrated tool call.
    #[error("policy error: {0}")]
    Policy(#[from] agentwire_policy::PolicyError),
}

/// Default per-RPC timeout (in milliseconds) for downstream MCP stdio calls.
pub const DEFAULT_RPC_TIMEOUT_MS: u64 = 30_000;

/// Configuration for a downstream stdio MCP server aggregated by `agentwire-hydrate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownstreamServerConfig {
    /// Logical server name (used as tool-id prefix).
    pub name: String,
    /// Executable command used to spawn the downstream MCP server.
    pub command: String,
    /// Command-line arguments passed to the downstream server.
    #[serde(default)]
    pub args: Vec<String>,
    /// Optional environment variables passed to the downstream server.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Optional per-RPC timeout in milliseconds (defaults to `DEFAULT_RPC_TIMEOUT_MS`).
    #[serde(default)]
    pub rpc_timeout_ms: Option<u64>,
}

/// Ranked candidate returned by `wire_search_tools(query, top_k)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolMatch {
    /// Canonical identifier (`<server_name>::<tool_name>`).
    pub tool_id: String,
    /// Short description snippet.
    pub summary: String,
    /// BM25 / lexical relevance score.
    pub score: f64,
}

/// Baseline vs. hydrated prompt token accounting for a session or benchmark.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydrationStats {
    /// Estimated prompt tokens if all downstream tool schemas were injected upfront.
    pub baseline_tokens: u64,
    /// Estimated prompt tokens actually hydrated via the 3-tool meta-interface.
    pub hydrated_tokens: u64,
    /// Total indexed downstream tools.
    pub tools_total: u64,
    /// Number of tool schemas lazily hydrated so far.
    pub tools_hydrated: u64,
    /// Last routing lookup latency in microseconds.
    pub routing_latency_us: u64,
}

impl HydrationStats {
    /// Returns percentage reduction from baseline to hydrated tokens (0.0..=100.0).
    pub fn reduction_pct(&self) -> f64 {
        if self.baseline_tokens == 0 {
            return 0.0;
        }
        let saved = self.baseline_tokens.saturating_sub(self.hydrated_tokens);
        (saved as f64 / self.baseline_tokens as f64) * 100.0
    }
}

/// Virtual 3-tool MCP meta-interface (`wire_search_tools`, `wire_describe_tool`, `wire_call_tool`).
pub trait ToolHydrator: Send + Sync {
    /// Searches indexed downstream tools using local BM25 + lexical/tag ranking.
    fn search_tools(&self, query: &str, top_k: usize) -> Vec<ToolMatch>;

    /// Lazily hydrates the full JSON schema for a single tool identifier.
    fn describe_tool(&self, tool_id: &str) -> Result<McpToolDefinition, HydrateError>;

    /// Routes execution through `agentwire-policy` to the owning downstream MCP server.
    fn call_tool(&self, tool_id: &str, arguments: &Value) -> Result<Value, HydrateError>;

    /// Returns cumulative baseline vs. hydrated token savings statistics.
    fn stats(&self) -> HydrationStats;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reduction_pct_computes_savings() {
        let stats = HydrationStats {
            baseline_tokens: 30_000,
            hydrated_tokens: 7_500,
            tools_total: 120,
            tools_hydrated: 4,
            routing_latency_us: 450,
        };
        assert!((stats.reduction_pct() - 75.0).abs() < 1e-9);
    }
}
