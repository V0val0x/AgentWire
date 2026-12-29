//! Core Lazy MCP Tool Hydration engine implementing `ToolHydrator`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use agentwire_core::{McpToolDefinition, PolicyAction};
use agentwire_policy::{DefaultPolicyEngine, LoopBreaker, LoopCheckResult, PolicyError, ToolGuard};
use serde_json::{Value, json};

use crate::bm25::{Bm25ToolIndex, estimate_tokens, estimate_tool_tokens};
use crate::{HydrateError, HydrationStats, ToolHydrator, ToolMatch};

/// Pluggable synchronous backend used by `HydrationEngine::call_tool`.
pub trait ToolExecutor: Send + Sync {
    /// Invokes `tool_name` on `server_name` with `arguments`.
    fn execute(
        &self,
        server_name: &str,
        tool_name: &str,
        arguments: &Value,
    ) -> Result<Value, HydrateError>;
}

/// Default offline executor that returns a structured error when no downstream transport is attached.
#[derive(Debug, Default)]
pub struct UnattachedExecutor;

impl ToolExecutor for UnattachedExecutor {
    fn execute(
        &self,
        server_name: &str,
        tool_name: &str,
        _arguments: &Value,
    ) -> Result<Value, HydrateError> {
        Err(HydrateError::Downstream(format!(
            "no downstream transport attached for `{server_name}::{tool_name}`"
        )))
    }
}

/// Returns the tiny 3-tool MCP meta-interface exposed by `agentwire mcp-proxy --hydrate`.
pub fn meta_tools_schema() -> Vec<Value> {
    vec![
        json!({
            "name": "wire_search_tools",
            "description": "Search indexed downstream MCP tools using local BM25 + tag ranking. Returns top_k matching tool_ids and short summaries.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Natural-language task or keyword query."
                    },
                    "top_k": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 20,
                        "default": 5,
                        "description": "Maximum number of tool candidates to return."
                    }
                },
                "required": ["query"]
            }
        }),
        json!({
            "name": "wire_describe_tool",
            "description": "Lazily hydrate the exact JSON input schema for one or more selected tool_ids into the active session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tool_id": {
                        "type": "string",
                        "description": "Canonical tool identifier (<server>::<tool>)."
                    },
                    "tool_ids": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional list of canonical tool identifiers to hydrate in one call."
                    }
                }
            }
        }),
        json!({
            "name": "wire_call_tool",
            "description": "Execute a hydrated downstream MCP tool through AgentWire's fail-closed policy gate.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tool_id": {
                        "type": "string",
                        "description": "Canonical tool identifier (<server>::<tool>)."
                    },
                    "arguments": {
                        "type": "object",
                        "description": "JSON arguments conforming to the tool's hydrated inputSchema."
                    }
                },
                "required": ["tool_id"]
            }
        }),
    ]
}

/// Returns the estimated prompt token footprint of the 3-tool meta-interface.
pub fn meta_interface_tokens() -> u64 {
    let payload = json!({ "tools": meta_tools_schema() });
    estimate_tokens(&payload)
}

#[derive(Debug)]
struct AccountingState {
    hydrated_ids: BTreeSet<String>,
    hydrated_schema_tokens: u64,
    last_routing_latency_us: u64,
}

/// Stateful BM25 Lazy Tool Hydration engine with policy enforcement and token savings accounting.
pub struct HydrationEngine {
    catalog: BTreeMap<String, McpToolDefinition>,
    tool_tokens: BTreeMap<String, u64>,
    index: Bm25ToolIndex,
    baseline_tokens: u64,
    meta_tokens: u64,
    policy: Arc<DefaultPolicyEngine>,
    executor: Arc<dyn ToolExecutor>,
    accounting: Mutex<AccountingState>,
}

impl HydrationEngine {
    /// Builds a `HydrationEngine` from an indexed tool catalog, policy engine, and executor.
    pub fn new(
        tools: Vec<McpToolDefinition>,
        policy: Arc<DefaultPolicyEngine>,
        executor: Arc<dyn ToolExecutor>,
    ) -> Self {
        let mut catalog = BTreeMap::new();
        for tool in tools {
            let tool_id = format!("{}::{}", tool.server_name, tool.name);
            catalog.insert(tool_id, tool);
        }

        let deduped_tools: Vec<McpToolDefinition> = catalog.values().cloned().collect();
        let index = Bm25ToolIndex::build(&deduped_tools);

        let mut tool_tokens = BTreeMap::new();
        let mut baseline_tokens = 0u64;
        for (tool_id, tool) in &catalog {
            let toks = estimate_tool_tokens(tool);
            baseline_tokens = baseline_tokens.saturating_add(toks);
            tool_tokens.insert(tool_id.clone(), toks);
        }

        let meta_tokens = meta_interface_tokens();

        Self {
            catalog,
            tool_tokens,
            index,
            baseline_tokens,
            meta_tokens,
            policy,
            executor,
            accounting: Mutex::new(AccountingState {
                hydrated_ids: BTreeSet::new(),
                hydrated_schema_tokens: 0,
                last_routing_latency_us: 0,
            }),
        }
    }

    /// Evaluates AgentWire's fail-closed Stage 3 pre-MCP policy gate for a hydrated tool call.
    pub fn check_policy(&self, tool_id: &str, arguments: &Value) -> Result<(), HydrateError> {
        let Some(tool) = self.catalog.get(tool_id) else {
            return Err(HydrateError::UnknownTool(tool_id.to_string()));
        };

        self.policy.check_budget()?;

        let verdict = self.policy.inspect_tool_call(&tool.name, arguments)?;
        if matches!(
            verdict.action,
            PolicyAction::Block | PolicyAction::HaltSession
        ) {
            return Err(HydrateError::Policy(PolicyError::Evaluation(format!(
                "blocked `{tool_id}` ({}): {}",
                verdict.rule_id, verdict.reason
            ))));
        }

        if let LoopCheckResult::LoopDetected {
            fingerprint,
            repeat_count,
        } = self.policy.check_and_record(tool_id, arguments)?
        {
            let short = &fingerprint[..12.min(fingerprint.len())];
            return Err(HydrateError::Policy(PolicyError::Evaluation(format!(
                "loop detected on `{tool_id}` ({repeat_count}x, sha256={short})"
            ))));
        }

        Ok(())
    }

    /// Resolves `(server_name, tool_name)` for a canonical `tool_id`.
    pub fn resolve_tool(&self, tool_id: &str) -> Result<(String, String), HydrateError> {
        let Some(tool) = self.catalog.get(tool_id) else {
            return Err(HydrateError::UnknownTool(tool_id.to_string()));
        };
        Ok((tool.server_name.clone(), tool.name.clone()))
    }

    /// Executes a resolved tool directly through the attached synchronous executor.
    ///
    /// Callers MUST invoke [`Self::check_policy`] before calling this method.
    pub fn execute_resolved(
        &self,
        server_name: &str,
        tool_name: &str,
        arguments: &Value,
    ) -> Result<Value, HydrateError> {
        self.executor.execute(server_name, tool_name, arguments)
    }

    /// Returns whether `tool_id` exists in the indexed catalog.
    pub fn contains_tool(&self, tool_id: &str) -> bool {
        self.catalog.contains_key(tool_id)
    }

    /// Returns the total number of indexed downstream tools.
    pub fn total_tools(&self) -> usize {
        self.catalog.len()
    }
}

impl ToolHydrator for HydrationEngine {
    fn search_tools(&self, query: &str, top_k: usize) -> Vec<ToolMatch> {
        let started = Instant::now();
        let results = self.index.search(query, top_k);
        let elapsed_us = started.elapsed().as_micros() as u64;
        if let Ok(mut guard) = self.accounting.lock() {
            guard.last_routing_latency_us = elapsed_us;
        }
        results
    }

    fn describe_tool(&self, tool_id: &str) -> Result<McpToolDefinition, HydrateError> {
        let Some(tool) = self.catalog.get(tool_id) else {
            return Err(HydrateError::UnknownTool(tool_id.to_string()));
        };
        if let Ok(mut guard) = self.accounting.lock()
            && guard.hydrated_ids.insert(tool_id.to_string())
        {
            let toks = self.tool_tokens.get(tool_id).copied().unwrap_or(0);
            guard.hydrated_schema_tokens = guard.hydrated_schema_tokens.saturating_add(toks);
        }
        Ok(tool.clone())
    }

    fn call_tool(&self, tool_id: &str, arguments: &Value) -> Result<Value, HydrateError> {
        self.check_policy(tool_id, arguments)?;
        let (server_name, tool_name) = self.resolve_tool(tool_id)?;
        self.executor.execute(&server_name, &tool_name, arguments)
    }

    fn stats(&self) -> HydrationStats {
        let guard = self.accounting.lock().ok();
        let (tools_hydrated, hydrated_schema_tokens, routing_latency_us) = match guard {
            Some(g) => (
                g.hydrated_ids.len() as u64,
                g.hydrated_schema_tokens,
                g.last_routing_latency_us,
            ),
            None => (0, 0, 0),
        };
        HydrationStats {
            baseline_tokens: self.baseline_tokens,
            hydrated_tokens: self.meta_tokens.saturating_add(hydrated_schema_tokens),
            tools_total: self.catalog.len() as u64,
            tools_hydrated,
            routing_latency_us,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentwire_policy::PolicyConfig;

    struct EchoExecutor;

    impl ToolExecutor for EchoExecutor {
        fn execute(
            &self,
            server_name: &str,
            tool_name: &str,
            arguments: &Value,
        ) -> Result<Value, HydrateError> {
            Ok(json!({
                "server": server_name,
                "tool": tool_name,
                "args": arguments,
            }))
        }
    }

    fn sample_tools() -> Vec<McpToolDefinition> {
        vec![
            McpToolDefinition {
                server_name: "shell".to_string(),
                name: "run_shell".to_string(),
                description: "Execute a shell command in the workspace".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": { "command": { "type": "string" } },
                    "required": ["command"]
                }),
                tags: vec!["bash".to_string(), "cli".to_string()],
            },
            McpToolDefinition {
                server_name: "github".to_string(),
                name: "list_issues".to_string(),
                description: "List open issues in a GitHub repository".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "owner": { "type": "string" },
                        "repo": { "type": "string" }
                    },
                    "required": ["owner", "repo"]
                }),
                tags: vec!["github".to_string(), "issues".to_string()],
            },
        ]
    }

    #[test]
    fn hydrator_deduplicates_hydrated_tokens_and_enforces_policy() {
        let policy =
            Arc::new(DefaultPolicyEngine::from_config(&PolicyConfig::default()).expect("policy"));
        let engine = HydrationEngine::new(sample_tools(), policy, Arc::new(EchoExecutor));

        // Describe same tool twice: hydrated count should stay 1.
        let desc1 = engine
            .describe_tool("github::list_issues")
            .expect("describe");
        assert_eq!(desc1.name, "list_issues");
        let stats_after_first = engine.stats();
        let _ = engine
            .describe_tool("github::list_issues")
            .expect("describe again");
        assert_eq!(engine.stats().tools_hydrated, 1);
        assert_eq!(
            engine.stats().hydrated_tokens,
            stats_after_first.hydrated_tokens
        );

        // Destructive call is blocked by policy.
        let blocked = engine.call_tool("shell::run_shell", &json!({ "command": "rm -rf /" }));
        assert!(matches!(blocked, Err(HydrateError::Policy(_))));

        // Safe call succeeds twice, then triggers SHA-256 loop breaker on 3rd identical call.
        let args = json!({ "owner": "acme", "repo": "app" });
        let ok1 = engine
            .call_tool("github::list_issues", &args)
            .expect("call 1");
        assert_eq!(ok1["server"], "github");
        let _ = engine
            .call_tool("github::list_issues", &args)
            .expect("call 2");
        let loop_err = engine.call_tool("github::list_issues", &args);
        assert!(matches!(loop_err, Err(HydrateError::Policy(_))));
    }

    #[test]
    fn duplicate_tool_ids_are_deduplicated_in_index_and_baseline_tokens() {
        let policy =
            Arc::new(DefaultPolicyEngine::from_config(&PolicyConfig::default()).expect("policy"));
        let mut dup_tools = sample_tools();
        dup_tools.push(dup_tools[1].clone()); // duplicate github::list_issues

        let single_engine =
            HydrationEngine::new(sample_tools(), Arc::clone(&policy), Arc::new(EchoExecutor));
        let dup_engine = HydrationEngine::new(dup_tools, policy, Arc::new(EchoExecutor));

        assert_eq!(dup_engine.total_tools(), single_engine.total_tools());
        assert_eq!(
            dup_engine.stats().baseline_tokens,
            single_engine.stats().baseline_tokens
        );
        let hits = dup_engine.search_tools("github list issues", 5);
        let matching = hits
            .iter()
            .filter(|m| m.tool_id == "github::list_issues")
            .count();
        assert_eq!(matching, 1);
    }
}
