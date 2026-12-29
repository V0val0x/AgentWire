//! Reproducible Lazy MCP Tool Hydration benchmark across 10 realistic MCP servers (120 tools).

use std::sync::Arc;
use std::time::Instant;

use agentwire_core::McpToolDefinition;
use agentwire_policy::{DefaultPolicyEngine, PolicyConfig};
use serde_json::{Value, json};

use crate::ToolHydrator;
use crate::engine::{HydrationEngine, UnattachedExecutor};

/// Outcome of a single benchmark task scenario.
#[derive(Debug, Clone)]
pub struct ScenarioBenchResult {
    /// Human-readable developer task description.
    pub scenario: String,
    /// Baseline tokens required to inject all 120 tool schemas upfront.
    pub baseline_tokens: u64,
    /// Actual tokens hydrated via the 3-tool meta-interface + described tools.
    pub hydrated_tokens: u64,
    /// Percentage reduction from baseline (`0.0..=100.0`).
    pub reduction_pct: f64,
    /// Number of tools hydrated for this scenario.
    pub tools_hydrated: u64,
    /// Average BM25 routing latency in microseconds.
    pub avg_routing_latency_us: u64,
    /// Whether every expected target tool was retrieved in top-5 search results.
    pub all_targets_found: bool,
}

/// Aggregate report returned by `run_hydration_benchmark`.
#[derive(Debug, Clone)]
pub struct HydrationBenchmarkReport {
    /// Total number of MCP servers in the fixture.
    pub server_count: usize,
    /// Total number of tools across all servers.
    pub tool_count: usize,
    /// Baseline token footprint for the full catalog.
    pub baseline_tokens: u64,
    /// Per-scenario measurements.
    pub scenarios: Vec<ScenarioBenchResult>,
    /// Mean hydrated tokens across scenarios.
    pub avg_hydrated_tokens: u64,
    /// Mean percentage reduction across scenarios.
    pub avg_reduction_pct: f64,
    /// Mean routing latency in microseconds across all queries.
    pub avg_routing_latency_us: u64,
    /// Maximum routing latency observed in microseconds.
    pub max_routing_latency_us: u64,
}

impl HydrationBenchmarkReport {
    /// Formats the benchmark report as a clean Markdown table.
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "# AgentWire Lazy MCP Tool Hydration Benchmark\n\n\
             - **Servers indexed:** {}\n\
             - **Total tools indexed:** {}\n\
             - **Baseline schema tokens (upfront `tools/list`):** {}\n\
             - **Average hydrated tokens (3-tool meta-interface):** {} (**{:.1}% reduction**)\n\
             - **Average routing latency:** {:.3} ms (max {:.3} ms)\n\n",
            self.server_count,
            self.tool_count,
            self.baseline_tokens,
            self.avg_hydrated_tokens,
            self.avg_reduction_pct,
            self.avg_routing_latency_us as f64 / 1000.0,
            self.max_routing_latency_us as f64 / 1000.0,
        ));

        out.push_str(
            "| Scenario | Tools Hydrated | Baseline Schema Tokens | AgentWire Hydrated Tokens | Token Reduction | Routing Latency (ms) | Top-5 Recall |\n",
        );
        out.push_str("| --- | ---: | ---: | ---: | ---: | ---: | :---: |\n");
        for s in &self.scenarios {
            out.push_str(&format!(
                "| {} | {} / {} | {} | {} | {:.1}% | {:.3} | {} |\n",
                s.scenario,
                s.tools_hydrated,
                self.tool_count,
                s.baseline_tokens,
                s.hydrated_tokens,
                s.reduction_pct,
                s.avg_routing_latency_us as f64 / 1000.0,
                if s.all_targets_found { "PASS" } else { "MISS" },
            ));
        }
        out.push_str(&format!(
            "| **Average** | — | **{}** | **{}** | **{:.1}%** | **{:.3}** | **{}** |\n",
            self.baseline_tokens,
            self.avg_hydrated_tokens,
            self.avg_reduction_pct,
            self.avg_routing_latency_us as f64 / 1000.0,
            if self.scenarios.iter().all(|s| s.all_targets_found) {
                "PASS"
            } else {
                "PARTIAL"
            },
        ));
        out
    }
}

struct BenchScenario {
    name: &'static str,
    steps: &'static [(&'static str, &'static str)],
}

const SCENARIOS: &[BenchScenario] = &[
    BenchScenario {
        name: "Triage GitHub PR failure & Sentry stacktrace",
        steps: &[
            (
                "github get pull request details",
                "github::get_pull_request",
            ),
            ("sentry get stacktrace for issue", "sentry::get_stacktrace"),
            ("github add issue comment", "github::add_issue_comment"),
        ],
    },
    BenchScenario {
        name: "Inspect slow Postgres table & notify Slack",
        steps: &[
            ("postgres explain sql query plan", "postgres::explain_query"),
            ("postgres list indexes on table", "postgres::list_indexes"),
            ("slack post message to channel", "slack::post_message"),
        ],
    },
    BenchScenario {
        name: "Debug Docker container logs & edit config",
        steps: &[
            ("docker fetch container logs", "docker::container_logs"),
            ("filesystem read file contents", "filesystem::read_file"),
            ("filesystem edit file patch", "filesystem::edit_file"),
        ],
    },
    BenchScenario {
        name: "Reproduce Playwright bug & file Linear issue",
        steps: &[
            ("playwright navigate url browser", "playwright::navigate"),
            (
                "playwright list console logs errors",
                "playwright::list_console_logs",
            ),
            ("linear create bug issue ticket", "linear::create_issue"),
        ],
    },
    BenchScenario {
        name: "Refund Stripe charge & update Notion runbook",
        steps: &[
            ("stripe create refund for charge", "stripe::create_refund"),
            ("notion search pages incident", "notion::search_pages"),
            ("notion append blocks to page", "notion::append_blocks"),
        ],
    },
];

/// Runs the reproducible offline Lazy MCP Tool Hydration benchmark.
pub fn run_hydration_benchmark() -> HydrationBenchmarkReport {
    let manifest = bundled_manifests();
    let tool_count = manifest.len();
    let policy = Arc::new(
        DefaultPolicyEngine::from_config(&PolicyConfig::default()).expect("default policy"),
    );

    let mut scenario_results = Vec::with_capacity(SCENARIOS.len());
    let mut total_hydrated_tokens = 0u64;
    let mut total_reduction_pct = 0.0f64;
    let mut all_latencies_us = Vec::new();
    let mut baseline_tokens = 0u64;

    for scenario in SCENARIOS {
        let engine = HydrationEngine::new(
            manifest.clone(),
            Arc::clone(&policy),
            Arc::new(UnattachedExecutor),
        );
        let mut scenario_latencies = Vec::new();
        let mut all_found = true;

        for (query, expected_tool_id) in scenario.steps {
            let t0 = Instant::now();
            let hits = engine.search_tools(query, 5);
            let elapsed_us = t0.elapsed().as_micros() as u64;
            scenario_latencies.push(elapsed_us);
            all_latencies_us.push(elapsed_us);

            let found = hits.iter().any(|m| m.tool_id == *expected_tool_id);
            if !found {
                all_found = false;
            }
            let _ = engine.describe_tool(expected_tool_id);
        }

        let stats = engine.stats();
        baseline_tokens = stats.baseline_tokens;
        let reduction = stats.reduction_pct();
        let avg_lat = if scenario_latencies.is_empty() {
            0
        } else {
            scenario_latencies.iter().sum::<u64>() / scenario_latencies.len() as u64
        };

        total_hydrated_tokens += stats.hydrated_tokens;
        total_reduction_pct += reduction;

        scenario_results.push(ScenarioBenchResult {
            scenario: scenario.name.to_string(),
            baseline_tokens: stats.baseline_tokens,
            hydrated_tokens: stats.hydrated_tokens,
            reduction_pct: reduction,
            tools_hydrated: stats.tools_hydrated,
            avg_routing_latency_us: avg_lat,
            all_targets_found: all_found,
        });
    }

    let count = scenario_results.len().max(1) as u64;
    let avg_routing_latency_us = if all_latencies_us.is_empty() {
        0
    } else {
        all_latencies_us.iter().sum::<u64>() / all_latencies_us.len() as u64
    };
    let max_routing_latency_us = all_latencies_us.iter().copied().max().unwrap_or(0);

    HydrationBenchmarkReport {
        server_count: 10,
        tool_count,
        baseline_tokens,
        scenarios: scenario_results,
        avg_hydrated_tokens: total_hydrated_tokens / count,
        avg_reduction_pct: total_reduction_pct / count as f64,
        avg_routing_latency_us,
        max_routing_latency_us,
    }
}

/// Returns the reproducible fixture of 10 realistic MCP server manifests (120 tools total):
/// GitHub, Postgres, Filesystem, Slack, Docker, Linear, Playwright, Sentry, Notion, and Stripe.
pub fn bundled_manifests() -> Vec<McpToolDefinition> {
    let mut tools = Vec::with_capacity(120);
    tools.extend(github_tools());
    tools.extend(postgres_tools());
    tools.extend(filesystem_tools());
    tools.extend(slack_tools());
    tools.extend(docker_tools());
    tools.extend(linear_tools());
    tools.extend(playwright_tools());
    tools.extend(sentry_tools());
    tools.extend(notion_tools());
    tools.extend(stripe_tools());
    tools
}

fn def(
    server: &str,
    name: &str,
    description: &str,
    tags: &[&str],
    properties: Value,
    required: &[&str],
) -> McpToolDefinition {
    McpToolDefinition {
        server_name: server.to_string(),
        name: name.to_string(),
        description: description.to_string(),
        input_schema: json!({
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false
        }),
        tags: tags.iter().map(|s| (*s).to_string()).collect(),
    }
}

fn github_tools() -> Vec<McpToolDefinition> {
    let s = "github";
    vec![
        def(
            s,
            "create_issue",
            "Create a new GitHub issue with title, markdown body, labels, and assignees.",
            &["git", "issue", "bug"],
            json!({
                "owner": { "type": "string", "description": "Repository owner or organization" },
                "repo": { "type": "string", "description": "Repository name" },
                "title": { "type": "string", "description": "Issue title" },
                "body": { "type": "string", "description": "Markdown issue description" },
                "labels": { "type": "array", "items": { "type": "string" }, "description": "Labels to apply" },
                "assignees": { "type": "array", "items": { "type": "string" }, "description": "GitHub usernames to assign" }
            }),
            &["owner", "repo", "title"],
        ),
        def(
            s,
            "list_issues",
            "List issues in a GitHub repository filtered by state, labels, or assignee.",
            &["git", "issue"],
            json!({
                "owner": { "type": "string", "description": "Repository owner" },
                "repo": { "type": "string", "description": "Repository name" },
                "state": { "type": "string", "enum": ["open", "closed", "all"], "description": "Issue state filter" },
                "labels": { "type": "string", "description": "Comma-separated label names" },
                "per_page": { "type": "integer", "description": "Maximum results per page" }
            }),
            &["owner", "repo"],
        ),
        def(
            s,
            "create_pull_request",
            "Open a new pull request from a head branch into a base branch.",
            &["git", "pr", "review"],
            json!({
                "owner": { "type": "string", "description": "Repository owner" },
                "repo": { "type": "string", "description": "Repository name" },
                "title": { "type": "string", "description": "Pull request title" },
                "head": { "type": "string", "description": "Source branch name" },
                "base": { "type": "string", "description": "Target branch name" },
                "body": { "type": "string", "description": "Pull request summary markdown" },
                "draft": { "type": "boolean", "description": "Whether to open as draft PR" }
            }),
            &["owner", "repo", "title", "head", "base"],
        ),
        def(
            s,
            "get_pull_request",
            "Fetch pull request metadata, diff stats, mergeability, and CI check status.",
            &["git", "pr", "ci"],
            json!({
                "owner": { "type": "string", "description": "Repository owner" },
                "repo": { "type": "string", "description": "Repository name" },
                "pull_number": { "type": "integer", "description": "Pull request number" },
                "include_checks": { "type": "boolean", "description": "Include CI check run statuses" }
            }),
            &["owner", "repo", "pull_number"],
        ),
        def(
            s,
            "merge_pull_request",
            "Merge an approved pull request using merge, squash, or rebase strategy.",
            &["git", "pr", "merge"],
            json!({
                "owner": { "type": "string", "description": "Repository owner" },
                "repo": { "type": "string", "description": "Repository name" },
                "pull_number": { "type": "integer", "description": "Pull request number" },
                "merge_method": { "type": "string", "enum": ["merge", "squash", "rebase"], "description": "Merge strategy" },
                "commit_title": { "type": "string", "description": "Custom merge commit title" }
            }),
            &["owner", "repo", "pull_number"],
        ),
        def(
            s,
            "list_commits",
            "List commits on a repository branch or path with author and date filters.",
            &["git", "commit", "history"],
            json!({
                "owner": { "type": "string", "description": "Repository owner" },
                "repo": { "type": "string", "description": "Repository name" },
                "sha": { "type": "string", "description": "Branch name or commit SHA" },
                "path": { "type": "string", "description": "Restrict commits to this file path" },
                "per_page": { "type": "integer", "description": "Page size" }
            }),
            &["owner", "repo"],
        ),
        def(
            s,
            "search_code",
            "Search source code across GitHub repositories using GitHub code search qualifiers.",
            &["git", "search", "code"],
            json!({
                "q": { "type": "string", "description": "GitHub code search query string" },
                "per_page": { "type": "integer", "description": "Number of matches to return" },
                "page": { "type": "integer", "description": "Pagination page number" }
            }),
            &["q"],
        ),
        def(
            s,
            "get_file_contents",
            "Retrieve raw file contents or directory listing at a specific git ref.",
            &["git", "file", "blob"],
            json!({
                "owner": { "type": "string", "description": "Repository owner" },
                "repo": { "type": "string", "description": "Repository name" },
                "path": { "type": "string", "description": "File path within repository" },
                "ref": { "type": "string", "description": "Git branch, tag, or commit SHA" }
            }),
            &["owner", "repo", "path"],
        ),
        def(
            s,
            "create_branch",
            "Create a new git branch pointing to a base commit SHA.",
            &["git", "branch"],
            json!({
                "owner": { "type": "string", "description": "Repository owner" },
                "repo": { "type": "string", "description": "Repository name" },
                "branch": { "type": "string", "description": "New branch name" },
                "from_sha": { "type": "string", "description": "Base commit SHA" }
            }),
            &["owner", "repo", "branch", "from_sha"],
        ),
        def(
            s,
            "list_workflows",
            "List GitHub Actions workflow definitions and recent run statuses.",
            &["ci", "actions", "workflow"],
            json!({
                "owner": { "type": "string", "description": "Repository owner" },
                "repo": { "type": "string", "description": "Repository name" },
                "per_page": { "type": "integer", "description": "Maximum workflows to return" }
            }),
            &["owner", "repo"],
        ),
        def(
            s,
            "trigger_workflow",
            "Dispatch a GitHub Actions workflow_dispatch event on a target ref.",
            &["ci", "actions", "deploy"],
            json!({
                "owner": { "type": "string", "description": "Repository owner" },
                "repo": { "type": "string", "description": "Repository name" },
                "workflow_id": { "type": "string", "description": "Workflow file name or ID" },
                "ref": { "type": "string", "description": "Git ref to run workflow against" },
                "inputs": { "type": "object", "description": "Workflow input parameters" }
            }),
            &["owner", "repo", "workflow_id", "ref"],
        ),
        def(
            s,
            "add_issue_comment",
            "Post a markdown comment on a GitHub issue or pull request.",
            &["git", "issue", "pr", "comment"],
            json!({
                "owner": { "type": "string", "description": "Repository owner" },
                "repo": { "type": "string", "description": "Repository name" },
                "issue_number": { "type": "integer", "description": "Issue or pull request number" },
                "body": { "type": "string", "description": "Markdown comment text" }
            }),
            &["owner", "repo", "issue_number", "body"],
        ),
    ]
}

fn postgres_tools() -> Vec<McpToolDefinition> {
    let s = "postgres";
    vec![
        def(
            s,
            "query",
            "Execute a read-only parameterized SQL SELECT query against PostgreSQL.",
            &["sql", "database", "select"],
            json!({
                "sql": { "type": "string", "description": "SQL query to execute" },
                "params": { "type": "array", "items": { "type": "string" }, "description": "Positional query parameters" },
                "timeout_ms": { "type": "integer", "description": "Statement timeout in milliseconds" }
            }),
            &["sql"],
        ),
        def(
            s,
            "explain_query",
            "Run EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) to inspect a SQL query execution plan.",
            &["sql", "performance", "plan", "slow"],
            json!({
                "sql": { "type": "string", "description": "SQL statement to analyze" },
                "analyze": { "type": "boolean", "description": "Execute statement to collect actual row timings" },
                "buffers": { "type": "boolean", "description": "Include shared buffer hit/read statistics" }
            }),
            &["sql"],
        ),
        def(
            s,
            "list_tables",
            "List tables and estimated row counts in a PostgreSQL schema.",
            &["sql", "schema", "database"],
            json!({
                "schema": { "type": "string", "description": "Schema name (defaults to public)" },
                "include_views": { "type": "boolean", "description": "Include SQL views in output" }
            }),
            &[],
        ),
        def(
            s,
            "describe_table",
            "Inspect column types, nullability, defaults, and constraints for a table.",
            &["sql", "schema", "columns"],
            json!({
                "schema": { "type": "string", "description": "Schema name" },
                "table": { "type": "string", "description": "Table name" }
            }),
            &["table"],
        ),
        def(
            s,
            "list_schemas",
            "List non-system schemas and owners in the active PostgreSQL database.",
            &["sql", "database"],
            json!({
                "include_system": { "type": "boolean", "description": "Include pg_catalog and information_schema" }
            }),
            &[],
        ),
        def(
            s,
            "list_indexes",
            "List B-tree, GIN, and GiST indexes, index definitions, and scan counts for a table.",
            &["sql", "index", "performance"],
            json!({
                "schema": { "type": "string", "description": "Schema name" },
                "table": { "type": "string", "description": "Target table name" }
            }),
            &["table"],
        ),
        def(
            s,
            "get_table_stats",
            "Retrieve pg_stat_user_tables dead tuples, sequential scans, and autovacuum timestamps.",
            &["sql", "stats", "vacuum"],
            json!({
                "schema": { "type": "string", "description": "Schema name" },
                "table": { "type": "string", "description": "Table name" }
            }),
            &["table"],
        ),
        def(
            s,
            "create_migration",
            "Generate a timestamped SQL migration file with up and down DDL statements.",
            &["sql", "ddl", "migration"],
            json!({
                "name": { "type": "string", "description": "Descriptive migration slug" },
                "up_sql": { "type": "string", "description": "Forward migration SQL" },
                "down_sql": { "type": "string", "description": "Rollback migration SQL" }
            }),
            &["name", "up_sql"],
        ),
        def(
            s,
            "list_active_queries",
            "Query pg_stat_activity for running backends, wait events, and durations.",
            &["sql", "locks", "monitoring"],
            json!({
                "min_duration_ms": { "type": "integer", "description": "Filter queries running longer than this threshold" },
                "include_idle": { "type": "boolean", "description": "Include idle connections" }
            }),
            &[],
        ),
        def(
            s,
            "cancel_query",
            "Send pg_cancel_backend to safely interrupt a long-running PostgreSQL query.",
            &["sql", "cancel", "pid"],
            json!({
                "pid": { "type": "integer", "description": "PostgreSQL backend process ID" }
            }),
            &["pid"],
        ),
        def(
            s,
            "vacuum_analyze",
            "Run VACUUM ANALYZE on a table to reclaim dead tuples and refresh planner statistics.",
            &["sql", "maintenance"],
            json!({
                "table": { "type": "string", "description": "Fully qualified table name" },
                "verbose": { "type": "boolean", "description": "Emit detailed vacuum report" }
            }),
            &["table"],
        ),
        def(
            s,
            "get_connection_pool_stats",
            "Inspect active, idle, and waiting connection counts across poolers.",
            &["sql", "pool", "health"],
            json!({
                "database": { "type": "string", "description": "Optional database name filter" }
            }),
            &[],
        ),
    ]
}

fn filesystem_tools() -> Vec<McpToolDefinition> {
    let s = "filesystem";
    vec![
        def(
            s,
            "read_file",
            "Read UTF-8 text contents of a workspace file with optional line range.",
            &["file", "read", "fs"],
            json!({
                "path": { "type": "string", "description": "Relative or workspace-scoped file path" },
                "start_line": { "type": "integer", "description": "1-based start line" },
                "end_line": { "type": "integer", "description": "1-based inclusive end line" }
            }),
            &["path"],
        ),
        def(
            s,
            "write_file",
            "Create or overwrite a workspace file with UTF-8 content.",
            &["file", "write", "fs"],
            json!({
                "path": { "type": "string", "description": "Destination file path" },
                "content": { "type": "string", "description": "Complete file contents" },
                "create_parents": { "type": "boolean", "description": "Automatically create parent directories" }
            }),
            &["path", "content"],
        ),
        def(
            s,
            "edit_file",
            "Apply an exact search-and-replace patch to an existing file.",
            &["file", "patch", "edit", "config"],
            json!({
                "path": { "type": "string", "description": "Target file path" },
                "old_text": { "type": "string", "description": "Exact existing text block to replace" },
                "new_text": { "type": "string", "description": "Replacement text block" }
            }),
            &["path", "old_text", "new_text"],
        ),
        def(
            s,
            "list_directory",
            "List files and subdirectories with sizes and modification timestamps.",
            &["dir", "ls", "fs"],
            json!({
                "path": { "type": "string", "description": "Directory path" },
                "max_depth": { "type": "integer", "description": "Maximum recursion depth" }
            }),
            &["path"],
        ),
        def(
            s,
            "search_files",
            "Find workspace files matching a glob pattern.",
            &["glob", "find", "fs"],
            json!({
                "pattern": { "type": "string", "description": "Glob pattern such as **/*.rs" },
                "root": { "type": "string", "description": "Root directory to search from" }
            }),
            &["pattern"],
        ),
        def(
            s,
            "grep_content",
            "Search file contents with regular expressions and surrounding context lines.",
            &["grep", "regex", "search"],
            json!({
                "pattern": { "type": "string", "description": "Regular expression pattern" },
                "path": { "type": "string", "description": "Directory or file scope" },
                "case_insensitive": { "type": "boolean", "description": "Ignore ASCII case" }
            }),
            &["pattern"],
        ),
        def(
            s,
            "file_info",
            "Return file metadata including byte size, permissions, and SHA-256 digest.",
            &["stat", "metadata", "fs"],
            json!({
                "path": { "type": "string", "description": "Target path" }
            }),
            &["path"],
        ),
        def(
            s,
            "move_file",
            "Move or rename a file or directory within the workspace.",
            &["mv", "rename", "fs"],
            json!({
                "source": { "type": "string", "description": "Source path" },
                "destination": { "type": "string", "description": "Destination path" }
            }),
            &["source", "destination"],
        ),
        def(
            s,
            "copy_file",
            "Copy a file to a new destination path.",
            &["cp", "copy", "fs"],
            json!({
                "source": { "type": "string", "description": "Source file path" },
                "destination": { "type": "string", "description": "Destination file path" }
            }),
            &["source", "destination"],
        ),
        def(
            s,
            "delete_file",
            "Remove a file from the workspace (subject to policy guardrails).",
            &["rm", "delete", "fs"],
            json!({
                "path": { "type": "string", "description": "File path to delete" }
            }),
            &["path"],
        ),
        def(
            s,
            "create_directory",
            "Create a new directory and any missing parent directories.",
            &["mkdir", "dir", "fs"],
            json!({
                "path": { "type": "string", "description": "Directory path to create" }
            }),
            &["path"],
        ),
        def(
            s,
            "watch_path",
            "Return recent filesystem change events under a workspace directory.",
            &["watch", "events", "fs"],
            json!({
                "path": { "type": "string", "description": "Path to watch" },
                "duration_ms": { "type": "integer", "description": "Observation window in milliseconds" }
            }),
            &["path"],
        ),
    ]
}

fn slack_tools() -> Vec<McpToolDefinition> {
    let s = "slack";
    vec![
        def(
            s,
            "post_message",
            "Post a formatted message or Block Kit alert to a Slack channel.",
            &["chat", "notify", "message"],
            json!({
                "channel": { "type": "string", "description": "Channel ID or #channel-name" },
                "text": { "type": "string", "description": "Message text in mrkdwn format" },
                "unfurl_links": { "type": "boolean", "description": "Expand link previews" }
            }),
            &["channel", "text"],
        ),
        def(
            s,
            "list_channels",
            "List public and private Slack channels accessible to the bot.",
            &["chat", "channels"],
            json!({
                "types": { "type": "string", "description": "Comma-separated channel types" },
                "limit": { "type": "integer", "description": "Maximum channels to return" }
            }),
            &[],
        ),
        def(
            s,
            "get_channel_history",
            "Fetch recent messages from a Slack channel.",
            &["chat", "history"],
            json!({
                "channel": { "type": "string", "description": "Channel ID" },
                "limit": { "type": "integer", "description": "Number of messages to fetch" },
                "oldest": { "type": "string", "description": "Oldest Slack timestamp inclusive" }
            }),
            &["channel"],
        ),
        def(
            s,
            "reply_thread",
            "Reply inside an existing Slack message thread.",
            &["chat", "thread", "reply"],
            json!({
                "channel": { "type": "string", "description": "Channel ID" },
                "thread_ts": { "type": "string", "description": "Parent message timestamp" },
                "text": { "type": "string", "description": "Reply body" }
            }),
            &["channel", "thread_ts", "text"],
        ),
        def(
            s,
            "add_reaction",
            "Add an emoji reaction to a Slack message.",
            &["chat", "emoji"],
            json!({
                "channel": { "type": "string", "description": "Channel ID" },
                "timestamp": { "type": "string", "description": "Target message timestamp" },
                "name": { "type": "string", "description": "Emoji name without colons" }
            }),
            &["channel", "timestamp", "name"],
        ),
        def(
            s,
            "search_messages",
            "Search Slack workspace messages matching keywords, sender, or channel.",
            &["chat", "search"],
            json!({
                "query": { "type": "string", "description": "Slack search query" },
                "count": { "type": "integer", "description": "Maximum results" }
            }),
            &["query"],
        ),
        def(
            s,
            "list_users",
            "List workspace members with display names and status.",
            &["chat", "users"],
            json!({
                "limit": { "type": "integer", "description": "Maximum users to return" }
            }),
            &[],
        ),
        def(
            s,
            "get_user_profile",
            "Fetch profile details for a specific Slack user ID.",
            &["chat", "users"],
            json!({
                "user_id": { "type": "string", "description": "Slack user ID" }
            }),
            &["user_id"],
        ),
        def(
            s,
            "upload_file",
            "Upload a text snippet or log attachment to a Slack channel.",
            &["chat", "upload", "file"],
            json!({
                "channel": { "type": "string", "description": "Destination channel ID" },
                "filename": { "type": "string", "description": "Attachment filename" },
                "content": { "type": "string", "description": "File text content" }
            }),
            &["channel", "filename", "content"],
        ),
        def(
            s,
            "set_channel_topic",
            "Update the topic banner of a Slack channel.",
            &["chat", "topic"],
            json!({
                "channel": { "type": "string", "description": "Channel ID" },
                "topic": { "type": "string", "description": "New channel topic" }
            }),
            &["channel", "topic"],
        ),
        def(
            s,
            "schedule_message",
            "Schedule a Slack message to be posted at a future Unix timestamp.",
            &["chat", "schedule"],
            json!({
                "channel": { "type": "string", "description": "Channel ID" },
                "text": { "type": "string", "description": "Message text" },
                "post_at": { "type": "integer", "description": "Unix epoch seconds" }
            }),
            &["channel", "text", "post_at"],
        ),
        def(
            s,
            "list_bookmarks",
            "List pinned bookmarks configured on a Slack channel.",
            &["chat", "bookmarks"],
            json!({
                "channel": { "type": "string", "description": "Channel ID" }
            }),
            &["channel"],
        ),
    ]
}

fn docker_tools() -> Vec<McpToolDefinition> {
    let s = "docker";
    vec![
        def(
            s,
            "list_containers",
            "List running or stopped Docker containers with ports and health status.",
            &["container", "ps"],
            json!({
                "all": { "type": "boolean", "description": "Include exited containers" },
                "label": { "type": "string", "description": "Filter by label key=value" }
            }),
            &[],
        ),
        def(
            s,
            "inspect_container",
            "Return low-level JSON configuration, mounts, and network settings for a container.",
            &["container", "inspect"],
            json!({
                "container_id": { "type": "string", "description": "Container ID or name" }
            }),
            &["container_id"],
        ),
        def(
            s,
            "container_logs",
            "Fetch stdout and stderr logs from a Docker container with tail and since filters.",
            &["container", "logs", "debug"],
            json!({
                "container_id": { "type": "string", "description": "Container ID or name" },
                "tail": { "type": "integer", "description": "Number of trailing log lines" },
                "since": { "type": "string", "description": "RFC3339 timestamp or relative duration" },
                "timestamps": { "type": "boolean", "description": "Prefix lines with timestamps" }
            }),
            &["container_id"],
        ),
        def(
            s,
            "start_container",
            "Start a stopped Docker container.",
            &["container", "start"],
            json!({
                "container_id": { "type": "string", "description": "Container ID or name" }
            }),
            &["container_id"],
        ),
        def(
            s,
            "stop_container",
            "Gracefully stop a running Docker container with a shutdown timeout.",
            &["container", "stop"],
            json!({
                "container_id": { "type": "string", "description": "Container ID or name" },
                "timeout_secs": { "type": "integer", "description": "Grace period before SIGKILL" }
            }),
            &["container_id"],
        ),
        def(
            s,
            "exec_command",
            "Execute a command inside a running Docker container.",
            &["container", "exec", "shell"],
            json!({
                "container_id": { "type": "string", "description": "Container ID or name" },
                "command": { "type": "string", "description": "Command string to run" },
                "workdir": { "type": "string", "description": "Working directory inside container" }
            }),
            &["container_id", "command"],
        ),
        def(
            s,
            "list_images",
            "List locally cached Docker images with tags and sizes.",
            &["image", "registry"],
            json!({
                "reference": { "type": "string", "description": "Optional repository:tag filter" }
            }),
            &[],
        ),
        def(
            s,
            "pull_image",
            "Pull a Docker image from a container registry.",
            &["image", "pull"],
            json!({
                "image": { "type": "string", "description": "Image reference (repo:tag)" },
                "platform": { "type": "string", "description": "Target OS/arch platform" }
            }),
            &["image"],
        ),
        def(
            s,
            "build_image",
            "Build a Docker image from a Dockerfile and build context.",
            &["image", "build"],
            json!({
                "context_dir": { "type": "string", "description": "Build context path" },
                "dockerfile": { "type": "string", "description": "Path to Dockerfile" },
                "tag": { "type": "string", "description": "Output image tag" }
            }),
            &["context_dir", "tag"],
        ),
        def(
            s,
            "list_volumes",
            "List Docker named volumes and mountpoints.",
            &["volume", "storage"],
            json!({
                "dangling": { "type": "boolean", "description": "Filter only unused volumes" }
            }),
            &[],
        ),
        def(
            s,
            "list_networks",
            "List Docker bridge and overlay networks.",
            &["network"],
            json!({
                "driver": { "type": "string", "description": "Filter by network driver" }
            }),
            &[],
        ),
        def(
            s,
            "compose_up",
            "Start services defined in a docker-compose.yml file.",
            &["compose", "stack"],
            json!({
                "file": { "type": "string", "description": "Path to compose YAML file" },
                "services": { "type": "array", "items": { "type": "string" }, "description": "Subset of services to start" },
                "detach": { "type": "boolean", "description": "Run containers in background" }
            }),
            &["file"],
        ),
    ]
}

fn linear_tools() -> Vec<McpToolDefinition> {
    let s = "linear";
    vec![
        def(
            s,
            "create_issue",
            "Create a Linear issue ticket with team, title, description, priority, and labels.",
            &["ticket", "bug", "issue", "pm"],
            json!({
                "team_id": { "type": "string", "description": "Linear team identifier" },
                "title": { "type": "string", "description": "Issue title" },
                "description": { "type": "string", "description": "Markdown issue body" },
                "priority": { "type": "integer", "description": "Priority 0 (none) through 4 (urgent)" },
                "label_ids": { "type": "array", "items": { "type": "string" }, "description": "Label UUIDs" }
            }),
            &["team_id", "title"],
        ),
        def(
            s,
            "update_issue",
            "Update fields such as state, priority, or title on an existing Linear issue.",
            &["ticket", "issue"],
            json!({
                "issue_id": { "type": "string", "description": "Issue UUID or key (e.g. ENG-123)" },
                "state_id": { "type": "string", "description": "Workflow state UUID" },
                "priority": { "type": "integer", "description": "Updated priority" }
            }),
            &["issue_id"],
        ),
        def(
            s,
            "get_issue",
            "Fetch full metadata, relations, and comments for a Linear issue.",
            &["ticket", "issue"],
            json!({
                "issue_id": { "type": "string", "description": "Issue UUID or key" }
            }),
            &["issue_id"],
        ),
        def(
            s,
            "search_issues",
            "Search Linear issues by text query, team, or workflow state.",
            &["ticket", "search"],
            json!({
                "query": { "type": "string", "description": "Full-text search string" },
                "team_key": { "type": "string", "description": "Optional team key filter" },
                "limit": { "type": "integer", "description": "Maximum results" }
            }),
            &["query"],
        ),
        def(
            s,
            "list_teams",
            "List Linear teams and their workflow states.",
            &["team", "pm"],
            json!({}),
            &[],
        ),
        def(
            s,
            "list_cycles",
            "List active and upcoming sprint cycles for a Linear team.",
            &["sprint", "cycle"],
            json!({
                "team_id": { "type": "string", "description": "Team UUID" }
            }),
            &["team_id"],
        ),
        def(
            s,
            "list_projects",
            "List Linear projects with target dates and completion progress.",
            &["project", "roadmap"],
            json!({
                "state": { "type": "string", "description": "Project state filter" }
            }),
            &[],
        ),
        def(
            s,
            "add_comment",
            "Add a markdown comment to a Linear issue.",
            &["ticket", "comment"],
            json!({
                "issue_id": { "type": "string", "description": "Issue UUID or key" },
                "body": { "type": "string", "description": "Comment body" }
            }),
            &["issue_id", "body"],
        ),
        def(
            s,
            "assign_issue",
            "Assign a Linear issue to a workspace member.",
            &["ticket", "assign"],
            json!({
                "issue_id": { "type": "string", "description": "Issue UUID or key" },
                "assignee_id": { "type": "string", "description": "User UUID" }
            }),
            &["issue_id", "assignee_id"],
        ),
        def(
            s,
            "set_issue_priority",
            "Change the urgency priority level of a Linear issue.",
            &["ticket", "priority"],
            json!({
                "issue_id": { "type": "string", "description": "Issue UUID or key" },
                "priority": { "type": "integer", "description": "Priority 0-4" }
            }),
            &["issue_id", "priority"],
        ),
        def(
            s,
            "list_labels",
            "List issue labels defined in Linear.",
            &["labels"],
            json!({
                "team_id": { "type": "string", "description": "Optional team UUID" }
            }),
            &[],
        ),
        def(
            s,
            "create_project_update",
            "Publish a status update on a Linear project.",
            &["project", "status"],
            json!({
                "project_id": { "type": "string", "description": "Project UUID" },
                "body": { "type": "string", "description": "Update markdown" },
                "health": { "type": "string", "enum": ["onTrack", "atRisk", "offTrack"], "description": "Project health indicator" }
            }),
            &["project_id", "body"],
        ),
    ]
}

fn playwright_tools() -> Vec<McpToolDefinition> {
    let s = "playwright";
    vec![
        def(
            s,
            "navigate",
            "Navigate the headless browser page to a target URL and wait for load state.",
            &["browser", "url", "e2e"],
            json!({
                "url": { "type": "string", "description": "Target HTTP/HTTPS URL" },
                "wait_until": { "type": "string", "enum": ["load", "domcontentloaded", "networkidle"], "description": "Navigation lifecycle event" }
            }),
            &["url"],
        ),
        def(
            s,
            "click",
            "Click a DOM element matching a CSS or ARIA selector.",
            &["browser", "dom", "click"],
            json!({
                "selector": { "type": "string", "description": "CSS or Playwright locator selector" },
                "timeout_ms": { "type": "integer", "description": "Action timeout" }
            }),
            &["selector"],
        ),
        def(
            s,
            "fill_input",
            "Clear and fill a form input or textarea element.",
            &["browser", "form", "input"],
            json!({
                "selector": { "type": "string", "description": "Input selector" },
                "value": { "type": "string", "description": "Text value to type" }
            }),
            &["selector", "value"],
        ),
        def(
            s,
            "screenshot",
            "Capture a PNG screenshot of the current viewport or full page.",
            &["browser", "visual"],
            json!({
                "path": { "type": "string", "description": "Output PNG path" },
                "full_page": { "type": "boolean", "description": "Capture entire scrollable page" }
            }),
            &["path"],
        ),
        def(
            s,
            "get_dom_snapshot",
            "Extract a compact accessibility and DOM tree snapshot of the active page.",
            &["browser", "a11y", "dom"],
            json!({
                "selector": { "type": "string", "description": "Optional root container selector" }
            }),
            &[],
        ),
        def(
            s,
            "wait_for_selector",
            "Wait until a selector becomes visible or hidden on the page.",
            &["browser", "wait"],
            json!({
                "selector": { "type": "string", "description": "Element selector" },
                "state": { "type": "string", "enum": ["visible", "hidden", "attached"], "description": "Expected element state" },
                "timeout_ms": { "type": "integer", "description": "Wait timeout in milliseconds" }
            }),
            &["selector"],
        ),
        def(
            s,
            "evaluate_js",
            "Evaluate a JavaScript expression in the browser page context.",
            &["browser", "javascript"],
            json!({
                "expression": { "type": "string", "description": "JavaScript expression to evaluate" }
            }),
            &["expression"],
        ),
        def(
            s,
            "list_console_logs",
            "Return browser console warnings, errors, and uncaught page exceptions.",
            &["browser", "console", "errors", "debug"],
            json!({
                "level": { "type": "string", "enum": ["all", "warning", "error"], "description": "Minimum severity filter" }
            }),
            &[],
        ),
        def(
            s,
            "list_network_requests",
            "List HTTP network requests, status codes, and timings captured by the browser.",
            &["browser", "http", "network"],
            json!({
                "failed_only": { "type": "boolean", "description": "Return only 4xx/5xx or aborted requests" }
            }),
            &[],
        ),
        def(
            s,
            "select_option",
            "Select an option in an HTML <select> dropdown.",
            &["browser", "form"],
            json!({
                "selector": { "type": "string", "description": "Select element selector" },
                "value": { "type": "string", "description": "Option value or label" }
            }),
            &["selector", "value"],
        ),
        def(
            s,
            "press_key",
            "Send a keyboard key press such as Enter, Escape, or Tab.",
            &["browser", "keyboard"],
            json!({
                "key": { "type": "string", "description": "Playwright key name" }
            }),
            &["key"],
        ),
        def(
            s,
            "close_page",
            "Close the active browser page and release resources.",
            &["browser", "cleanup"],
            json!({}),
            &[],
        ),
    ]
}

fn sentry_tools() -> Vec<McpToolDefinition> {
    let s = "sentry";
    vec![
        def(
            s,
            "list_issues",
            "List unresolved Sentry error issues for a project sorted by frequency or recency.",
            &["errors", "monitoring", "crash"],
            json!({
                "organization": { "type": "string", "description": "Sentry organization slug" },
                "project": { "type": "string", "description": "Project slug" },
                "query": { "type": "string", "description": "Sentry issue search query" },
                "limit": { "type": "integer", "description": "Maximum issues to return" }
            }),
            &["organization", "project"],
        ),
        def(
            s,
            "get_issue_details",
            "Fetch summary metadata, tags, affected users, and first/last seen for a Sentry issue.",
            &["errors", "issue"],
            json!({
                "issue_id": { "type": "string", "description": "Sentry issue ID" }
            }),
            &["issue_id"],
        ),
        def(
            s,
            "list_issue_events",
            "List recent error event occurrences attached to a Sentry issue.",
            &["errors", "events"],
            json!({
                "issue_id": { "type": "string", "description": "Sentry issue ID" },
                "limit": { "type": "integer", "description": "Maximum events" }
            }),
            &["issue_id"],
        ),
        def(
            s,
            "resolve_issue",
            "Mark a Sentry issue as resolved in the current or next release.",
            &["errors", "resolve"],
            json!({
                "issue_id": { "type": "string", "description": "Sentry issue ID" },
                "in_next_release": { "type": "boolean", "description": "Resolve in next release" }
            }),
            &["issue_id"],
        ),
        def(
            s,
            "ignore_issue",
            "Mute a Sentry issue for a specified duration or occurrence threshold.",
            &["errors", "mute"],
            json!({
                "issue_id": { "type": "string", "description": "Sentry issue ID" },
                "ignore_duration_mins": { "type": "integer", "description": "Minutes to ignore" }
            }),
            &["issue_id"],
        ),
        def(
            s,
            "list_projects",
            "List Sentry projects in an organization.",
            &["projects"],
            json!({
                "organization": { "type": "string", "description": "Organization slug" }
            }),
            &["organization"],
        ),
        def(
            s,
            "list_releases",
            "List recent application releases and crash-free session rates.",
            &["releases", "deploy"],
            json!({
                "organization": { "type": "string", "description": "Organization slug" },
                "project": { "type": "string", "description": "Project slug" }
            }),
            &["organization"],
        ),
        def(
            s,
            "get_release_commits",
            "List git commits associated with a Sentry release version.",
            &["releases", "commits"],
            json!({
                "organization": { "type": "string", "description": "Organization slug" },
                "version": { "type": "string", "description": "Release version identifier" }
            }),
            &["organization", "version"],
        ),
        def(
            s,
            "search_events",
            "Run a Discover query over Sentry error and transaction events.",
            &["discover", "search"],
            json!({
                "organization": { "type": "string", "description": "Organization slug" },
                "query": { "type": "string", "description": "Discover filter expression" },
                "stats_period": { "type": "string", "description": "Time window such as 24h or 7d" }
            }),
            &["organization", "query"],
        ),
        def(
            s,
            "get_stacktrace",
            "Retrieve symbolicated exception stacktrace frames and breadcrumbs for an issue.",
            &["errors", "stacktrace", "exception", "debug"],
            json!({
                "issue_id": { "type": "string", "description": "Sentry issue ID" },
                "event_id": { "type": "string", "description": "Optional specific event ID (defaults to latest)" }
            }),
            &["issue_id"],
        ),
        def(
            s,
            "list_alerts",
            "List triggered Sentry metric and issue alert rules.",
            &["alerts", "monitoring"],
            json!({
                "organization": { "type": "string", "description": "Organization slug" },
                "project": { "type": "string", "description": "Project slug" }
            }),
            &["organization"],
        ),
        def(
            s,
            "create_deploy",
            "Record a new environment deployment for a Sentry release.",
            &["deploy", "release"],
            json!({
                "organization": { "type": "string", "description": "Organization slug" },
                "version": { "type": "string", "description": "Release version" },
                "environment": { "type": "string", "description": "Target environment name" }
            }),
            &["organization", "version", "environment"],
        ),
    ]
}

fn notion_tools() -> Vec<McpToolDefinition> {
    let s = "notion";
    vec![
        def(
            s,
            "search_pages",
            "Search Notion workspace pages and runbooks by title or keyword.",
            &["docs", "wiki", "search", "incident"],
            json!({
                "query": { "type": "string", "description": "Search query text" },
                "filter_object": { "type": "string", "enum": ["page", "database"], "description": "Restrict to pages or databases" },
                "page_size": { "type": "integer", "description": "Maximum results" }
            }),
            &["query"],
        ),
        def(
            s,
            "get_page",
            "Retrieve metadata and properties of a Notion page by ID.",
            &["docs", "wiki"],
            json!({
                "page_id": { "type": "string", "description": "Notion page UUID" }
            }),
            &["page_id"],
        ),
        def(
            s,
            "create_page",
            "Create a new Notion page under a parent page or database.",
            &["docs", "create"],
            json!({
                "parent_id": { "type": "string", "description": "Parent page or database UUID" },
                "title": { "type": "string", "description": "Page title" },
                "markdown": { "type": "string", "description": "Initial page body markdown" }
            }),
            &["parent_id", "title"],
        ),
        def(
            s,
            "update_page",
            "Update page properties or archive status on a Notion page.",
            &["docs", "update"],
            json!({
                "page_id": { "type": "string", "description": "Notion page UUID" },
                "properties": { "type": "object", "description": "Notion property patch map" },
                "archived": { "type": "boolean", "description": "Archive flag" }
            }),
            &["page_id"],
        ),
        def(
            s,
            "append_blocks",
            "Append markdown or structured Notion blocks to the end of a page.",
            &["docs", "runbook", "append"],
            json!({
                "block_id": { "type": "string", "description": "Target page or container block UUID" },
                "children": { "type": "array", "items": { "type": "object" }, "description": "Block objects to append" }
            }),
            &["block_id", "children"],
        ),
        def(
            s,
            "query_database",
            "Query rows from a Notion database with filter and sort criteria.",
            &["docs", "database"],
            json!({
                "database_id": { "type": "string", "description": "Notion database UUID" },
                "filter": { "type": "object", "description": "Notion filter object" },
                "page_size": { "type": "integer", "description": "Maximum rows" }
            }),
            &["database_id"],
        ),
        def(
            s,
            "create_database_item",
            "Insert a new row into a Notion database.",
            &["docs", "database"],
            json!({
                "database_id": { "type": "string", "description": "Database UUID" },
                "properties": { "type": "object", "description": "Row property values" }
            }),
            &["database_id", "properties"],
        ),
        def(
            s,
            "update_database_item",
            "Patch properties of an existing Notion database item.",
            &["docs", "database"],
            json!({
                "page_id": { "type": "string", "description": "Item page UUID" },
                "properties": { "type": "object", "description": "Updated property map" }
            }),
            &["page_id", "properties"],
        ),
        def(
            s,
            "list_databases",
            "List Notion databases shared with the integration.",
            &["docs", "database"],
            json!({
                "page_size": { "type": "integer", "description": "Maximum databases" }
            }),
            &[],
        ),
        def(
            s,
            "get_block_children",
            "Read child content blocks of a Notion page or toggle block.",
            &["docs", "blocks"],
            json!({
                "block_id": { "type": "string", "description": "Parent block or page UUID" }
            }),
            &["block_id"],
        ),
        def(
            s,
            "add_comment",
            "Post a discussion comment on a Notion page.",
            &["docs", "comment"],
            json!({
                "page_id": { "type": "string", "description": "Page UUID" },
                "text": { "type": "string", "description": "Comment text" }
            }),
            &["page_id", "text"],
        ),
        def(
            s,
            "list_users",
            "List workspace users visible to the Notion integration.",
            &["users"],
            json!({}),
            &[],
        ),
    ]
}

fn stripe_tools() -> Vec<McpToolDefinition> {
    let s = "stripe";
    vec![
        def(
            s,
            "create_payment_intent",
            "Create a Stripe PaymentIntent for an amount in minor currency units.",
            &["payments", "billing", "checkout"],
            json!({
                "amount_minor": { "type": "integer", "description": "Amount in smallest currency unit (e.g. cents)" },
                "currency": { "type": "string", "description": "Three-letter ISO currency code" },
                "customer_id": { "type": "string", "description": "Optional Stripe customer ID" }
            }),
            &["amount_minor", "currency"],
        ),
        def(
            s,
            "get_payment_intent",
            "Retrieve status and payment method details of a Stripe PaymentIntent.",
            &["payments", "billing"],
            json!({
                "payment_intent_id": { "type": "string", "description": "PaymentIntent ID (pi_...)" }
            }),
            &["payment_intent_id"],
        ),
        def(
            s,
            "list_charges",
            "List recent Stripe charges filtered by customer or creation window.",
            &["payments", "charges"],
            json!({
                "customer_id": { "type": "string", "description": "Customer ID filter" },
                "limit": { "type": "integer", "description": "Maximum charges to return" }
            }),
            &[],
        ),
        def(
            s,
            "create_refund",
            "Issue a full or partial Stripe refund against a charge or PaymentIntent.",
            &["payments", "refund", "billing"],
            json!({
                "charge_id": { "type": "string", "description": "Charge ID (ch_...) or PaymentIntent ID" },
                "amount_minor": { "type": "integer", "description": "Optional partial refund amount in minor units" },
                "reason": { "type": "string", "enum": ["duplicate", "fraudulent", "requested_by_customer"], "description": "Refund reason" }
            }),
            &["charge_id"],
        ),
        def(
            s,
            "create_customer",
            "Create a new Stripe customer record.",
            &["payments", "customer"],
            json!({
                "email": { "type": "string", "description": "Customer email address" },
                "name": { "type": "string", "description": "Customer display name" }
            }),
            &["email"],
        ),
        def(
            s,
            "get_customer",
            "Retrieve a Stripe customer record and default payment method.",
            &["payments", "customer"],
            json!({
                "customer_id": { "type": "string", "description": "Stripe customer ID (cus_...)" }
            }),
            &["customer_id"],
        ),
        def(
            s,
            "list_subscriptions",
            "List active, trialing, or past_due Stripe subscriptions.",
            &["payments", "subscriptions"],
            json!({
                "customer_id": { "type": "string", "description": "Customer ID filter" },
                "status": { "type": "string", "enum": ["active", "past_due", "canceled", "all"], "description": "Subscription status filter" }
            }),
            &[],
        ),
        def(
            s,
            "cancel_subscription",
            "Cancel a Stripe subscription immediately or at period end.",
            &["payments", "subscriptions"],
            json!({
                "subscription_id": { "type": "string", "description": "Subscription ID (sub_...)" },
                "at_period_end": { "type": "boolean", "description": "Defer cancellation until billing period ends" }
            }),
            &["subscription_id"],
        ),
        def(
            s,
            "create_invoice",
            "Create a draft Stripe invoice for a customer.",
            &["payments", "invoice"],
            json!({
                "customer_id": { "type": "string", "description": "Customer ID" },
                "auto_advance": { "type": "boolean", "description": "Automatically finalize invoice" }
            }),
            &["customer_id"],
        ),
        def(
            s,
            "list_invoices",
            "List Stripe invoices filtered by customer or status.",
            &["payments", "invoice"],
            json!({
                "customer_id": { "type": "string", "description": "Customer ID" },
                "status": { "type": "string", "enum": ["draft", "open", "paid", "void"], "description": "Invoice status" }
            }),
            &[],
        ),
        def(
            s,
            "list_webhook_events",
            "List recent Stripe webhook event deliveries for debugging.",
            &["payments", "webhooks"],
            json!({
                "event_type": { "type": "string", "description": "Filter by event type such as invoice.paid" },
                "limit": { "type": "integer", "description": "Maximum events" }
            }),
            &[],
        ),
        def(
            s,
            "get_balance",
            "Retrieve available and pending Stripe account balances by currency.",
            &["payments", "balance"],
            json!({}),
            &[],
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_manifest_has_10_servers_and_120_tools() {
        let tools = bundled_manifests();
        assert_eq!(tools.len(), 120);
        let mut servers = std::collections::BTreeSet::new();
        for t in &tools {
            servers.insert(t.server_name.clone());
        }
        assert_eq!(servers.len(), 10);
    }

    #[test]
    fn hydration_benchmark_exceeds_65_pct_reduction_and_sub_5ms_latency() {
        let report = run_hydration_benchmark();
        assert_eq!(report.server_count, 10);
        assert_eq!(report.tool_count, 120);
        assert!(
            report.avg_reduction_pct >= 65.0,
            "expected >= 65% reduction, got {:.2}%",
            report.avg_reduction_pct
        );
        assert!(
            report.avg_routing_latency_us < 5_000,
            "expected sub-5ms routing latency, got {}us",
            report.avg_routing_latency_us
        );
        for s in &report.scenarios {
            assert!(
                s.all_targets_found,
                "scenario `{}` missed an expected target in top-5",
                s.scenario
            );
        }
        let md = report.to_markdown();
        assert!(md.contains("Baseline Schema Tokens"));
        assert!(md.contains("AgentWire Hydrated Tokens"));
    }
}
