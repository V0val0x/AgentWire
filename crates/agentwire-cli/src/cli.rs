//! Command-line interface definitions for the `agentwire` binary.

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

/// Single-binary local firewall, MCP token optimizer, flight recorder, and OTel proxy.
#[derive(Debug, Parser)]
#[command(name = "agentwire", version, about)]
pub struct Cli {
    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Supported `agentwire` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Wrap a coding agent command with loopback LLM interception and process-group isolation.
    Wrap {
        /// Hard session budget cap in USD (fails closed with HTTP 429 on overrun).
        #[arg(long)]
        budget: Option<f64>,
        /// Disable the live `ratatui` flight recorder.
        #[arg(long)]
        no_tui: bool,
        /// Path to `agentwire.toml` policy configuration.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Optional OTLP/HTTP endpoint for zero-PII `gen_ai.*` telemetry export.
        #[arg(long)]
        otlp_endpoint: Option<String>,
        /// Optional OTLP HTTP header (`KEY=VALUE`).
        #[arg(long = "otlp-header")]
        otlp_headers: Vec<String>,
        /// Agent executable and arguments (after `--`).
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Run a transparent or hydrating MCP `stdio` JSON-RPC 2.0 proxy.
    McpProxy {
        /// Enable virtual 3-tool Lazy MCP Tool Hydration mode.
        #[arg(long)]
        hydrate: bool,
        /// Optional path to `agentwire.toml` or Claude/Cursor `mcp.json` for `--hydrate`.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Optional downstream MCP command (after `--`) for transparent passthrough mode.
        #[arg(last = true)]
        cmd: Vec<String>,
    },
    /// Deterministically replay a recorded session from SQLite storage.
    Replay {
        /// Recorded session UUID.
        session_id: String,
        /// First sequence step to replay.
        #[arg(long, default_value_t = 0)]
        from_step: u64,
        /// Replay recorded steps without issuing live LLM API calls.
        #[arg(long)]
        mock_llm: bool,
    },
    /// Export session assertions or flight data.
    Export {
        /// Recorded session UUID.
        session_id: String,
        /// Output format.
        #[arg(long, value_enum, default_value_t = ExportFormat::Junit)]
        format: ExportFormat,
        /// Output file path.
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Run offline benchmarks.
    Bench {
        /// Benchmark Lazy MCP Tool Hydration across bundled server manifests.
        #[arg(long)]
        hydration: bool,
    },
    /// Audit an MCP configuration (`mcp.json` or tool manifest) for token bloat and security risks.
    Audit {
        /// Path to `mcp.json`, `~/.claude.json`, or a tool-manifest JSON array.
        config: Option<PathBuf>,
        /// Emit machine-readable JSON instead of a Markdown table.
        #[arg(long)]
        json: bool,
    },
    /// Print local environment and build diagnostics.
    Doctor,
}

/// Supported export formats for `agentwire export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExportFormat {
    /// CI-ready JUnit XML report.
    Junit,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_subcommands() {
        let wrap = Cli::try_parse_from([
            "agentwire",
            "wrap",
            "--budget",
            "2.00",
            "--no-tui",
            "--",
            "claude",
        ])
        .expect("parse wrap");
        assert!(matches!(wrap.command, Command::Wrap { .. }));

        let mcp =
            Cli::try_parse_from(["agentwire", "mcp-proxy", "--hydrate"]).expect("parse mcp-proxy");
        assert!(matches!(
            mcp.command,
            Command::McpProxy { hydrate: true, .. }
        ));

        let replay = Cli::try_parse_from([
            "agentwire",
            "replay",
            "00000000-0000-0000-0000-000000000001",
            "--from-step",
            "2",
            "--mock-llm",
        ])
        .expect("parse replay");
        assert!(matches!(
            replay.command,
            Command::Replay {
                from_step: 2,
                mock_llm: true,
                ..
            }
        ));

        let export = Cli::try_parse_from([
            "agentwire",
            "export",
            "00000000-0000-0000-0000-000000000001",
            "--format",
            "junit",
            "-o",
            "report.xml",
        ])
        .expect("parse export");
        assert!(matches!(export.command, Command::Export { .. }));

        let bench =
            Cli::try_parse_from(["agentwire", "bench", "--hydration"]).expect("parse bench");
        assert!(matches!(bench.command, Command::Bench { hydration: true }));

        let doctor = Cli::try_parse_from(["agentwire", "doctor"]).expect("parse doctor");
        assert!(matches!(doctor.command, Command::Doctor));
    }
}
