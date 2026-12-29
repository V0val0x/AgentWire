//! Configuration loaders for downstream MCP servers (`agentwire.toml` and Claude/Cursor `mcp.json`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::{DownstreamServerConfig, HydrateError};

/// Claude Desktop / Cursor `mcp.json` schema.
#[derive(Debug, Deserialize)]
struct McpJsonFile {
    #[serde(rename = "mcpServers", default)]
    mcp_servers: BTreeMap<String, McpJsonEntry>,
}

#[derive(Debug, Deserialize)]
struct McpJsonEntry {
    command: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
}

/// Optional `agentwire.toml` sections declaring downstream MCP servers.
#[derive(Debug, Default, Deserialize)]
struct AgentWireTomlMcp {
    #[serde(default)]
    mcp_servers: Vec<DownstreamServerConfig>,
    #[serde(default)]
    mcp: Option<AgentWireTomlMcpNested>,
}

#[derive(Debug, Default, Deserialize)]
struct AgentWireTomlMcpNested {
    #[serde(default)]
    servers: Vec<DownstreamServerConfig>,
}

/// Parses Claude/Cursor `mcp.json` content into downstream server definitions.
pub fn parse_mcp_json(raw: &str) -> Result<Vec<DownstreamServerConfig>, HydrateError> {
    let parsed: McpJsonFile = serde_json::from_str(raw)
        .map_err(|err| HydrateError::Downstream(format!("invalid mcp.json: {err}")))?;
    let mut servers = Vec::with_capacity(parsed.mcp_servers.len());
    for (name, entry) in parsed.mcp_servers {
        if entry.command.trim().is_empty() {
            return Err(HydrateError::Downstream(format!(
                "mcp.json server `{name}` has empty command"
            )));
        }
        servers.push(DownstreamServerConfig {
            name,
            command: entry.command,
            args: entry.args,
            env: entry.env,
            rpc_timeout_ms: None,
        });
    }
    Ok(servers)
}

/// Parses `agentwire.toml` (`[[mcp_servers]]` or `[[mcp.servers]]`) into downstream server definitions.
pub fn parse_agentwire_toml(raw: &str) -> Result<Vec<DownstreamServerConfig>, HydrateError> {
    let parsed: AgentWireTomlMcp = toml::from_str(raw)
        .map_err(|err| HydrateError::Downstream(format!("invalid agentwire.toml: {err}")))?;
    let mut out = parsed.mcp_servers;
    if let Some(nested) = parsed.mcp {
        out.extend(nested.servers);
    }
    for srv in &out {
        if srv.name.trim().is_empty() || srv.command.trim().is_empty() {
            return Err(HydrateError::Downstream(
                "downstream server entry must specify non-empty `name` and `command`".to_string(),
            ));
        }
    }
    Ok(out)
}

/// Loads downstream MCP server definitions from a `.toml` or `.json` file.
///
/// When `path` is `None`, probes `./agentwire.toml` and `./mcp.json` in order.
pub fn load_downstream_configs(
    path: Option<&Path>,
) -> Result<Vec<DownstreamServerConfig>, HydrateError> {
    let target = match path {
        Some(explicit) => {
            if !explicit.exists() {
                return Err(HydrateError::Downstream(format!(
                    "mcp config file not found: {}",
                    explicit.display()
                )));
            }
            explicit.to_path_buf()
        }
        None => {
            let toml_path = Path::new("agentwire.toml");
            let json_path = Path::new("mcp.json");
            if toml_path.exists() {
                toml_path.to_path_buf()
            } else if json_path.exists() {
                json_path.to_path_buf()
            } else {
                return Ok(Vec::new());
            }
        }
    };

    let raw = fs::read_to_string(&target)
        .map_err(|err| HydrateError::Downstream(format!("{}: {err}", target.display())))?;
    let is_json = target
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));

    if is_json {
        parse_mcp_json(&raw)
    } else {
        parse_agentwire_toml(&raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_claude_cursor_mcp_json() {
        let raw = r#"{
            "mcpServers": {
                "github": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-github"],
                    "env": { "GITHUB_TOKEN": "redacted" }
                },
                "postgres": {
                    "command": "uvx",
                    "args": ["mcp-server-postgres"]
                }
            }
        }"#;
        let servers = parse_mcp_json(raw).expect("parse mcp.json");
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].name, "github");
        assert_eq!(servers[0].command, "npx");
        assert_eq!(servers[1].name, "postgres");
    }

    #[test]
    fn parses_agentwire_toml_with_policy_fields() {
        let raw = r#"
budget_cap_usd = 5.0
loop_threshold = 3

[[mcp_servers]]
name = "filesystem"
command = "mcp-fs"
args = ["--root", "."]

[[mcp.servers]]
name = "docker"
command = "mcp-docker"
"#;
        let servers = parse_agentwire_toml(raw).expect("parse agentwire.toml");
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].name, "filesystem");
        assert_eq!(servers[1].name, "docker");
    }
}
