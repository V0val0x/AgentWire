//! JSON-RPC 2.0 and Model Context Protocol (MCP) frame definitions.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// JSON-RPC 2.0 request/response identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonRpcId {
    /// Numeric identifier.
    Number(i64),
    /// String identifier.
    String(String),
}

/// JSON-RPC 2.0 request or notification frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    /// Protocol version string (expected `"2.0"`).
    pub jsonrpc: String,
    /// Optional request identifier (`None` for notifications).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<JsonRpcId>,
    /// Target RPC method name.
    pub method: String,
    /// Optional method parameters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcError {
    /// Numeric error code.
    pub code: i64,
    /// Human-readable error message.
    pub message: String,
    /// Optional structured error details.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// JSON-RPC 2.0 response frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    /// Protocol version string (expected `"2.0"`).
    pub jsonrpc: String,
    /// Request identifier echoed back to the caller.
    pub id: Option<JsonRpcId>,
    /// Result payload on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Error payload on failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

/// Direction of an intercepted MCP frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpFrameDirection {
    /// From the coding agent to the MCP server.
    ClientToServer,
    /// From the MCP server back to the coding agent.
    ServerToClient,
}

/// Definition of a single MCP tool exposed by a downstream server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpToolDefinition {
    /// Logical name of the downstream MCP server that owns this tool.
    pub server_name: String,
    /// Tool name within the downstream server.
    pub name: String,
    /// Human-readable description shown to models during hydration.
    pub description: String,
    /// JSON Schema describing tool input arguments.
    pub input_schema: Value,
    /// Optional search tags for lexical/BM25 routing.
    #[serde(default)]
    pub tags: Vec<String>,
}
