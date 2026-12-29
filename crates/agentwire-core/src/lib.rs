#![forbid(unsafe_code)]
//! Shared domain types, JSON-RPC / MCP frames, LLM provider models, and pricing.

pub mod error;
pub mod events;
pub mod mcp;
pub mod provider;

pub use error::CoreError;
pub use events::{EventId, FlightEvent, PolicyAction, PolicyVerdict, SessionId};
pub use mcp::{
    JsonRpcError, JsonRpcId, JsonRpcRequest, JsonRpcResponse, McpFrameDirection, McpToolDefinition,
};
pub use provider::{LlmProvider, ModelPricing, TokenUsage, estimate_cost_usd};
