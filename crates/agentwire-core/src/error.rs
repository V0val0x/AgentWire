//! Shared error types for `agentwire-core`.

use thiserror::Error;

/// Core domain errors shared across AgentWire crates.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Failed to serialize or deserialize a JSON-RPC or event payload.
    #[error("json serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Encountered an unsupported or malformed frame.
    #[error("invalid frame: {0}")]
    InvalidFrame(String),
}
