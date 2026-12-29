//! Declarative `agentwire.toml` policy configuration.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::PolicyError;

/// Declarative configuration loaded from `agentwire.toml` (with sane defaults).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    /// Optional hard USD cap for the session.
    pub budget_cap_usd: Option<f64>,
    /// Maximum consecutive identical tool calls before halting the session.
    pub loop_threshold: usize,
    /// Minimum `.env` value length eligible for automatic egress redaction.
    pub min_env_secret_len: usize,
    /// Shannon entropy threshold (bits/char) for high-entropy secret detection.
    pub entropy_threshold: f64,
    /// Optional path to a `.env` file to ingest for redaction.
    pub dotenv_path: Option<PathBuf>,
    /// Whether to block destructive shell/tool invocations automatically.
    pub block_destructive_tools: bool,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            budget_cap_usd: None,
            loop_threshold: 3,
            min_env_secret_len: 8,
            entropy_threshold: 4.5,
            dotenv_path: Some(PathBuf::from(".env")),
            block_destructive_tools: true,
        }
    }
}

impl PolicyConfig {
    /// Loads TOML config from `path` (or `./agentwire.toml` when present), else defaults.
    ///
    /// Invalid TOML or an explicitly requested missing file returns `Err` (fail-closed).
    pub fn load_or_default(path: Option<&Path>) -> Result<Self, PolicyError> {
        let target = match path {
            Some(explicit) => {
                if !explicit.exists() {
                    return Err(PolicyError::Config(format!(
                        "policy file not found: {}",
                        explicit.display()
                    )));
                }
                explicit.to_path_buf()
            }
            None => {
                let default_path = PathBuf::from("agentwire.toml");
                if !default_path.exists() {
                    return Ok(Self::default());
                }
                default_path
            }
        };

        let raw = fs::read_to_string(&target)
            .map_err(|err| PolicyError::Config(format!("{}: {err}", target.display())))?;
        toml::from_str(&raw)
            .map_err(|err| PolicyError::Config(format!("{}: {err}", target.display())))
    }
}
