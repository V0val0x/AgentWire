#![forbid(unsafe_code)]
//! Native zero-PII OpenTelemetry OTLP/HTTP exporter (`gen_ai.*` semantic conventions).

pub mod otlp;

use std::collections::BTreeMap;

pub use otlp::{
    OtelSpan, OtelSpanEvent, OtelValue, OtlpHttpExporter, build_otlp_trace_payload, new_span_id,
    new_trace_id, now_unix_nano,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned by the OTLP/HTTP exporter.
#[derive(Debug, Error)]
pub enum OtelError {
    /// Endpoint URL or header configuration is invalid.
    #[error("invalid otlp configuration: {0}")]
    Config(String),

    /// Network or serialization failure while exporting spans.
    #[error("otlp export failed: {0}")]
    Export(String),
}

/// Configuration for zero-PII OTLP/HTTP export.
#[derive(Debug, Clone, Default)]
pub struct OtlpConfig {
    /// Target OTLP/HTTP endpoint (e.g., Dynatrace, Jaeger, or Grafana Tempo).
    pub endpoint: Option<String>,
    /// Optional HTTP headers (`Authorization=Api-Token ...`).
    pub headers: BTreeMap<String, String>,
}

impl OtlpConfig {
    /// Parses CLI `--otlp-endpoint` and repeatable `--otlp-header "KEY=VALUE"` arguments.
    pub fn from_cli(endpoint: Option<String>, raw_headers: &[String]) -> Result<Self, OtelError> {
        let mut headers = BTreeMap::new();
        for raw in raw_headers {
            let Some((key, val)) = raw.split_once('=') else {
                return Err(OtelError::Config(format!(
                    "expected `KEY=VALUE` for --otlp-header, got `{raw}`"
                )));
            };
            let key = key.trim();
            if key.is_empty() {
                return Err(OtelError::Config(
                    "empty header key in --otlp-header".to_string(),
                ));
            }
            headers.insert(key.to_string(), val.trim().to_string());
        }
        Ok(Self { endpoint, headers })
    }
}

/// Strictly zero-PII OpenTelemetry `gen_ai.*` span attributes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GenAiSpanAttributes {
    /// `gen_ai.system` (`anthropic`, `openai`, `gcp.gemini`).
    pub system: String,
    /// `gen_ai.request.model`.
    pub request_model: String,
    /// `gen_ai.usage.input_tokens`.
    pub input_tokens: u64,
    /// `gen_ai.usage.output_tokens`.
    pub output_tokens: u64,
    /// Estimated cost in USD (custom `agentwire.cost_usd`).
    pub cost_usd: f64,
    /// Count of scrubbed secret matches (never the secret values).
    pub redaction_count: u64,
}

/// Exports zero-PII `Agent -> LLM -> MCP -> Subprocess` spans over OTLP/HTTP.
pub trait TelemetryExporter: Send + Sync {
    /// Emits a single zero-PII `gen_ai.*` span record.
    fn export_gen_ai_span(&self, span: &GenAiSpanAttributes) -> Result<(), OtelError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn otlp_config_rejects_malformed_header() {
        let err = OtlpConfig::from_cli(
            Some("https://example.live.dynatrace.com/api/v2/otlp/v1/traces".to_string()),
            &["InvalidHeaderWithoutEquals".to_string()],
        )
        .unwrap_err();
        assert!(matches!(err, OtelError::Config(_)));
    }
}
