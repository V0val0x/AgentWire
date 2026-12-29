//! LLM provider identifiers, token usage accounting, and cost estimation.

use serde::{Deserialize, Serialize};

/// Supported upstream LLM API providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmProvider {
    /// Anthropic Messages API (`ANTHROPIC_BASE_URL`).
    Anthropic,
    /// OpenAI Chat Completions / Responses API (`OPENAI_BASE_URL`).
    OpenAi,
    /// Google Gemini API (`GEMINI_API_BASE` / `GEMINI_BASE_URL`).
    Gemini,
}

impl LlmProvider {
    /// Returns the OpenTelemetry `gen_ai.system` value for this provider.
    pub const fn otel_system(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::OpenAi => "openai",
            Self::Gemini => "gcp.gemini",
        }
    }
}

/// Token consumption reported by an LLM response.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    /// Uncached input prompt tokens.
    pub input_tokens: u64,
    /// Generated output completion tokens.
    pub output_tokens: u64,
    /// Cached input prompt tokens (if reported by the provider).
    pub cached_tokens: u64,
}

/// Per-million-token pricing in USD.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ModelPricing {
    /// Cost in USD per 1,000,000 uncached input tokens.
    pub input_per_million_usd: f64,
    /// Cost in USD per 1,000,000 output tokens.
    pub output_per_million_usd: f64,
    /// Cost in USD per 1,000,000 cached input tokens.
    pub cached_per_million_usd: f64,
}

impl ModelPricing {
    /// Looks up conservative default pricing for a provider and model identifier.
    pub fn lookup(provider: LlmProvider, model: &str) -> Self {
        let lower = model.to_ascii_lowercase();
        match provider {
            LlmProvider::Anthropic => {
                if lower.contains("haiku") {
                    Self {
                        input_per_million_usd: 0.80,
                        output_per_million_usd: 4.00,
                        cached_per_million_usd: 0.08,
                    }
                } else if lower.contains("opus") {
                    Self {
                        input_per_million_usd: 15.00,
                        output_per_million_usd: 75.00,
                        cached_per_million_usd: 1.50,
                    }
                } else {
                    Self {
                        input_per_million_usd: 3.00,
                        output_per_million_usd: 15.00,
                        cached_per_million_usd: 0.30,
                    }
                }
            }
            LlmProvider::OpenAi => {
                if lower.contains("mini") {
                    Self {
                        input_per_million_usd: 0.15,
                        output_per_million_usd: 0.60,
                        cached_per_million_usd: 0.075,
                    }
                } else {
                    Self {
                        input_per_million_usd: 2.50,
                        output_per_million_usd: 10.00,
                        cached_per_million_usd: 1.25,
                    }
                }
            }
            LlmProvider::Gemini => {
                if lower.contains("flash") {
                    Self {
                        input_per_million_usd: 0.10,
                        output_per_million_usd: 0.40,
                        cached_per_million_usd: 0.025,
                    }
                } else {
                    Self {
                        input_per_million_usd: 1.25,
                        output_per_million_usd: 5.00,
                        cached_per_million_usd: 0.31,
                    }
                }
            }
        }
    }
}

/// Estimates USD cost for a single LLM call using conservative default pricing.
pub fn estimate_cost_usd(provider: LlmProvider, model: &str, usage: &TokenUsage) -> f64 {
    let pricing = ModelPricing::lookup(provider, model);
    let input = (usage.input_tokens as f64 / 1_000_000.0) * pricing.input_per_million_usd;
    let output = (usage.output_tokens as f64 / 1_000_000.0) * pricing.output_per_million_usd;
    let cached = (usage.cached_tokens as f64 / 1_000_000.0) * pricing.cached_per_million_usd;
    input + output + cached
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimate_cost_handles_anthropic_sonnet() {
        let usage = TokenUsage {
            input_tokens: 1_000_000,
            output_tokens: 100_000,
            cached_tokens: 500_000,
        };
        let cost = estimate_cost_usd(LlmProvider::Anthropic, "claude-3-7-sonnet", &usage);
        assert!((cost - 4.65).abs() < 1e-9, "unexpected cost: {cost}");
    }
}
