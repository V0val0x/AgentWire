//! Fail-closed egress scrubber for `.env` secrets, known API keys, and high-entropy literals.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use regex::Regex;

use crate::{EgressScrubber, PolicyConfig, PolicyError, RedactionMatch, RedactionResult};

struct CompiledRule {
    kind: &'static str,
    regex: Regex,
    replacement: &'static str,
}

/// Regex + `.env` + Shannon entropy egress scrubber.
pub struct DefaultEgressScrubber {
    env_secrets: Vec<String>,
    rules: Vec<CompiledRule>,
    entropy_threshold: f64,
    token_regex: Regex,
}

impl DefaultEgressScrubber {
    /// Builds a scrubber using `config`, automatically ingesting `dotenv_path` when present.
    pub fn from_config(config: &PolicyConfig) -> Result<Self, PolicyError> {
        let env_secrets = match &config.dotenv_path {
            Some(path) if path.exists() => load_dotenv_values(path, config.min_env_secret_len)?,
            _ => Vec::new(),
        };
        Self::with_env_secrets(env_secrets, config.entropy_threshold)
    }

    /// Builds a scrubber with explicit `.env` secret values and Shannon entropy threshold.
    pub fn with_env_secrets(
        mut env_secrets: Vec<String>,
        entropy_threshold: f64,
    ) -> Result<Self, PolicyError> {
        env_secrets.sort_by_key(|v| std::cmp::Reverse(v.len()));
        env_secrets.dedup();

        let rules = vec![
            CompiledRule {
                kind: "PRIVATE_KEY",
                regex: Regex::new(
                    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                )
                .map_err(|e| PolicyError::Config(e.to_string()))?,
                replacement: "[REDACTED:PRIVATE_KEY]",
            },
            CompiledRule {
                kind: "ANTHROPIC_KEY",
                regex: Regex::new(r"sk-ant-[A-Za-z0-9\-_]{20,}")
                    .map_err(|e| PolicyError::Config(e.to_string()))?,
                replacement: "[REDACTED:ANTHROPIC_KEY]",
            },
            CompiledRule {
                kind: "OPENAI_KEY",
                regex: Regex::new(r"sk-(?:proj-)?[A-Za-z0-9\-_]{20,}")
                    .map_err(|e| PolicyError::Config(e.to_string()))?,
                replacement: "[REDACTED:OPENAI_KEY]",
            },
            CompiledRule {
                kind: "AWS_KEY",
                regex: Regex::new(r"AKIA[0-9A-Z]{16}")
                    .map_err(|e| PolicyError::Config(e.to_string()))?,
                replacement: "[REDACTED:AWS_KEY]",
            },
            CompiledRule {
                kind: "GITHUB_TOKEN",
                regex: Regex::new(
                    r"(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})",
                )
                .map_err(|e| PolicyError::Config(e.to_string()))?,
                replacement: "[REDACTED:GITHUB_TOKEN]",
            },
            CompiledRule {
                kind: "BEARER_TOKEN",
                regex: Regex::new(r"(?i)Bearer\s+[A-Za-z0-9\-._~+/]{20,}=*")
                    .map_err(|e| PolicyError::Config(e.to_string()))?,
                replacement: "Bearer [REDACTED:BEARER_TOKEN]",
            },
        ];

        let token_regex = Regex::new(r#"[A-Za-z0-9\-._~+/=]{24,}"#)
            .map_err(|e| PolicyError::Config(e.to_string()))?;

        Ok(Self {
            env_secrets,
            rules,
            entropy_threshold,
            token_regex,
        })
    }
}

impl EgressScrubber for DefaultEgressScrubber {
    fn scrub(&self, input: &str) -> Result<RedactionResult, PolicyError> {
        let mut current = input.to_string();
        let mut matches = Vec::new();

        // 1. Exact `.env` values (longest first to avoid partial shadowing).
        for secret in &self.env_secrets {
            if secret.is_empty() {
                continue;
            }
            let occurrences = current.matches(secret.as_str()).count();
            if occurrences > 0 {
                current = current.replace(secret.as_str(), "[REDACTED:ENV]");
                for _ in 0..occurrences {
                    matches.push(RedactionMatch {
                        kind: "ENV".to_string(),
                        redacted_len: secret.len(),
                    });
                }
            }
        }

        // 2. Built-in provider and credential regexes.
        for rule in &self.rules {
            let mut local_matches = Vec::new();
            let replaced = rule
                .regex
                .replace_all(&current, |caps: &regex::Captures<'_>| {
                    if let Some(m) = caps.get(0) {
                        local_matches.push(RedactionMatch {
                            kind: rule.kind.to_string(),
                            redacted_len: m.as_str().len(),
                        });
                    }
                    rule.replacement
                });
            if !local_matches.is_empty() {
                current = replaced.into_owned();
                matches.extend(local_matches);
            }
        }

        // 3. Shannon entropy scan for high-entropy secret-like literals.
        let mut entropy_matches = Vec::new();
        let replaced = self
            .token_regex
            .replace_all(&current, |caps: &regex::Captures<'_>| {
                let candidate = caps.get(0).map_or("", |m| m.as_str());
                if should_redact_entropy(candidate, self.entropy_threshold) {
                    entropy_matches.push(RedactionMatch {
                        kind: "HIGH_ENTROPY".to_string(),
                        redacted_len: candidate.len(),
                    });
                    "[REDACTED:HIGH_ENTROPY]".to_string()
                } else {
                    candidate.to_string()
                }
            });
        if !entropy_matches.is_empty() {
            current = replaced.into_owned();
            matches.extend(entropy_matches);
        }

        Ok(RedactionResult {
            scrubbed: current,
            matches,
        })
    }
}

fn load_dotenv_values(path: &Path, min_len: usize) -> Result<Vec<String>, PolicyError> {
    let raw = fs::read_to_string(path)
        .map_err(|err| PolicyError::Config(format!("failed reading {}: {err}", path.display())))?;
    let mut values = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let trimmed = trimmed.strip_prefix("export ").unwrap_or(trimmed);
        let Some((_key, val)) = trimmed.split_once('=') else {
            continue;
        };
        let val = strip_matching_quotes(val.trim());
        if val.len() >= min_len {
            values.push(val.to_string());
        }
    }
    Ok(values)
}

fn strip_matching_quotes(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn should_redact_entropy(token: &str, threshold: f64) -> bool {
    if token.len() < 24 {
        return false;
    }
    if token.contains("REDACTED")
        || token.starts_with("http://")
        || token.starts_with("https://")
        || token.starts_with('/')
    {
        return false;
    }
    let has_digit = token.chars().any(|c| c.is_ascii_digit());
    let has_lower = token.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = token.chars().any(|c| c.is_ascii_uppercase());
    if !(has_digit && (has_lower || has_upper)) {
        return false;
    }
    shannon_entropy(token) >= threshold
}

/// Computes Shannon entropy in bits per character.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    let total = s.chars().count() as f64;
    for ch in s.chars() {
        *counts.entry(ch).or_insert(0) += 1;
    }
    counts
        .values()
        .map(|&count| {
            let p = count as f64 / total;
            -p * p.log2()
        })
        .sum()
}
