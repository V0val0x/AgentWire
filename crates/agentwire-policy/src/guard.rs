//! Fail-closed tool and shell command guard blocking destructive patterns.

use agentwire_core::{PolicyAction, PolicyVerdict};
use regex::Regex;
use serde_json::Value;

use crate::{PolicyConfig, PolicyError, ToolGuard};

struct GuardRule {
    rule_id: &'static str,
    regex: Regex,
    reason: &'static str,
}

/// Default destructive command and secret-exfiltration tool guard.
pub struct DefaultToolGuard {
    enabled: bool,
    rules: Vec<GuardRule>,
}

impl DefaultToolGuard {
    /// Builds a guard from `config`.
    pub fn from_config(config: &PolicyConfig) -> Result<Self, PolicyError> {
        let rules = vec![
            GuardRule {
                rule_id: "destructive_rm_rf",
                regex: Regex::new(
                    r"\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive\s+--force|--force\s+--recursive)\b",
                )
                .map_err(|e| PolicyError::Config(e.to_string()))?,
                reason: "blocked destructive recursive forced removal (rm -rf)",
            },
            GuardRule {
                rule_id: "destructive_git_force_push",
                regex: Regex::new(r"\bgit\s+push\b[^\n]*(?:--force(?:-with-lease)?|\s-f\b)")
                    .map_err(|e| PolicyError::Config(e.to_string()))?,
                reason: "blocked destructive git force push",
            },
            GuardRule {
                rule_id: "secret_exfil_pipe",
                regex: Regex::new(
                    r"\b(?:curl|wget)\b[^\n]*(?:\.env|\$[A-Z_]{3,}|sk-|AKIA|ghp_|\|\s*(?:sh|bash))",
                )
                .map_err(|e| PolicyError::Config(e.to_string()))?,
                reason: "blocked suspicious curl/wget secret exfiltration or remote shell pipe",
            },
            GuardRule {
                rule_id: "sensitive_ssh_read",
                regex: Regex::new(r"(?:~/\.ssh|/\.ssh/|id_rsa\b|id_ed25519\b|/etc/shadow\b)")
                    .map_err(|e| PolicyError::Config(e.to_string()))?,
                reason: "blocked access to sensitive SSH keys or system shadow file",
            },
        ];

        Ok(Self {
            enabled: config.block_destructive_tools,
            rules,
        })
    }
}

impl ToolGuard for DefaultToolGuard {
    fn inspect_tool_call(
        &self,
        tool_name: &str,
        args: &Value,
    ) -> Result<PolicyVerdict, PolicyError> {
        if !self.enabled {
            return Ok(PolicyVerdict {
                stage: "pre_mcp".to_string(),
                rule_id: "guard_disabled".to_string(),
                action: PolicyAction::Allow,
                reason: "tool guard disabled by config".to_string(),
            });
        }

        let mut strings = Vec::new();
        strings.push(tool_name.to_string());
        collect_strings(args, &mut strings);
        let haystack = strings.join("\n");

        for rule in &self.rules {
            if rule.regex.is_match(&haystack) {
                return Ok(PolicyVerdict {
                    stage: "pre_mcp".to_string(),
                    rule_id: rule.rule_id.to_string(),
                    action: PolicyAction::Block,
                    reason: rule.reason.to_string(),
                });
            }
        }

        Ok(PolicyVerdict {
            stage: "pre_mcp".to_string(),
            rule_id: "default_allow".to_string(),
            action: PolicyAction::Allow,
            reason: "no destructive patterns matched".to_string(),
        })
    }
}

fn collect_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => out.push(s.clone()),
        Value::Array(items) => {
            for item in items {
                collect_strings(item, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                out.push(k.clone());
                collect_strings(v, out);
            }
        }
        _ => {}
    }
}
