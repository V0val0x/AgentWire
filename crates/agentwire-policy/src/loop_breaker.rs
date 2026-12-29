//! Deterministic SHA-256 loop breaker over canonicalized tool arguments.

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{LoopBreaker, LoopCheckResult, PolicyError};

struct LoopState {
    last_fingerprint: Option<String>,
    consecutive_count: usize,
}

/// Thread-safe sliding-window loop breaker halting on consecutive identical tool calls.
pub struct DefaultLoopBreaker {
    threshold: usize,
    state: Mutex<LoopState>,
}

impl DefaultLoopBreaker {
    /// Creates a new loop breaker halting when consecutive repeats reach `threshold`.
    pub fn new(threshold: usize) -> Self {
        Self {
            threshold: threshold.max(1),
            state: Mutex::new(LoopState {
                last_fingerprint: None,
                consecutive_count: 0,
            }),
        }
    }

    /// Computes a deterministic hex SHA-256 fingerprint for `(tool_name, canonical_args)`.
    pub fn fingerprint(tool_name: &str, args: &Value) -> Result<String, PolicyError> {
        let canonical = canonicalize_json(args);
        let serialized = serde_json::to_string(&canonical)
            .map_err(|err| PolicyError::Evaluation(err.to_string()))?;
        let mut hasher = Sha256::new();
        hasher.update(tool_name.as_bytes());
        hasher.update([0u8]);
        hasher.update(serialized.as_bytes());
        let digest = hasher.finalize();
        Ok(to_hex(&digest))
    }
}

impl LoopBreaker for DefaultLoopBreaker {
    fn check_and_record(
        &self,
        tool_name: &str,
        args: &Value,
    ) -> Result<LoopCheckResult, PolicyError> {
        let fp = Self::fingerprint(tool_name, args)?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PolicyError::Evaluation("loop breaker mutex poisoned".to_string()))?;

        if guard.last_fingerprint.as_deref() == Some(fp.as_str()) {
            guard.consecutive_count += 1;
        } else {
            guard.last_fingerprint = Some(fp.clone());
            guard.consecutive_count = 1;
        }

        if guard.consecutive_count >= self.threshold {
            Ok(LoopCheckResult::LoopDetected {
                fingerprint: fp,
                repeat_count: guard.consecutive_count,
            })
        } else {
            Ok(LoopCheckResult::Ok {
                fingerprint: fp,
                repeat_count: guard.consecutive_count,
            })
        }
    }
}

fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .iter()
                .map(|(k, v)| (k.clone(), canonicalize_json(v)))
                .collect();
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
