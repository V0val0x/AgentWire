//! Local Okapi BM25 + field-weighted lexical/tag ranker for MCP tool schemas.

use std::collections::{HashMap, HashSet};

use agentwire_core::McpToolDefinition;
use serde_json::Value;

use crate::ToolMatch;

const BM25_K1: f64 = 1.5;
const BM25_B: f64 = 0.75;

/// Deterministic ~4 chars/token estimate over compact JSON serialization.
pub fn estimate_tokens(value: &Value) -> u64 {
    let serialized = serde_json::to_string(value).unwrap_or_default();
    if serialized.is_empty() {
        return 0;
    }
    (serialized.len() as u64).div_ceil(4)
}

/// Estimates prompt tokens for a full MCP tool definition as sent in `tools/list`.
pub fn estimate_tool_tokens(tool: &McpToolDefinition) -> u64 {
    let schema_entry = serde_json::json!({
        "name": format!("{}::{}", tool.server_name, tool.name),
        "description": tool.description,
        "inputSchema": tool.input_schema,
    });
    estimate_tokens(&schema_entry)
}

/// Tokenizes text into normalized lowercase terms, splitting snake_case, kebab-case,
/// camelCase, and punctuation boundaries.
pub fn tokenize(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut prev_lower = false;

    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() && prev_lower && !current.is_empty() {
                tokens.push(current.to_ascii_lowercase());
                current.clear();
            }
            current.push(ch);
            prev_lower = ch.is_ascii_lowercase();
        } else {
            if !current.is_empty() {
                tokens.push(current.to_ascii_lowercase());
                current.clear();
            }
            prev_lower = false;
        }
    }
    if !current.is_empty() {
        tokens.push(current.to_ascii_lowercase());
    }
    tokens.into_iter().filter(|t| t.len() >= 2).collect()
}

/// Extracts searchable terms from a JSON Schema (property names, descriptions, enum values).
fn extract_schema_terms(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if !matches!(
                    k.as_str(),
                    "type" | "properties" | "required" | "items" | "additionalProperties"
                ) {
                    out.extend(tokenize(k));
                }
                if k == "description"
                    && let Some(desc) = v.as_str()
                {
                    out.extend(tokenize(desc));
                } else if k == "enum"
                    && let Some(arr) = v.as_array()
                {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            out.extend(tokenize(s));
                        }
                    }
                } else {
                    extract_schema_terms(v, out);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                extract_schema_terms(item, out);
            }
        }
        _ => {}
    }
}

#[derive(Debug, Clone)]
struct IndexedToolDoc {
    tool_id: String,
    summary: String,
    /// Weighted term frequencies for BM25 scoring.
    term_freq: HashMap<String, f64>,
    /// Total weighted document length.
    doc_len: f64,
    /// Raw server & tool name tokens for exact-match bonus.
    identity_terms: HashSet<String>,
}

/// In-memory BM25 + keyword/tag search index over downstream MCP tools.
#[derive(Debug, Clone, Default)]
pub struct Bm25ToolIndex {
    docs: Vec<IndexedToolDoc>,
    doc_freq: HashMap<String, usize>,
    avg_doc_len: f64,
}

impl Bm25ToolIndex {
    /// Builds a new BM25 index from the given MCP tool definitions.
    pub fn build(tools: &[McpToolDefinition]) -> Self {
        let mut docs = Vec::with_capacity(tools.len());
        let mut doc_freq: HashMap<String, usize> = HashMap::new();
        let mut total_len = 0.0;

        for tool in tools {
            let tool_id = format!("{}::{}", tool.server_name, tool.name);
            let mut tf: HashMap<String, f64> = HashMap::new();
            let mut identity_terms = HashSet::new();

            // Server name and tool name get highest weight (3.0x).
            for tok in tokenize(&tool.server_name)
                .into_iter()
                .chain(tokenize(&tool.name))
            {
                *tf.entry(tok.clone()).or_insert(0.0) += 3.0;
                identity_terms.insert(tok);
            }

            // Explicit tags get 2.5x weight.
            for tag in &tool.tags {
                for tok in tokenize(tag) {
                    *tf.entry(tok).or_insert(0.0) += 2.5;
                }
            }

            // Description gets 1.5x weight.
            for tok in tokenize(&tool.description) {
                *tf.entry(tok).or_insert(0.0) += 1.5;
            }

            // Input schema property names & descriptions get 1.0x weight.
            let mut schema_terms = Vec::new();
            extract_schema_terms(&tool.input_schema, &mut schema_terms);
            for tok in schema_terms {
                *tf.entry(tok).or_insert(0.0) += 1.0;
            }

            let doc_len: f64 = tf.values().sum();
            total_len += doc_len;

            for term in tf.keys() {
                *doc_freq.entry(term.clone()).or_insert(0) += 1;
            }

            let summary = if tool.description.chars().count() > 140 {
                let truncated: String = tool.description.chars().take(137).collect();
                format!("{truncated}...")
            } else {
                tool.description.clone()
            };

            docs.push(IndexedToolDoc {
                tool_id,
                summary,
                term_freq: tf,
                doc_len,
                identity_terms,
            });
        }

        let avg_doc_len = if docs.is_empty() {
            1.0
        } else {
            (total_len / docs.len() as f64).max(1.0)
        };

        Self {
            docs,
            doc_freq,
            avg_doc_len,
        }
    }

    /// Searches the index and returns up to `top_k` ranked `ToolMatch` entries.
    pub fn search(&self, query: &str, top_k: usize) -> Vec<ToolMatch> {
        if top_k == 0 || self.docs.is_empty() {
            return Vec::new();
        }
        let query_terms = tokenize(query);
        if query_terms.is_empty() {
            return Vec::new();
        }

        let n = self.docs.len() as f64;
        let mut scored: Vec<ToolMatch> = Vec::new();

        for doc in &self.docs {
            let mut score = 0.0;
            let mut matched_identity = 0usize;

            for term in &query_terms {
                let df = self.doc_freq.get(term).copied().unwrap_or(0) as f64;
                if df == 0.0 {
                    continue;
                }
                let Some(&tf) = doc.term_freq.get(term) else {
                    continue;
                };
                let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
                let denom =
                    tf + BM25_K1 * (1.0 - BM25_B + BM25_B * (doc.doc_len / self.avg_doc_len));
                score += idf * ((tf * (BM25_K1 + 1.0)) / denom);

                if doc.identity_terms.contains(term) {
                    matched_identity += 1;
                }
            }

            if score > 0.0 {
                // Small deterministic boost when query terms hit server/tool name directly.
                score += matched_identity as f64 * 0.35;
                scored.push(ToolMatch {
                    tool_id: doc.tool_id.clone(),
                    summary: doc.summary.clone(),
                    score,
                });
            }
        }

        scored.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.tool_id.cmp(&b.tool_id))
        });
        scored.truncate(top_k);
        scored
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tokenize_splits_camel_and_snake_case() {
        let toks = tokenize("createPullRequest_v2 github-issue");
        assert_eq!(
            toks,
            vec!["create", "pull", "request", "v2", "github", "issue"]
        );
    }

    #[test]
    fn bm25_ranks_exact_tool_first_and_handles_empty_query() {
        let tools = vec![
            McpToolDefinition {
                server_name: "github".to_string(),
                name: "create_pull_request".to_string(),
                description: "Open a new pull request on GitHub".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": { "title": { "type": "string" }, "head": { "type": "string" } }
                }),
                tags: vec!["git".to_string(), "pr".to_string()],
            },
            McpToolDefinition {
                server_name: "postgres".to_string(),
                name: "query".to_string(),
                description: "Execute a read-only SQL query".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": { "sql": { "type": "string" } }
                }),
                tags: vec!["sql".to_string(), "database".to_string()],
            },
        ];
        let index = Bm25ToolIndex::build(&tools);
        assert!(index.search("   ", 5).is_empty());
        assert!(index.search("github", 0).is_empty());

        let hits = index.search("open github pull request", 3);
        assert_eq!(hits[0].tool_id, "github::create_pull_request");

        let sql_hits = index.search("run sql database query", 3);
        assert_eq!(sql_hits[0].tool_id, "postgres::query");
    }

    #[test]
    fn build_handles_long_multibyte_utf8_description_without_panicking() {
        // Place multi-byte UTF-8 em-dashes across byte index 137.
        let desc = format!("{}—{}", "a".repeat(136), "я".repeat(20));
        assert!(desc.len() > 140);
        assert!(!desc.is_char_boundary(137));

        let tools = vec![McpToolDefinition {
            server_name: "docs".to_string(),
            name: "search_unicode".to_string(),
            description: desc,
            input_schema: json!({ "type": "object", "properties": {} }),
            tags: vec!["unicode".to_string()],
        }];
        let index = Bm25ToolIndex::build(&tools);
        let hits = index.search("unicode", 1);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].summary.ends_with("..."));
        assert_eq!(hits[0].summary.chars().count(), 140);
    }
}
