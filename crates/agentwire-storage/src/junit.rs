//! CI-ready JUnit XML exporter for recorded AgentWire sessions.

use agentwire_core::SessionId;

use crate::{FlightRecorder, JUnitExporter, SqliteFlightRecorder, StorageError};

/// Latency SLO thresholds evaluated during JUnit XML export.
#[derive(Debug, Clone, Copy)]
pub struct JUnitSloConfig {
    /// Maximum allowed LLM call latency in milliseconds (default: 30,000 ms).
    pub max_llm_latency_ms: u64,
    /// Maximum allowed MCP tool call latency in milliseconds (default: 5,000 ms).
    pub max_mcp_latency_ms: u64,
}

impl Default for JUnitSloConfig {
    fn default() -> Self {
        Self {
            max_llm_latency_ms: 30_000,
            max_mcp_latency_ms: 5_000,
        }
    }
}

struct JUnitCase {
    classname: &'static str,
    name: &'static str,
    time_secs: f64,
    failure: Option<(&'static str, String)>,
}

impl SqliteFlightRecorder {
    /// Renders a CI-ready JUnit XML report for `id` using custom latency SLO thresholds.
    pub fn export_junit_with_slo(
        &self,
        id: SessionId,
        slo: &JUnitSloConfig,
    ) -> Result<String, StorageError> {
        let session = self.get_session(id)?;
        let summary = self.session_summary(id)?;
        let decisions = self.list_policy_decisions(id)?;
        let llm_latencies = self.list_llm_latencies_ms(id)?;
        let mcp_latencies = self.list_mcp_latencies_ms(id)?;

        let mut cases = Vec::with_capacity(6);

        // 1. Zero policy violations (blocks or halts).
        let violations = summary.blocks_count + summary.halts_count;
        cases.push(JUnitCase {
            classname: "agentwire.policy",
            name: "zero_policy_violations",
            time_secs: 0.0,
            failure: (violations > 0).then(|| {
                (
                    "PolicyViolation",
                    format!(
                        "session recorded {} block(s) and {} halt(s)",
                        summary.blocks_count, summary.halts_count
                    ),
                )
            }),
        });

        // 2. Within configured USD budget cap.
        let budget_halted = decisions.iter().any(|d| {
            d.action == "halt_session"
                && (d.rule_id == "budget_cap" || d.rule_id == "budget_exceeded")
        });
        let budget_failure = match session.budget_cap_usd {
            Some(cap) if session.total_cost_usd > cap || budget_halted => Some((
                "BudgetExceeded",
                format!(
                    "session cost ${:.5} exceeded cap ${:.5}",
                    session.total_cost_usd, cap
                ),
            )),
            None if budget_halted => Some((
                "BudgetExceeded",
                format!(
                    "session halted due to budget cap (total cost ${:.5})",
                    session.total_cost_usd
                ),
            )),
            _ => None,
        };
        cases.push(JUnitCase {
            classname: "agentwire.budget",
            name: "within_budget",
            time_secs: 0.0,
            failure: budget_failure,
        });

        // 3. No infinite tool-call loops detected.
        let loop_halts = decisions
            .iter()
            .filter(|d| d.rule_id == "sha256_loop_breaker")
            .count();
        cases.push(JUnitCase {
            classname: "agentwire.policy",
            name: "no_infinite_loops",
            time_secs: 0.0,
            failure: (loop_halts > 0).then(|| {
                (
                    "LoopDetected",
                    format!("SHA-256 loop breaker triggered {loop_halts} time(s)"),
                )
            }),
        });

        // 4. Session completed cleanly.
        cases.push(JUnitCase {
            classname: "agentwire.lifecycle",
            name: "session_completed_cleanly",
            time_secs: 0.0,
            failure: (session.status != "completed").then(|| {
                (
                    "AbnormalSessionStatus",
                    format!(
                        "expected session status `completed`, got `{}`",
                        session.status
                    ),
                )
            }),
        });

        // 5. LLM latency SLO.
        let max_llm = llm_latencies.iter().copied().max().unwrap_or(0);
        let llm_breaches = llm_latencies
            .iter()
            .filter(|&&ms| ms > slo.max_llm_latency_ms)
            .count();
        cases.push(JUnitCase {
            classname: "agentwire.slo",
            name: "llm_latency_slo",
            time_secs: max_llm as f64 / 1000.0,
            failure: (llm_breaches > 0).then(|| {
                (
                    "LatencySloBreach",
                    format!(
                        "{llm_breaches} LLM call(s) exceeded {}ms SLO (max {}ms)",
                        slo.max_llm_latency_ms, max_llm
                    ),
                )
            }),
        });

        // 6. MCP tool latency SLO.
        let max_mcp = mcp_latencies.iter().copied().max().unwrap_or(0);
        let mcp_breaches = mcp_latencies
            .iter()
            .filter(|&&ms| ms > slo.max_mcp_latency_ms)
            .count();
        cases.push(JUnitCase {
            classname: "agentwire.slo",
            name: "mcp_latency_slo",
            time_secs: max_mcp as f64 / 1000.0,
            failure: (mcp_breaches > 0).then(|| {
                (
                    "LatencySloBreach",
                    format!(
                        "{mcp_breaches} MCP tool call(s) exceeded {}ms SLO (max {}ms)",
                        slo.max_mcp_latency_ms, max_mcp
                    ),
                )
            }),
        });

        let failures = cases.iter().filter(|c| c.failure.is_some()).count();
        let total_time: f64 = cases.iter().map(|c| c.time_secs).sum();
        let suite_name = format!("agentwire.session.{}", session.id);

        let mut xml = String::new();
        xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        xml.push_str(&format!(
            "<testsuites tests=\"{}\" failures=\"{}\" time=\"{:.3}\">\n",
            cases.len(),
            failures,
            total_time,
        ));
        xml.push_str(&format!(
            "  <testsuite name=\"{}\" tests=\"{}\" failures=\"{}\" time=\"{:.3}\">\n",
            xml_escape(&suite_name),
            cases.len(),
            failures,
            total_time,
        ));
        for case in &cases {
            if let Some((kind, msg)) = &case.failure {
                xml.push_str(&format!(
                    "    <testcase classname=\"{}\" name=\"{}\" time=\"{:.3}\">\n\
                     \x20\x20\x20\x20\x20\x20<failure type=\"{}\" message=\"{}\">{}</failure>\n\
                     \x20\x20\x20\x20</testcase>\n",
                    xml_escape(case.classname),
                    xml_escape(case.name),
                    case.time_secs,
                    xml_escape(kind),
                    xml_escape(msg),
                    xml_escape(msg),
                ));
            } else {
                xml.push_str(&format!(
                    "    <testcase classname=\"{}\" name=\"{}\" time=\"{:.3}\" />\n",
                    xml_escape(case.classname),
                    xml_escape(case.name),
                    case.time_secs,
                ));
            }
        }
        xml.push_str("  </testsuite>\n</testsuites>\n");
        Ok(xml)
    }
}

impl JUnitExporter for SqliteFlightRecorder {
    fn export_junit(&self, id: SessionId) -> Result<String, StorageError> {
        self.export_junit_with_slo(id, &JUnitSloConfig::default())
    }
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}
