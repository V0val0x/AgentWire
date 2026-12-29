//! Deterministic offline Time-Travel Replay for recorded AgentWire sessions.

use agentwire_core::SessionId;

use crate::{FlightRecorder, ReplayEngine, SqliteFlightRecorder, StorageError};

/// Classification of a single replayed step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayStepKind {
    /// Recorded LLM call replayed deterministically without spending API credits.
    MockedLlmCall,
    /// Recorded LLM call skipped because `--mock-llm` was not enabled.
    SkippedLiveLlmCall,
    /// Recorded MCP tool invocation frame.
    McpToolCall,
    /// Recorded policy decision (`redact`, `block`, `halt_session`).
    PolicyEvent,
    /// Any other recorded flight event.
    GenericEvent,
}

/// Single step in a deterministic session replay.
#[derive(Debug, Clone, PartialEq)]
pub struct ReplayStep {
    /// Original sequence number within the session.
    pub seq: u64,
    /// Step classification.
    pub kind: ReplayStepKind,
    /// Human-readable single-line summary.
    pub summary: String,
    /// Recorded USD cost saved when mocked.
    pub saved_cost_usd: f64,
}

/// Complete report emitted by `SqliteFlightRecorder::replay_session`.
#[derive(Debug, Clone, PartialEq)]
pub struct ReplayReport {
    /// Replayed session identifier.
    pub session_id: SessionId,
    /// Original wrapped command string.
    pub command: String,
    /// Starting sequence number (`--from-step`).
    pub from_step: u64,
    /// Whether `--mock-llm` was enabled.
    pub mock_llm: bool,
    /// Ordered replayed steps.
    pub steps: Vec<ReplayStep>,
    /// Number of LLM calls deterministically mocked.
    pub mocked_llm_calls: u64,
    /// Number of MCP tool steps replayed.
    pub mcp_steps: u64,
    /// Number of policy events replayed.
    pub policy_events: u64,
    /// Total estimated API USD cost avoided via `--mock-llm`.
    pub estimated_api_cost_saved_usd: f64,
}

impl ReplayReport {
    /// Renders a concise, deterministic CLI timeline of the replayed session.
    pub fn format_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "AgentWire Time-Travel Replay\n\
             session: {}\n\
             command: {}\n\
             from_step: {} | mock_llm: {}\n\
             ---\n",
            self.session_id, self.command, self.from_step, self.mock_llm
        ));
        if self.steps.is_empty() {
            out.push_str("(no steps at or after requested --from-step)\n");
        } else {
            for step in &self.steps {
                let tag = match step.kind {
                    ReplayStepKind::MockedLlmCall => "MOCK-LLM",
                    ReplayStepKind::SkippedLiveLlmCall => "SKIP-LLM",
                    ReplayStepKind::McpToolCall => "MCP-TOOL",
                    ReplayStepKind::PolicyEvent => "POLICY",
                    ReplayStepKind::GenericEvent => "EVENT",
                };
                out.push_str(&format!(
                    "[step {:>4}] [{tag:<8}] {}\n",
                    step.seq, step.summary
                ));
            }
        }
        out.push_str(&format!(
            "---\n\
             replayed_steps={} mocked_llm_calls={} mcp_steps={} policy_events={} api_cost_saved=${:.5}\n",
            self.steps.len(),
            self.mocked_llm_calls,
            self.mcp_steps,
            self.policy_events,
            self.estimated_api_cost_saved_usd,
        ));
        out
    }
}

impl SqliteFlightRecorder {
    /// Deterministically replays recorded events for `id` starting at `from_step`.
    ///
    /// When `mock_llm` is `true`, recorded LLM responses are replayed from SQLite metadata
    /// without issuing live API calls or spending credits.
    pub fn replay_session(
        &self,
        id: SessionId,
        from_step: u64,
        mock_llm: bool,
    ) -> Result<ReplayReport, StorageError> {
        let session = self.get_session(id)?;
        let events = self.load_steps(id, from_step)?;

        let mut steps = Vec::with_capacity(events.len());
        let mut mocked_llm_calls = 0u64;
        let mut mcp_steps = 0u64;
        let mut policy_events = 0u64;
        let mut estimated_api_cost_saved_usd = 0.0f64;

        for ev in events {
            match ev.kind.as_str() {
                "llm_response" | "llm_request" => {
                    let recorded_cost = ev
                        .payload
                        .get("cost_usd")
                        .and_then(serde_json::Value::as_f64)
                        .unwrap_or(0.0);
                    if mock_llm {
                        mocked_llm_calls += 1;
                        estimated_api_cost_saved_usd += recorded_cost;
                        steps.push(ReplayStep {
                            seq: ev.seq,
                            kind: ReplayStepKind::MockedLlmCall,
                            summary: format!("{} (replayed offline, $0.00 spent)", ev.summary),
                            saved_cost_usd: recorded_cost,
                        });
                    } else {
                        steps.push(ReplayStep {
                            seq: ev.seq,
                            kind: ReplayStepKind::SkippedLiveLlmCall,
                            summary: format!("{} (pass --mock-llm to replay offline)", ev.summary),
                            saved_cost_usd: 0.0,
                        });
                    }
                }
                "mcp_frame" => {
                    mcp_steps += 1;
                    steps.push(ReplayStep {
                        seq: ev.seq,
                        kind: ReplayStepKind::McpToolCall,
                        summary: ev.summary,
                        saved_cost_usd: 0.0,
                    });
                }
                "policy" => {
                    policy_events += 1;
                    steps.push(ReplayStep {
                        seq: ev.seq,
                        kind: ReplayStepKind::PolicyEvent,
                        summary: ev.summary,
                        saved_cost_usd: 0.0,
                    });
                }
                _ => {
                    steps.push(ReplayStep {
                        seq: ev.seq,
                        kind: ReplayStepKind::GenericEvent,
                        summary: ev.summary,
                        saved_cost_usd: 0.0,
                    });
                }
            }
        }

        Ok(ReplayReport {
            session_id: session.id,
            command: session.command,
            from_step,
            mock_llm,
            steps,
            mocked_llm_calls,
            mcp_steps,
            policy_events,
            estimated_api_cost_saved_usd,
        })
    }
}
