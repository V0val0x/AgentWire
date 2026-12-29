//! Real-time token and hard USD budget tracker.

use std::sync::Mutex;

use agentwire_core::TokenUsage;

use crate::{BudgetSnapshot, BudgetTracker, PolicyError};

/// Thread-safe session budget tracker failing closed when `cap_usd` is reached.
pub struct DefaultBudgetTracker {
    state: Mutex<BudgetSnapshot>,
}

impl DefaultBudgetTracker {
    /// Creates a new tracker with an optional hard USD budget cap.
    pub fn new(cap_usd: Option<f64>) -> Self {
        Self {
            state: Mutex::new(BudgetSnapshot {
                cap_usd,
                ..BudgetSnapshot::default()
            }),
        }
    }

    /// Fails closed with `PolicyError::BudgetExceeded` if the cap is already hit.
    pub fn check_budget(&self) -> Result<BudgetSnapshot, PolicyError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| PolicyError::Evaluation("budget mutex poisoned".to_string()))?;
        let snap = *guard;
        if let Some(cap) = snap.cap_usd
            && snap.spent_usd >= cap
        {
            return Err(PolicyError::BudgetExceeded {
                spent_usd: snap.spent_usd,
                cap_usd: cap,
            });
        }
        Ok(snap)
    }
}

impl BudgetTracker for DefaultBudgetTracker {
    fn record_usage(
        &self,
        usage: &TokenUsage,
        cost_usd: f64,
    ) -> Result<BudgetSnapshot, PolicyError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PolicyError::Evaluation("budget mutex poisoned".to_string()))?;
        guard.input_tokens = guard.input_tokens.saturating_add(usage.input_tokens);
        guard.output_tokens = guard.output_tokens.saturating_add(usage.output_tokens);
        guard.cached_tokens = guard.cached_tokens.saturating_add(usage.cached_tokens);
        guard.spent_usd += cost_usd;

        let snap = *guard;
        if let Some(cap) = snap.cap_usd
            && snap.spent_usd >= cap
        {
            return Err(PolicyError::BudgetExceeded {
                spent_usd: snap.spent_usd,
                cap_usd: cap,
            });
        }
        Ok(snap)
    }

    fn snapshot(&self) -> BudgetSnapshot {
        self.state.lock().map(|g| *g).unwrap_or_default()
    }
}
