#![forbid(unsafe_code)]
//! Live `ratatui` flight-recorder UI state, renderer, and event loop.

use std::io::{self, Stdout};
use std::time::Duration;

use agentwire_core::FlightEvent;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Tabs, Wrap};
use ratatui::{Frame, Terminal};
use thiserror::Error;
use tokio::sync::{mpsc, watch};

/// Errors returned while initializing or rendering the terminal UI.
#[derive(Debug, Error)]
pub enum TuiError {
    /// Terminal I/O error.
    #[error("terminal error: {0}")]
    Io(String),
}

/// Active panel tab in the AgentWire live flight recorder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TuiTab {
    /// Live chronological stream of LLM, MCP, and process events.
    #[default]
    Events,
    /// Blocked security alerts and secret redaction events.
    Security,
    /// Live isolated child process group tree.
    Processes,
}

impl TuiTab {
    fn index(self) -> usize {
        match self {
            Self::Events => 0,
            Self::Security => 1,
            Self::Processes => 2,
        }
    }

    fn next(self) -> Self {
        match self {
            Self::Events => Self::Security,
            Self::Security => Self::Processes,
            Self::Processes => Self::Events,
        }
    }
}

/// Process row displayed in the `Processes` tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessRow {
    /// Child process ID.
    pub pid: u32,
    /// Isolated process group ID.
    pub pgid: u32,
    /// Command line summary.
    pub command: String,
}

/// In-memory view state rendered by the `ratatui` flight recorder.
#[derive(Debug, Clone, Default)]
pub struct TuiState {
    /// Active session identifier string.
    pub session_id: String,
    /// Session status label (`running`, `halted`, `completed`).
    pub status: String,
    /// Currently selected tab.
    pub active_tab: TuiTab,
    /// Selected row index in the active list.
    pub selected_index: usize,
    /// Whether the JSON frame inspector pane is open.
    pub inspect_open: bool,
    /// Cumulative session spend in USD.
    pub spent_usd: f64,
    /// Optional hard USD budget cap.
    pub budget_cap_usd: Option<f64>,
    /// Cumulative input tokens.
    pub input_tokens: u64,
    /// Cumulative output tokens.
    pub output_tokens: u64,
    /// Count of scrubbed secret redactions.
    pub redaction_count: u64,
    /// Count of blocked or halted policy actions.
    pub block_count: u64,
    /// Percentage of MCP schema tokens saved via Lazy Hydration.
    pub hydration_savings_pct: f64,
    /// Recent flight events shown in the stream.
    pub events: Vec<FlightEvent>,
    /// Live managed process groups.
    pub processes: Vec<ProcessRow>,
}

impl TuiState {
    /// Applies an incoming `FlightEvent`, updating live counters and event lists.
    pub fn apply_event(&mut self, event: FlightEvent) {
        if event.kind == "llm_response" {
            self.input_tokens = self.input_tokens.saturating_add(
                event
                    .payload
                    .get("input_tokens")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
            );
            self.output_tokens = self.output_tokens.saturating_add(
                event
                    .payload
                    .get("output_tokens")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
            );
            if let Some(cost) = event.payload.get("cost_usd").and_then(|v| v.as_f64()) {
                self.spent_usd += cost;
            }
        } else if event.kind == "policy" {
            match event.payload.get("action").and_then(|v| v.as_str()) {
                Some("redact") => {
                    let count = event
                        .payload
                        .get("redaction_count")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(1);
                    self.redaction_count = self.redaction_count.saturating_add(count);
                }
                Some("block") => {
                    self.block_count = self.block_count.saturating_add(1);
                }
                Some("halt_session") => {
                    self.block_count = self.block_count.saturating_add(1);
                    self.status = "halted".to_string();
                }
                _ => {}
            }
        }

        self.events.push(event);
        if self.events.len() > 500 {
            let overflow = self.events.len() - 500;
            self.events.drain(..overflow);
            self.selected_index = self.selected_index.saturating_sub(overflow);
        }
    }

    fn visible_item_count(&self) -> usize {
        match self.active_tab {
            TuiTab::Events => self.events.len(),
            TuiTab::Security => self.security_events().len(),
            TuiTab::Processes => self.processes.len(),
        }
    }

    fn security_events(&self) -> Vec<&FlightEvent> {
        self.events.iter().filter(|e| e.kind == "policy").collect()
    }
}

/// Terminal flight-recorder UI driver.
pub trait FlightRecorderUi: Send {
    /// Runs the interactive TUI loop until the user quits (`q`) or the session exits.
    fn run(&mut self, state: &mut TuiState) -> Result<(), TuiError>;
}

/// Processes a single key press and returns `true` when the user requests quit.
pub fn handle_key(state: &mut TuiState, code: KeyCode) -> bool {
    match code {
        KeyCode::Char('q') => return true,
        KeyCode::Esc => {
            if state.inspect_open {
                state.inspect_open = false;
            } else {
                return true;
            }
        }
        KeyCode::Tab => {
            state.active_tab = state.active_tab.next();
            state.selected_index = 0;
        }
        KeyCode::Char('1') => {
            state.active_tab = TuiTab::Events;
            state.selected_index = 0;
        }
        KeyCode::Char('2') => {
            state.active_tab = TuiTab::Security;
            state.selected_index = 0;
        }
        KeyCode::Char('3') => {
            state.active_tab = TuiTab::Processes;
            state.selected_index = 0;
        }
        KeyCode::Char('j') | KeyCode::Down => {
            let count = state.visible_item_count();
            if count > 0 {
                state.selected_index = (state.selected_index + 1).min(count - 1);
            }
        }
        KeyCode::Char('k') | KeyCode::Up => {
            state.selected_index = state.selected_index.saturating_sub(1);
        }
        KeyCode::Enter => {
            state.inspect_open = !state.inspect_open;
        }
        _ => {}
    }
    false
}

/// Renders the AgentWire flight-recorder interface onto `frame`.
pub fn render_ui(frame: &mut Frame<'_>, state: &TuiState) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(1),
        ])
        .split(frame.area());

    // Header metrics bar.
    let cap_str = state
        .budget_cap_usd
        .map_or_else(|| "none".to_string(), |c| format!("${c:.2}"));
    let header_line = Line::from(vec![
        Span::styled(
            " AgentWire ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            "  session={}  status={}  cost=${:.4}/{cap_str}  tok={}/{}  redacted={}  blocked={}  hydrated={:.0}%",
            short_id(&state.session_id),
            if state.status.is_empty() {
                "running"
            } else {
                &state.status
            },
            state.spent_usd,
            state.input_tokens,
            state.output_tokens,
            state.redaction_count,
            state.block_count,
            state.hydration_savings_pct,
        )),
    ]);
    let header = Paragraph::new(header_line).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Flight Recorder"),
    );
    frame.render_widget(header, outer[0]);

    // Tabs bar.
    let titles = vec!["1: Events", "2: Security", "3: Processes"];
    let tabs = Tabs::new(titles)
        .block(Block::default().borders(Borders::ALL))
        .select(state.active_tab.index())
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_widget(tabs, outer[1]);

    // Main content (optionally split with JSON frame inspector).
    let body_area = outer[2];
    let (list_area, inspect_area) = if state.inspect_open {
        let chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(body_area);
        (chunks[0], Some(chunks[1]))
    } else {
        (body_area, None)
    };

    let (items, inspector_text) = match state.active_tab {
        TuiTab::Events => {
            let items: Vec<ListItem<'_>> = state
                .events
                .iter()
                .map(|e| ListItem::new(format!("#{:03} {}", e.seq, e.summary)))
                .collect();
            let text = state
                .events
                .get(state.selected_index)
                .and_then(|e| serde_json::to_string_pretty(&e.payload).ok())
                .unwrap_or_else(|| "No event selected.".to_string());
            (items, text)
        }
        TuiTab::Security => {
            let sec = state.security_events();
            let items: Vec<ListItem<'_>> = sec
                .iter()
                .map(|e| {
                    ListItem::new(Line::from(Span::styled(
                        format!("#{:03} {}", e.seq, e.summary),
                        Style::default().fg(Color::Yellow),
                    )))
                })
                .collect();
            let text = sec
                .get(state.selected_index)
                .and_then(|e| serde_json::to_string_pretty(&e.payload).ok())
                .unwrap_or_else(|| "No security alerts.".to_string());
            (items, text)
        }
        TuiTab::Processes => {
            let items: Vec<ListItem<'_>> = state
                .processes
                .iter()
                .map(|p| ListItem::new(format!("pid={}  pgid={}  {}", p.pid, p.pgid, p.command)))
                .collect();
            let text = state
                .processes
                .get(state.selected_index)
                .map(|p| format!("PID: {}\nPGID: {}\nCMD: {}", p.pid, p.pgid, p.command))
                .unwrap_or_else(|| "No active processes.".to_string());
            (items, text)
        }
    };

    let mut list_state = ListState::default();
    if !items.is_empty() {
        list_state.select(Some(state.selected_index.min(items.len() - 1)));
    }
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL))
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");
    frame.render_stateful_widget(list, list_area, &mut list_state);

    if let Some(area) = inspect_area {
        let inspector = Paragraph::new(inspector_text)
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Inspector (zero-PII)"),
            );
        frame.render_widget(inspector, area);
    }

    // Footer keybindings.
    let footer = Paragraph::new(
        " j/k: move   Enter: inspect   Tab/1-3: switch tab   q: quit & kill process group ",
    )
    .style(Style::default().fg(Color::DarkGray));
    frame.render_widget(footer, outer[3]);
}

/// Runs the interactive `ratatui` flight-recorder event loop with RAII terminal restore.
pub async fn run_tui_loop(
    state: &mut TuiState,
    mut event_rx: mpsc::UnboundedReceiver<FlightEvent>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), TuiError> {
    let mut guard = TerminalGuard::enter()?;
    loop {
        while let Ok(ev) = event_rx.try_recv() {
            state.apply_event(ev);
        }
        guard
            .terminal
            .draw(|frame| render_ui(frame, state))
            .map_err(|err| TuiError::Io(err.to_string()))?;

        if *shutdown_rx.borrow() {
            break;
        }

        if event::poll(Duration::from_millis(50)).map_err(|err| TuiError::Io(err.to_string()))?
            && let Event::Key(key) = event::read().map_err(|err| TuiError::Io(err.to_string()))?
            && key.kind == KeyEventKind::Press
            && handle_key(state, key.code)
        {
            break;
        }

        let _ = shutdown_rx.has_changed();
    }
    Ok(())
}

struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn enter() -> Result<Self, TuiError> {
        enable_raw_mode().map_err(|err| TuiError::Io(err.to_string()))?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen).map_err(|err| TuiError::Io(err.to_string()))?;
        let backend = CrosstermBackend::new(stdout);
        let terminal = Terminal::new(backend).map_err(|err| TuiError::Io(err.to_string()))?;
        Ok(Self { terminal })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

fn short_id(id: &str) -> &str {
    &id[..8.min(id.len())]
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentwire_core::SessionId;
    use chrono::Utc;
    use ratatui::backend::TestBackend;
    use serde_json::json;

    #[test]
    fn renders_and_handles_navigation_keys() {
        let mut state = TuiState {
            session_id: "12345678-0000-0000-0000-000000000000".to_string(),
            status: "running".to_string(),
            budget_cap_usd: Some(2.0),
            processes: vec![ProcessRow {
                pid: 1001,
                pgid: 1001,
                command: "claude".to_string(),
            }],
            ..TuiState::default()
        };

        state.apply_event(FlightEvent {
            session_id: SessionId::new(),
            seq: 1,
            kind: "policy".to_string(),
            timestamp: Utc::now(),
            summary: "[REDACT] 1 secret scrubbed".to_string(),
            payload: json!({ "action": "redact", "redaction_count": 1 }),
        });
        state.apply_event(FlightEvent {
            session_id: SessionId::new(),
            seq: 2,
            kind: "llm_response".to_string(),
            timestamp: Utc::now(),
            summary: "[LLM] anthropic 200".to_string(),
            payload: json!({ "input_tokens": 100, "output_tokens": 50, "cost_usd": 0.001 }),
        });

        assert_eq!(state.redaction_count, 1);
        assert_eq!(state.input_tokens, 100);
        assert!(!handle_key(&mut state, KeyCode::Char('j')));
        assert_eq!(state.selected_index, 1);
        assert!(!handle_key(&mut state, KeyCode::Enter));
        assert!(state.inspect_open);
        assert!(!handle_key(&mut state, KeyCode::Tab));
        assert_eq!(state.active_tab, TuiTab::Security);
        assert!(handle_key(&mut state, KeyCode::Char('q')));

        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        terminal
            .draw(|f| render_ui(f, &state))
            .expect("render frame");
    }
}
