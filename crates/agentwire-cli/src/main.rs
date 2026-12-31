#![forbid(unsafe_code)]
//! `agentwire` CLI binary entrypoint.

mod cli;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use agentwire_core::SessionId;
use agentwire_hydrate::{
    DownstreamPool, HydrationEngine, ToolHydrator, UnattachedExecutor, audit_mcp_config_file,
    load_downstream_configs, run_hydrating_mcp_stdio, run_hydration_benchmark,
};
use agentwire_otel::{OtlpConfig, OtlpHttpExporter};
use agentwire_policy::{DefaultPolicyEngine, PolicyConfig};
use agentwire_proxy::{
    EnvInjectionPlan, ProxyConfig, ProxyRuntime, spawn_and_proxy_mcp_stdio, start_llm_proxy,
};
use agentwire_storage::{FlightRecorder, JUnitExporter, SqliteFlightRecorder, TokenSavingsRecord};
use agentwire_supervisor::{DefaultProcessSupervisor, ProcessSpec, ProcessSupervisor, StdioMode};
use agentwire_tui::{ProcessRow, TuiState, run_tui_loop};
use anyhow::{Context, Result, bail};
use clap::Parser;
use cli::{Cli, Command, ExportFormat};
use tokio::io::BufReader;
use tokio::sync::{mpsc, watch};

#[tokio::main]
async fn main() -> Result<()> {
    let args = Cli::parse();
    match args.command {
        Command::Wrap {
            budget,
            no_tui,
            policy,
            otlp_endpoint,
            otlp_headers,
            cmd,
        } => run_wrap(budget, no_tui, policy, otlp_endpoint, otlp_headers, cmd).await,
        Command::McpProxy {
            hydrate,
            config,
            cmd,
        } => {
            if hydrate {
                run_hydrating_mcp_proxy(config).await
            } else {
                run_mcp_proxy(cmd).await
            }
        }
        Command::Doctor => {
            let db_path = SqliteFlightRecorder::default_db_path();
            println!("agentwire {}", env!("CARGO_PKG_VERSION"));
            println!("  unsafe_code: forbid");
            println!("  flight_recorder_db: {}", db_path.display());
            println!(
                "  default_loop_threshold: {}",
                PolicyConfig::default().loop_threshold
            );
            println!(
                "  default_entropy_threshold: {}",
                PolicyConfig::default().entropy_threshold
            );
            Ok(())
        }
        Command::Replay {
            session_id,
            from_step,
            mock_llm,
        } => run_replay(&session_id, from_step, mock_llm),
        Command::Export {
            session_id,
            format,
            output,
        } => run_export(&session_id, format, &output),
        Command::Bench { hydration } => {
            if !hydration {
                bail!("specify a benchmark suite, e.g. `agentwire bench --hydration`");
            }
            let report = run_hydration_benchmark();
            print!("{}", report.to_markdown());
            Ok(())
        }
        Command::Audit { config, json } => run_audit(config, json),
    }
}

fn run_audit(config: Option<PathBuf>, json_out: bool) -> Result<()> {
    let target = if let Some(path) = config {
        path
    } else {
        let mut candidates = vec![PathBuf::from("mcp.json")];
        if let Ok(home) = std::env::var("HOME") {
            let h = PathBuf::from(home);
            candidates.push(h.join(".claude.json"));
            candidates.push(h.join(".cursor").join("mcp.json"));
        }
        candidates
            .into_iter()
            .find(|p| p.is_file())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "no MCP config found (tried mcp.json, ~/.claude.json, ~/.cursor/mcp.json); pass a path explicitly"
                )
            })?
    };

    let report = audit_mcp_config_file(&target).map_err(|e| anyhow::anyhow!(e))?;
    if json_out {
        println!(
            "{}",
            report.to_json_pretty().map_err(|e| anyhow::anyhow!(e))?
        );
    } else {
        print!("{}", report.to_markdown());
    }
    Ok(())
}

async fn run_wrap(
    budget: Option<f64>,
    no_tui: bool,
    policy_path: Option<PathBuf>,
    otlp_endpoint: Option<String>,
    otlp_headers: Vec<String>,
    cmd: Vec<String>,
) -> Result<()> {
    let Some((program, prog_args)) = cmd.split_first() else {
        bail!("wrap requires a command after `--`");
    };

    let mut policy_cfg = PolicyConfig::load_or_default(policy_path.as_deref())
        .context("failed to load policy config")?;
    if let Some(cap) = budget {
        policy_cfg.budget_cap_usd = Some(cap);
    }

    let otlp_cfg = OtlpConfig::from_cli(otlp_endpoint, &otlp_headers)
        .context("invalid OTLP telemetry configuration")?;
    let otel = OtlpHttpExporter::from_config(&otlp_cfg)
        .context("failed to initialize OTLP/HTTP exporter")?
        .map(Arc::new);

    let policy = Arc::new(
        DefaultPolicyEngine::from_config(&policy_cfg)
            .context("failed to initialize policy engine")?,
    );
    let db_path = SqliteFlightRecorder::default_db_path();
    let storage = Arc::new(
        SqliteFlightRecorder::open(&db_path)
            .with_context(|| format!("failed to open flight recorder at {}", db_path.display()))?,
    );

    let session_id = SessionId::new();
    let cmd_line = cmd.join(" ");
    storage.create_session(session_id, &cmd_line, policy_cfg.budget_cap_usd)?;

    let proxy_cfg = ProxyConfig {
        anthropic_upstream: std::env::var("ANTHROPIC_BASE_URL").ok(),
        openai_upstream: std::env::var("OPENAI_BASE_URL").ok(),
        gemini_upstream: std::env::var("GEMINI_API_BASE")
            .or_else(|_| std::env::var("GEMINI_BASE_URL"))
            .ok(),
        ..ProxyConfig::default()
    };

    let (event_tx, event_rx) = mpsc::unbounded_channel();
    let (runtime, mut halt_rx) = ProxyRuntime::new(
        session_id,
        &proxy_cfg,
        policy,
        Arc::clone(&storage),
        (!no_tui).then_some(event_tx),
    );
    let runtime = Arc::new(runtime.with_otel(otel.clone()));
    let (bound, proxy_handle) = start_llm_proxy(proxy_cfg, Arc::clone(&runtime))
        .await
        .context("failed to start loopback llm proxy")?;

    let env_plan = EnvInjectionPlan::for_port(bound.local_addr.port(), session_id);
    let mut spec = ProcessSpec::new(program.clone(), prog_args.to_vec());
    spec.env = env_plan.vars;
    spec.stdio = if no_tui {
        StdioMode::Inherit
    } else {
        StdioMode::Null
    };

    let supervisor = DefaultProcessSupervisor::new();
    let managed = supervisor
        .spawn_isolated(&spec)
        .with_context(|| format!("failed to spawn isolated command `{program}`"))?;

    let mut exit_code: Option<i32> = None;
    let mut halted_reason: Option<String> = None;

    if no_tui {
        eprintln!(
            "[agentwire] session={} proxy=http://{} pid={} pgid={}",
            &session_id.to_string()[..8],
            bound.local_addr,
            managed.pid,
            managed.pgid,
        );
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    halted_reason = Some("interrupted (Ctrl+C)".to_string());
                    break;
                }
                Ok(()) = halt_rx.changed() => {
                    halted_reason = halt_rx.borrow().clone();
                    break;
                }
                _ = tokio::time::sleep(Duration::from_millis(50)) => {
                    if let Some(code) = supervisor.try_wait(managed)? {
                        exit_code = Some(code);
                        break;
                    }
                }
            }
        }
    } else {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let sup_poll = supervisor.clone();
        let mut halt_poll = halt_rx.clone();
        let monitor = tokio::spawn(async move {
            loop {
                tokio::select! {
                    Ok(()) = halt_poll.changed() => {
                        let _ = shutdown_tx.send(true);
                        break;
                    }
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {
                        if sup_poll.list_active().is_empty() {
                            let _ = shutdown_tx.send(true);
                            break;
                        }
                    }
                }
            }
        });

        let mut tui_state = TuiState {
            session_id: session_id.to_string(),
            status: "running".to_string(),
            budget_cap_usd: policy_cfg.budget_cap_usd,
            processes: vec![ProcessRow {
                pid: managed.pid,
                pgid: managed.pgid,
                command: cmd_line.clone(),
            }],
            ..TuiState::default()
        };
        let _ = run_tui_loop(&mut tui_state, event_rx, shutdown_rx).await;
        monitor.abort();
        halted_reason = halt_rx.borrow().clone();
    }

    if !supervisor.list_active().is_empty() {
        let outcome = supervisor.terminate_group(managed, Duration::from_secs(2))?;
        if exit_code.is_none() {
            exit_code = outcome.exit_code;
        }
    }
    proxy_handle.abort();

    let status = if halted_reason.is_some() {
        "halted"
    } else {
        "completed"
    };
    storage.finish_session(session_id, exit_code, status)?;
    let summary = storage.session_summary(session_id)?;

    if let Some(exporter) = &otel
        && let Err(err) = exporter
            .finish_session_span(session_id, &cmd_line, status, summary.total_cost_usd)
            .await
    {
        eprintln!("[agentwire] warning: otlp session span export failed: {err}");
    }

    eprintln!(
        "[agentwire] session={} status={} cost=${:.5} events={} redactions={} blocks={} halts={}",
        &session_id.to_string()[..8],
        summary.status,
        summary.total_cost_usd,
        summary.events_count,
        summary.redactions_count,
        summary.blocks_count,
        summary.halts_count,
    );
    Ok(())
}

async fn run_mcp_proxy(cmd: Vec<String>) -> Result<()> {
    let policy_cfg = PolicyConfig::load_or_default(None)?;
    let policy = Arc::new(DefaultPolicyEngine::from_config(&policy_cfg)?);
    let storage = Arc::new(SqliteFlightRecorder::open(
        &SqliteFlightRecorder::default_db_path(),
    )?);
    let session_id = SessionId::new();
    storage.create_session(session_id, &cmd.join(" "), policy_cfg.budget_cap_usd)?;

    let (runtime, _halt_rx) = ProxyRuntime::new(
        session_id,
        &ProxyConfig::default(),
        policy,
        Arc::clone(&storage),
        None,
    );
    spawn_and_proxy_mcp_stdio(&cmd, Arc::new(runtime)).await?;
    storage.finish_session(session_id, Some(0), "completed")?;
    Ok(())
}

async fn run_hydrating_mcp_proxy(config_path: Option<PathBuf>) -> Result<()> {
    let policy_cfg = PolicyConfig::load_or_default(None)?;
    let policy = Arc::new(DefaultPolicyEngine::from_config(&policy_cfg)?);
    let storage = Arc::new(SqliteFlightRecorder::open(
        &SqliteFlightRecorder::default_db_path(),
    )?);
    let session_id = SessionId::new();
    storage.create_session(
        session_id,
        "agentwire mcp-proxy --hydrate",
        policy_cfg.budget_cap_usd,
    )?;

    let downstream_cfgs = load_downstream_configs(config_path.as_deref())
        .context("failed to load downstream MCP server configuration")?;
    if downstream_cfgs.is_empty() {
        eprintln!(
            "[agentwire] warning: no downstream MCP servers configured (provide --config <agentwire.toml|mcp.json>)"
        );
    }

    let (pool, discovered_tools) = DownstreamPool::connect_all(&downstream_cfgs)
        .await
        .context("failed connecting to downstream MCP servers")?;
    let engine = Arc::new(HydrationEngine::new(
        discovered_tools,
        policy,
        Arc::new(UnattachedExecutor),
    ));

    run_hydrating_mcp_stdio(
        BufReader::new(tokio::io::stdin()),
        tokio::io::stdout(),
        Arc::clone(&engine),
        Some(Arc::new(pool)),
    )
    .await
    .context("hydrating MCP stdio proxy failed")?;

    let stats = engine.stats();
    let _ = storage.record_token_savings(&TokenSavingsRecord {
        session_id,
        baseline_tokens: stats.baseline_tokens,
        hydrated_tokens: stats.hydrated_tokens,
        tools_total: stats.tools_total,
        tools_hydrated: stats.tools_hydrated,
        routing_latency_us: stats.routing_latency_us,
    });
    storage.finish_session(session_id, Some(0), "completed")?;
    Ok(())
}

fn run_replay(session_id_raw: &str, from_step: u64, mock_llm: bool) -> Result<()> {
    let db_path = SqliteFlightRecorder::default_db_path();
    let storage = SqliteFlightRecorder::open(&db_path)
        .with_context(|| format!("failed to open flight recorder at {}", db_path.display()))?;
    let session_id = storage
        .resolve_session_id(session_id_raw)
        .with_context(|| format!("could not resolve session `{session_id_raw}`"))?;
    let report = storage
        .replay_session(session_id, from_step, mock_llm)
        .context("failed to replay session")?;
    print!("{}", report.format_text());
    Ok(())
}

fn run_export(session_id_raw: &str, format: ExportFormat, output: &PathBuf) -> Result<()> {
    let db_path = SqliteFlightRecorder::default_db_path();
    let storage = SqliteFlightRecorder::open(&db_path)
        .with_context(|| format!("failed to open flight recorder at {}", db_path.display()))?;
    let session_id = storage
        .resolve_session_id(session_id_raw)
        .with_context(|| format!("could not resolve session `{session_id_raw}`"))?;

    let rendered = match format {
        ExportFormat::Junit => storage
            .export_junit(session_id)
            .context("failed to render JUnit XML report")?,
    };

    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed creating output dir {}", parent.display()))?;
    }
    fs::write(output, &rendered)
        .with_context(|| format!("failed writing report to {}", output.display()))?;
    eprintln!(
        "[agentwire] exported {:?} report for session {} -> {}",
        format,
        &session_id.to_string()[..8],
        output.display()
    );
    Ok(())
}
