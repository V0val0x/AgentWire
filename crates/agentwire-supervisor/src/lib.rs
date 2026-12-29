#![forbid(unsafe_code)]
//! Process-group isolation, atomic PID/PGID registry, and orphan-free teardown.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

use thiserror::Error;

#[cfg(unix)]
use nix::errno::Errno;
#[cfg(unix)]
use nix::sys::signal::{Signal, killpg};
#[cfg(unix)]
use nix::unistd::Pid;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
#[cfg(windows)]
use win32job::Job;

/// Errors returned by the process supervisor.
#[derive(Debug, Error)]
pub enum SupervisorError {
    /// Failed to spawn the child process group.
    #[error("failed to spawn process: {0}")]
    Spawn(String),

    /// Failed to signal or tear down a managed process group.
    #[error("failed to terminate process group: {0}")]
    Terminate(String),

    /// Referenced managed process was not found in the registry.
    #[error("unknown managed process: {0}")]
    NotFound(u32),
}

/// How stdio streams are attached for a spawned child process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StdioMode {
    /// Inherit parent stdin/stdout/stderr (used in `--no-tui` mode).
    #[default]
    Inherit,
    /// Redirect stdout/stderr to null (used while the `ratatui` TUI owns the terminal).
    Null,
    /// Pipe stdout/stderr (used by tests and offline runners).
    Piped,
}

/// Specification for launching an isolated child process group.
#[derive(Debug, Clone)]
pub struct ProcessSpec {
    /// Executable program name or path.
    pub program: String,
    /// Arguments passed to the executable.
    pub args: Vec<String>,
    /// Environment variable overrides injected into the child.
    pub env: BTreeMap<String, String>,
    /// Optional working directory for the child.
    pub cwd: Option<PathBuf>,
    /// Stdio attachment mode.
    pub stdio: StdioMode,
}

impl ProcessSpec {
    /// Creates a new process specification with inherited stdio and no overrides.
    pub fn new(program: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            program: program.into(),
            args,
            env: BTreeMap::new(),
            cwd: None,
            stdio: StdioMode::Inherit,
        }
    }
}

/// Atomically tracked OS process and process-group identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ManagedProcessId {
    /// Child process ID (PID).
    pub pid: u32,
    /// Process group ID (PGID on Unix, Job handle alias on Windows).
    pub pgid: u32,
}

/// Lightweight snapshot of a managed process for TUI rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    /// Tracked PID/PGID pair.
    pub id: ManagedProcessId,
    /// Command line summary.
    pub command: String,
}

/// Result of terminating a managed process group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownOutcome {
    /// Whether the process group exited cleanly during the `SIGTERM` grace window.
    pub graceful: bool,
    /// Exit code reported by the group leader, if available.
    pub exit_code: Option<i32>,
}

/// Manages isolated child process groups with orphan-free teardown semantics.
pub trait ProcessSupervisor: Send + Sync {
    /// Spawns a command in a new isolated process group (PGID/setsid or Job Object).
    fn spawn_isolated(&self, spec: &ProcessSpec) -> Result<ManagedProcessId, SupervisorError>;

    /// Lists all currently tracked managed process groups.
    fn list_active(&self) -> Vec<ManagedProcessId>;

    /// Terminates an entire process group (`SIGTERM` -> grace timeout -> `SIGKILL`).
    fn terminate_group(
        &self,
        id: ManagedProcessId,
        grace: Duration,
    ) -> Result<ShutdownOutcome, SupervisorError>;
}

struct ManagedEntry {
    id: ManagedProcessId,
    command: String,
    child: Child,
    #[cfg(windows)]
    job: Option<Job>,
}

/// Default process supervisor using safe `nix` process-group APIs on Unix.
#[derive(Clone)]
pub struct DefaultProcessSupervisor {
    entries: Arc<Mutex<HashMap<u32, ManagedEntry>>>,
    last_pid: Arc<AtomicU32>,
}

impl Default for DefaultProcessSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultProcessSupervisor {
    /// Creates a new empty supervisor registry.
    pub fn new() -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
            last_pid: Arc::new(AtomicU32::new(0)),
        }
    }

    /// Returns snapshots of all active managed process groups.
    pub fn snapshot(&self) -> Vec<ProcessInfo> {
        let Ok(guard) = self.entries.lock() else {
            return Vec::new();
        };
        guard
            .values()
            .map(|entry| ProcessInfo {
                id: entry.id,
                command: entry.command.clone(),
            })
            .collect()
    }

    /// Returns the most recently spawned PID, if any.
    pub fn last_spawned_pid(&self) -> Option<u32> {
        let pid = self.last_pid.load(Ordering::Acquire);
        (pid != 0).then_some(pid)
    }

    /// Polls a managed process leader without blocking.
    pub fn try_wait(&self, id: ManagedProcessId) -> Result<Option<i32>, SupervisorError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| SupervisorError::Terminate("registry mutex poisoned".to_string()))?;
        let entry = guard
            .get_mut(&id.pid)
            .ok_or(SupervisorError::NotFound(id.pid))?;
        match entry.child.try_wait() {
            Ok(Some(status)) => {
                let code = status.code();
                guard.remove(&id.pid);
                Ok(Some(code.unwrap_or(-1)))
            }
            Ok(None) => Ok(None),
            Err(err) => Err(SupervisorError::Terminate(err.to_string())),
        }
    }

    /// Takes piped stdout from a managed process (useful for tests).
    pub fn take_stdout(
        &self,
        id: ManagedProcessId,
    ) -> Result<Option<std::process::ChildStdout>, SupervisorError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| SupervisorError::Terminate("registry mutex poisoned".to_string()))?;
        let entry = guard
            .get_mut(&id.pid)
            .ok_or(SupervisorError::NotFound(id.pid))?;
        Ok(entry.child.stdout.take())
    }

    /// Blocks until the process group leader exits and returns its exit code.
    pub fn wait(&self, id: ManagedProcessId) -> Result<Option<i32>, SupervisorError> {
        let mut entry = {
            let mut guard = self
                .entries
                .lock()
                .map_err(|_| SupervisorError::Terminate("registry mutex poisoned".to_string()))?;
            guard
                .remove(&id.pid)
                .ok_or(SupervisorError::NotFound(id.pid))?
        };
        let status = entry
            .child
            .wait()
            .map_err(|err| SupervisorError::Terminate(err.to_string()))?;
        Ok(status.code())
    }

    /// Terminates every active managed process group using the given grace timeout.
    pub fn terminate_all(&self, grace: Duration) -> Vec<Result<ShutdownOutcome, SupervisorError>> {
        let ids = self.list_active();
        ids.into_iter()
            .map(|id| self.terminate_group(id, grace))
            .collect()
    }
}

impl Drop for DefaultProcessSupervisor {
    fn drop(&mut self) {
        // Only tear down when the last handle drops so cloned handles keep children alive.
        if Arc::strong_count(&self.entries) == 1 {
            let _ = self.terminate_all(Duration::from_millis(250));
        }
    }
}

impl ProcessSupervisor for DefaultProcessSupervisor {
    fn spawn_isolated(&self, spec: &ProcessSpec) -> Result<ManagedProcessId, SupervisorError> {
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args);
        cmd.envs(&spec.env);
        if let Some(cwd) = &spec.cwd {
            cmd.current_dir(cwd);
        }

        match spec.stdio {
            StdioMode::Inherit => {
                cmd.stdin(Stdio::inherit())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit());
            }
            StdioMode::Null => {
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
            }
            StdioMode::Piped => {
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
            }
        }

        #[cfg(unix)]
        cmd.process_group(0);

        let child = cmd
            .spawn()
            .map_err(|err| SupervisorError::Spawn(format!("{}: {err}", spec.program)))?;
        let pid = child.id();

        #[cfg(windows)]
        let job = {
            let job = Job::create()
                .map_err(|err| SupervisorError::Spawn(format!("create job object: {err}")))?;
            let mut info = job
                .query_extended_limit_info()
                .map_err(|err| SupervisorError::Spawn(format!("query job limits: {err}")))?;
            info.limit_kill_on_job_close();
            job.set_extended_limit_info(&info)
                .map_err(|err| SupervisorError::Spawn(format!("set job limits: {err}")))?;
            job.assign_process(child.as_raw_handle() as _)
                .map_err(|err| SupervisorError::Spawn(format!("assign process to job: {err}")))?;
            Some(job)
        };

        let id = ManagedProcessId { pid, pgid: pid };
        let command = if spec.args.is_empty() {
            spec.program.clone()
        } else {
            format!("{} {}", spec.program, spec.args.join(" "))
        };

        let mut guard = self
            .entries
            .lock()
            .map_err(|_| SupervisorError::Spawn("registry mutex poisoned".to_string()))?;
        guard.insert(
            pid,
            ManagedEntry {
                id,
                command,
                child,
                #[cfg(windows)]
                job,
            },
        );
        self.last_pid.store(pid, Ordering::Release);
        Ok(id)
    }

    fn list_active(&self) -> Vec<ManagedProcessId> {
        let Ok(guard) = self.entries.lock() else {
            return Vec::new();
        };
        guard.values().map(|e| e.id).collect()
    }

    fn terminate_group(
        &self,
        id: ManagedProcessId,
        grace: Duration,
    ) -> Result<ShutdownOutcome, SupervisorError> {
        let mut entry = {
            let mut guard = self
                .entries
                .lock()
                .map_err(|_| SupervisorError::Terminate("registry mutex poisoned".to_string()))?;
            match guard.remove(&id.pid) {
                Some(entry) => entry,
                None => {
                    return Ok(ShutdownOutcome {
                        graceful: true,
                        exit_code: None,
                    });
                }
            }
        };

        #[cfg(unix)]
        {
            let pgid = Pid::from_raw(id.pgid as i32);
            send_signal_ignore_esrch(pgid, Signal::SIGTERM)?;

            let deadline = Instant::now() + grace;
            let mut exit_code = None;
            let mut graceful = false;

            loop {
                if exit_code.is_none() {
                    if let Some(status) = entry
                        .child
                        .try_wait()
                        .map_err(|err| SupervisorError::Terminate(err.to_string()))?
                    {
                        exit_code = status.code();
                    }
                }

                if exit_code.is_some() && !group_is_alive(pgid) {
                    graceful = true;
                    break;
                }

                if Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }

            if !graceful {
                send_signal_ignore_esrch(pgid, Signal::SIGKILL)?;
                if exit_code.is_none() {
                    if let Ok(status) = entry.child.wait() {
                        exit_code = status.code();
                    }
                }
            }

            Ok(ShutdownOutcome {
                graceful,
                exit_code,
            })
        }

        #[cfg(not(unix))]
        {
            let _ = grace;
            #[cfg(windows)]
            drop(entry.job.take());
            let _ = entry.child.kill();
            let exit_code = entry.child.wait().ok().and_then(|s| s.code());
            Ok(ShutdownOutcome {
                graceful: false,
                exit_code,
            })
        }
    }
}

#[cfg(unix)]
fn send_signal_ignore_esrch(pgid: Pid, signal: Signal) -> Result<(), SupervisorError> {
    match killpg(pgid, signal) {
        Ok(()) | Err(Errno::ESRCH) => Ok(()),
        Err(err) => Err(SupervisorError::Terminate(format!(
            "killpg({pgid}, {signal:?}) failed: {err}"
        ))),
    }
}

#[cfg(unix)]
fn group_is_alive(pgid: Pid) -> bool {
    !matches!(killpg(pgid, None), Err(Errno::ESRCH))
}
