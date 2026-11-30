//! The Windows backend of the agent sandbox (L2-WP11b): AppContainer plus Job Object, per
//! ADR-2026-11-28 (`agent-shell/spikes/windows-sandbox`). Red commit: the interface only; every
//! call refuses, so the live suite fails until the backend lands.

use crate::agent_sandbox::AgentSandboxSpec;
use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Bounds on the session's whole process tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsLimits {
    /// Processes alive in the job at once.
    pub max_processes: u32,
    /// Committed memory of the whole job, in bytes (`None`: no bound).
    pub job_memory_bytes: Option<usize>,
}

impl Default for WindowsLimits {
    fn default() -> Self {
        WindowsLimits {
            max_processes: 512,
            job_memory_bytes: None,
        }
    }
}

/// What a finished agent left.
pub struct AgentOutput {
    pub code: Option<u32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// A running sandboxed agent.
pub struct WindowsAgent {
    _private: (),
}

impl WindowsAgent {
    pub fn take_stdin(&mut self) -> Option<File> {
        None
    }
    pub fn wait_timeout(&mut self, _t: Duration) -> io::Result<Option<u32>> {
        Err(io::Error::other("not implemented"))
    }
    pub fn active_processes(&self) -> io::Result<u32> {
        Err(io::Error::other("not implemented"))
    }
    pub fn wait_with_output(self, _t: Duration) -> io::Result<AgentOutput> {
        Err(io::Error::other("not implemented"))
    }
}

impl Drop for WindowsAgent {
    fn drop(&mut self) {}
}

/// Whether the backend works on this machine.
pub fn detect() -> Result<(), String> {
    Err("the Windows agent sandbox backend is not implemented yet".to_string())
}

/// A path without the `\\?\` prefix, as programs expect it.
pub fn plain_path(p: &Path) -> PathBuf {
    p.to_path_buf()
}

/// Starts `program args` inside the sandbox described by `spec`.
pub fn spawn_agent(
    _session: &str,
    _spec: &AgentSandboxSpec,
    _program: &Path,
    _args: &[String],
    _env: &[(OsString, OsString)],
    _limits: &WindowsLimits,
) -> Result<WindowsAgent, String> {
    Err("refused: the Windows agent sandbox backend is not implemented yet".to_string())
}
