//! A tool's child runs in its own process group, so a timeout stops everything it started.
//!
//! `kill_on_drop` stops only the direct child; a program it started (a grandchild) would keep
//! running after the tool returned, with its scratch HOME removed. On unix the child leads a new
//! process group ([`own_group`]) and a timeout kills that whole group ([`kill_group`]).

/// Start the command as the leader of a new process group (unix; a no-op elsewhere).
pub(crate) fn own_group(cmd: &mut tokio::process::Command) {
    #[cfg(unix)]
    cmd.process_group(0);
    #[cfg(not(unix))]
    let _ = cmd;
}

/// Kill the process group led by `pid`: the timed-out child and everything it started that is
/// still in its group. A group already gone is not an error.
pub(crate) fn kill_group(pid: Option<u32>) {
    #[cfg(unix)]
    if let Some(pid) = pid
        .and_then(|p| i32::try_from(p).ok())
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
    #[cfg(not(unix))]
    let _ = pid;
}
