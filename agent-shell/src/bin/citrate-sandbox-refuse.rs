//! The stand-in the Windows agent sandbox puts first on the agent's `PATH` as `git.exe` (L2-WP11b,
//! lead decision (c) for 0.6.0): git cannot run inside the sandbox in this version, so a tool that
//! starts git by name gets one clear refusal on its standard error instead of git's own failure.
//! It reads nothing, writes nothing but that line, and opens no file.

use citrate_agent_shell::windows_refusal::{NEEDS_GIT_OR_NULL_DEVICE, REFUSED_EXIT_CODE};
use std::io::Write;

fn main() {
    let _ = writeln!(std::io::stderr(), "{NEEDS_GIT_OR_NULL_DEVICE}");
    std::process::exit(REFUSED_EXIT_CODE);
}
