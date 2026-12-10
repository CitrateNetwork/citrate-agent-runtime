//! What the Windows agent sandbox refuses in this version, and how a refusal reads (L2-WP11b,
//! lead decision (c) for 0.6.0).
//!
//! A capability-less AppContainer cannot open the null device (`NUL`). git opens it at every
//! start, and so do tools that discard a child's output (Rust `Stdio::null()`, Node
//! `stdio: 'ignore'`, Python `subprocess.DEVNULL`). So on Windows in this version git runs in Core
//! only, and a sandboxed tool that needs git or the null device gets one clear, visible refusal,
//! [`NEEDS_GIT_OR_NULL_DEVICE`], instead of a cryptic failure:
//!
//! - **Before launch**: an agent program that is git itself ([`is_git_program`]) is refused.
//! - **Inside the container**: the backend can put a stand-in named `git.exe` first on the
//!   agent's `PATH` (the `citrate-sandbox-refuse` program, see `WindowsLimits::refusal_shim`).
//!   A tool that starts git by name gets this message on its standard error and exit code
//!   [`REFUSED_EXIT_CODE`].
//! - **After the fact**: [`null_device_failure`] recognises the standard error of a program that
//!   failed to open the null device (git's own message, or a message naming `NUL` together with
//!   an access-denied error), so the caller can show the refusal in place of that output. A tool
//!   that fails without naming the null device is not recognised; its own error is shown.
//!
//! This module is compiled on every platform so Core and its tests can use the same text.

use std::path::Path;

/// The refusal a member sees when a sandboxed tool needs git or the null device on Windows.
pub const NEEDS_GIT_OR_NULL_DEVICE: &str = "This tool needs git or the null device, which is not available inside the Windows sandbox in this version";

/// The exit code of the in-container stand-in for git (`citrate-sandbox-refuse`).
pub const REFUSED_EXIT_CODE: i32 = 126;

/// The file name the stand-in takes inside the sandbox, so a tool that starts git by name finds
/// it first on `PATH`.
pub const GIT_STAND_IN_NAME: &str = "git.exe";

/// Whether `program` is git itself: its file name, ignoring ASCII case and a `.exe`, `.cmd`,
/// `.bat` or `.com` extension, is `git` or starts with `git-` (git's own helpers such as
/// `git-remote-https`, and git extensions such as `git-lfs`, which run git).
pub fn is_git_program(program: &Path) -> bool {
    let Some(name) = program.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    let stem = [".exe", ".cmd", ".bat", ".com"]
        .iter()
        .find_map(|ext| name.strip_suffix(ext))
        .unwrap_or(&name);
    stem == "git" || stem.starts_with("git-")
}

/// Whether `stderr` is the output of a program that could not open the null device inside the
/// sandbox: git's `could not open '/dev/null'`, or a line naming the null device (`NUL`,
/// `\\.\NUL`, `/dev/null`) together with an access-denied error (`Access is denied`,
/// `Permission denied`, `os error 5`, `EACCES`, `EPERM`). Case is ignored.
pub fn null_device_failure(stderr: &[u8]) -> bool {
    let text = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    if text.contains("could not open '/dev/null'") {
        return true;
    }
    const DENIED: &[&str] = &[
        "access is denied",
        "permission denied",
        "os error 5)",
        "eacces",
        "eperm",
    ];
    text.lines()
        .any(|line| names_null_device(line) && DENIED.iter().any(|d| line.contains(d)))
}

/// Whether a lowercased line names the null device as a path: `/dev/null`, `\\.\nul`, or `nul`
/// quoted or standing alone (not inside a longer word such as `null` or `annul`).
fn names_null_device(line: &str) -> bool {
    if line.contains("/dev/null") || line.contains(r"\\.\nul") {
        return true;
    }
    let b = line.as_bytes();
    let word = |i: usize| i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_');
    line.match_indices("nul").any(|(i, _)| {
        let end = i + 3;
        (i == 0 || !word(i - 1)) && !word(end)
    })
}

/// The refusal to show in place of a finished program's standard error, when that output is a
/// null-device failure ([`null_device_failure`]).
pub fn refusal_for(stderr: &[u8]) -> Option<&'static str> {
    null_device_failure(stderr).then_some(NEEDS_GIT_OR_NULL_DEVICE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn git_and_its_helpers_are_git_programs() {
        for p in [
            r"C:\Program Files\Git\cmd\git.exe",
            r"C:\Program Files\Git\cmd\GIT.EXE",
            r"C:\Program Files\Git\mingw64\libexec\git-core\git-remote-https.exe",
            r"C:\tools\git-lfs.exe",
            r"C:\x\git.cmd",
            "/usr/bin/git",
            "git",
        ] {
            let p = PathBuf::from(p.replace('\\', std::path::MAIN_SEPARATOR_STR));
            assert!(is_git_program(&p), "{} is git", p.display());
        }
    }

    #[test]
    fn other_programs_are_not_git_programs() {
        for p in [
            r"C:\x\gitk.exe",
            r"C:\x\digit.exe",
            r"C:\x\node.exe",
            r"C:\x\gitignore-tool.exe",
            r"C:\x\agit.exe",
            "",
        ] {
            let p = PathBuf::from(p.replace('\\', std::path::MAIN_SEPARATOR_STR));
            assert!(!is_git_program(&p), "{} is not git", p.display());
        }
    }

    #[test]
    fn gits_null_device_failure_is_recognised() {
        // Measured on windows-2022 and windows-2025: git inside a capability-less AppContainer.
        let git = b"fatal: could not open '/dev/null' for reading and writing: Permission denied\n";
        assert!(null_device_failure(git));
        assert_eq!(refusal_for(git), Some(NEEDS_GIT_OR_NULL_DEVICE));
    }

    #[test]
    fn a_message_naming_the_null_device_with_access_denied_is_recognised() {
        for s in [
            "PermissionError: [Errno 13] Permission denied: 'nul'",
            r"cannot open \\.\NUL: Access is denied. (os error 5)",
            "Error: EPERM: operation not permitted, open 'NUL'",
            "open NUL: Access is denied.",
            // Measured on windows-2022 and windows-2025: Rust's Stdio::null() inside the container.
            "failed to open NUL device for child stdin: Access is denied. (os error 5)",
        ] {
            assert!(null_device_failure(s.as_bytes()), "{s}");
        }
    }

    #[test]
    fn other_failures_are_not_null_device_failures() {
        for s in [
            "",
            "fatal: not a git repository (or any of the parent directories): .git",
            "Access is denied.",
            "error: value is null: Permission denied",
            "annulled: access is denied",
            "nul: file not found",
            "Error: connect EACCES 1.1.1.1:443",
        ] {
            assert!(!null_device_failure(s.as_bytes()), "{s}");
            assert_eq!(refusal_for(s.as_bytes()), None);
        }
    }

    #[test]
    fn the_refusal_says_what_is_missing_and_where() {
        assert!(NEEDS_GIT_OR_NULL_DEVICE.contains("git"));
        assert!(NEEDS_GIT_OR_NULL_DEVICE.contains("null device"));
        assert!(NEEDS_GIT_OR_NULL_DEVICE.contains("Windows sandbox"));
        assert!(NEEDS_GIT_OR_NULL_DEVICE.contains("in this version"));
    }
}
