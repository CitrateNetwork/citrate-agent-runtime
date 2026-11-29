//! The OS sandbox around a whole agent process (L2-WP09): not one allowlisted command, but a
//! coding agent (Hermes, Codex, Claude Agent and the rest) that runs for a whole session.
//!
//! What the agent process gets ([`AgentSandboxSpec`]):
//!
//! - **Writes** only in the session worktree, its scratch HOME, the harness's own state folders,
//!   and (for a git worktree) the worktree's admin folder in the shared repository
//!   (`<repo>/.git/worktrees/<id>`, where git keeps this session's index and HEAD).
//! - **Reads** of those, the system and toolchain folders a program needs to start
//!   ([`crate::sandbox::MACOS_SYSTEM_READ`], [`crate::sandbox::LINUX_SYSTEM_READ`]), the extra read
//!   roots the caller names (the harness install, toolchains), and the shared git folder
//!   (`<repo>/.git`), read only.
//! - **Never**: the member's other files, the keychain, the wallet vault, node data or Citrate app
//!   data. Reads are default-deny, so those are out of reach unless they sit inside an allowed
//!   root; the caller lists them as deny roots anyway and they are denied (or masked) on top of
//!   every allow, so a deny root inside a read root stays unreadable.
//! - **No network** of any kind (the allowlisted egress proxy is L2-WP10).
//!
//! Protections inside the writable folders, on top of the allows (the same ones the per-command
//! runner enforces, `crate::sandbox`, and the Windows ADR names for L2-WP11b):
//!
//! - The worktree's `.git` (the pointer file of a git worktree, or a folder) cannot be written,
//!   replaced, moved or linked over: a pointer aimed at an agent-made git folder would make Core's
//!   own git (outside the sandbox) read agent-written config. On macOS no `.git` anywhere in the
//!   worktree can be written (case-insensitively), so the agent cannot `git init` there either.
//! - The admin folder's `commondir`, `gitdir`, `config.worktree` and `locked` cannot be written.
//! - The shared git folder is read only: its config, hooks, refs and objects included. A git
//!   commit inside the sandbox therefore fails; the session's changes stay in the worktree for
//!   Core to review and keep at close (L1-WP04).
//! - No hook file other than git's own `*.sample` files, and no removing, moving or linking over
//!   a hooks folder, anywhere in the writable folders.
//! - `.env*` files are neither readable nor writable, except `.env.example` and `.env.sample`
//!   (macOS: at any depth and in any letter case; Linux: the ones at the top of the worktree when
//!   the session starts are masked).
//!
//! Backends: macOS Seatbelt (`sandbox-exec`, a `(deny default)` profile with every path passed
//! as a `-D` parameter, never spliced into the profile text) and Linux bubblewrap (fresh
//! namespaces with networking unshared, a new session so the agent cannot push input into a
//! terminal, `--die-with-parent`, and only the session folders bound writable). Windows has no
//! backend until L2-WP11b (AppContainer, ADR-2026-11-28): `agent_command` is never reached
//! there because [`crate::sandbox::detect`] reports the backend unavailable.
//!
//! Every check in [`AgentSandboxSpec::validate`] runs before anything starts; a spec that fails
//! one is refused (fail closed).
//!
//! This part holds the spec and its checks. The Seatbelt and bubblewrap backends that enforce it
//! (`agent_command`) follow in the next part; nothing calls this module yet.

use crate::sandbox::{Backend, SandboxSummary};
use std::path::{Component, Path, PathBuf};

/// A git worktree's link to the shared repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitLink {
    /// The shared git folder (`<repo>/.git`): readable, never writable.
    pub common_dir: PathBuf,
    /// This worktree's admin folder (`<common_dir>/worktrees/<id>`): writable, except the files
    /// that point git elsewhere.
    pub admin_dir: PathBuf,
}

/// Everything the sandbox needs for one agent process. Every path is absolute and canonical.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSandboxSpec {
    /// The session worktree (or the session folder when there is no git): writable.
    pub worktree: PathBuf,
    /// Set when `worktree` is a git worktree of a shared repository.
    pub git: Option<GitLink>,
    /// The session's scratch HOME and TMPDIR: writable.
    pub scratch_home: PathBuf,
    /// The harness's own state folders (for example a `CODEX_HOME`): writable.
    pub state_dirs: Vec<PathBuf>,
    /// Folders (or files) beyond the system set the agent may read: its install, toolchains.
    pub read_roots: Vec<PathBuf>,
    /// Folders (or files) that are never readable or writable, even inside another root:
    /// Citrate app data, the wallet vault, node data, the keychain. They need not exist.
    pub deny_roots: Vec<PathBuf>,
    /// Where the agent starts: inside `worktree`.
    pub cwd: PathBuf,
}

fn is_canonical_existing(p: &Path) -> bool {
    p.is_absolute() && std::fs::canonicalize(p).map(|c| c == p).unwrap_or(false)
}

/// Absolute, no `.` or `..` parts, and not the file system root.
fn is_plain_absolute(p: &Path) -> bool {
    p.is_absolute()
        && p.parent().is_some()
        && p.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

fn within(p: &Path, root: &Path) -> bool {
    p.starts_with(root)
}

impl AgentSandboxSpec {
    /// The folders the agent may write, in bind order.
    pub fn write_roots(&self) -> Vec<PathBuf> {
        let mut w = Vec::new();
        if let Some(g) = &self.git {
            w.push(g.admin_dir.clone());
        }
        w.push(self.worktree.clone());
        w.push(self.scratch_home.clone());
        w.extend(self.state_dirs.iter().cloned());
        w
    }

    /// Refuses a spec the sandbox cannot enforce as described. Runs before anything starts.
    pub fn validate(&self) -> Result<(), String> {
        let named = |what: &str, p: &Path| format!("{what} {}", p.display());
        let mut dirs: Vec<(&str, &Path)> = vec![
            ("the worktree", self.worktree.as_path()),
            ("the scratch HOME", self.scratch_home.as_path()),
            ("the start folder", self.cwd.as_path()),
        ];
        for s in &self.state_dirs {
            dirs.push(("the harness state folder", s.as_path()));
        }
        if let Some(g) = &self.git {
            dirs.push(("the shared git folder", g.common_dir.as_path()));
            dirs.push(("the worktree admin folder", g.admin_dir.as_path()));
        }
        for (what, p) in &dirs {
            if !is_plain_absolute(p) || !is_canonical_existing(p) || !p.is_dir() {
                return Err(format!(
                    "refused: {} must be an existing, absolute, canonical folder",
                    named(what, p)
                ));
            }
        }
        for r in &self.read_roots {
            if !is_plain_absolute(r) || !is_canonical_existing(r) {
                return Err(format!(
                    "refused: {} must exist and be absolute and canonical (not the root folder)",
                    named("the read root", r)
                ));
            }
        }
        for d in &self.deny_roots {
            if !is_plain_absolute(d) {
                return Err(format!(
                    "refused: {} must be absolute (not the root folder)",
                    named("the denied folder", d)
                ));
            }
            if d.exists() && !is_canonical_existing(d) {
                return Err(format!(
                    "refused: {} must be canonical",
                    named("the denied folder", d)
                ));
            }
        }
        if !within(&self.cwd, &self.worktree) {
            return Err("refused: the agent must start inside its worktree".to_string());
        }
        let writes = self.write_roots();
        for w in &writes {
            if let Some(d) = self.deny_roots.iter().find(|d| within(w, d)) {
                return Err(format!(
                    "refused: the writable folder {} is inside the denied folder {}",
                    w.display(),
                    d.display()
                ));
            }
        }
        for r in &self.read_roots {
            if let Some(d) = self.deny_roots.iter().find(|d| within(r, d)) {
                return Err(format!(
                    "refused: the read root {} is inside the denied folder {}",
                    r.display(),
                    d.display()
                ));
            }
        }
        if let Some(g) = &self.git {
            let worktrees = g.common_dir.join("worktrees");
            if g.admin_dir.parent() != Some(worktrees.as_path()) {
                return Err(format!(
                    "refused: the worktree admin folder must be a folder of {}",
                    worktrees.display()
                ));
            }
            for w in writes.iter().filter(|w| **w != g.admin_dir) {
                if within(&g.common_dir, w) || within(w, &g.common_dir) {
                    return Err(format!(
                        "refused: the writable folder {} overlaps the shared git folder {}",
                        w.display(),
                        g.common_dir.display()
                    ));
                }
            }
            check_pointer(&self.worktree, &g.admin_dir)?;
        }
        Ok(())
    }

    /// The environment the agent's HOME, temp and XDG folders come from (all in the scratch
    /// HOME). The caller clears the rest and adds the harness's own variables.
    pub fn base_env(&self) -> Vec<(&'static str, PathBuf)> {
        let h = &self.scratch_home;
        vec![
            ("HOME", h.clone()),
            ("TMPDIR", h.clone()),
            ("XDG_CONFIG_HOME", h.join(".config")),
            ("XDG_CACHE_HOME", h.join(".cache")),
            ("XDG_DATA_HOME", h.join(".local/share")),
            ("XDG_STATE_HOME", h.join(".local/state")),
        ]
    }

    /// What the sandbox is, for the launch record and the approval surfaces.
    pub fn summary(&self, backend: &Backend) -> SandboxSummary {
        let mut w = self.write_roots();
        w.retain(|p| *p != self.scratch_home);
        let mut r = self.read_roots.clone();
        if let Some(g) = &self.git {
            r.push(g.common_dir.clone());
        }
        SandboxSummary::enforced(backend, &w, &r)
    }
}

/// The worktree's `.git` must be a plain file that points at `admin` (absolute or relative).
fn check_pointer(worktree: &Path, admin: &Path) -> Result<(), String> {
    let ptr = worktree.join(".git");
    let meta = std::fs::symlink_metadata(&ptr)
        .map_err(|e| format!("refused: cannot read the worktree's .git pointer: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("refused: the worktree's .git must be a plain pointer file".to_string());
    }
    let text = std::fs::read_to_string(&ptr)
        .map_err(|e| format!("refused: cannot read the worktree's .git pointer: {e}"))?;
    let target = text
        .trim_end_matches(['\n', '\r'])
        .strip_prefix("gitdir: ")
        .ok_or("refused: the worktree's .git pointer is not a gitdir line")?;
    let resolved = std::fs::canonicalize(worktree.join(target))
        .map_err(|e| format!("refused: the worktree's .git pointer does not resolve: {e}"))?;
    if resolved != admin {
        return Err("refused: the worktree's .git points at another git folder".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn plain_absolute_refuses_root_and_dot_parts() {
        assert!(!is_plain_absolute(Path::new("/")));
        assert!(!is_plain_absolute(Path::new("/a/../b")));
        assert!(!is_plain_absolute(Path::new("a/b")));
        assert!(is_plain_absolute(Path::new("/a/b")));
    }
}
