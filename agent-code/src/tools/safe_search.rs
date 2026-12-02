//! Descriptor-confined Unix traversal for SearchCode.
//!
//! Data source: the local filesystem. Every directory is enumerated from an
//! opened descriptor, and every candidate is opened with `O_NOFOLLOW` and
//! checked against the canonical workspace before its bytes can be searched.

use super::safe_write::{resolve_for_search, WorkspacePath};
use citrate_agent_core::error::AgentError;
use rustix::fs::{fstat, openat, Dir, FileType, Mode, OFlags};
use rustix::io::Errno;
use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

fn fail(msg: impl Into<String>) -> AgentError {
    AgentError::ExecutionFailed(msg.into())
}

fn fd_inside(fd: &OwnedFd, root: &Path) -> Result<bool, AgentError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        let path = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
            .map_err(|e| fail(format!("cannot confirm opened search path: {e}")))?;
        Ok(path.starts_with(root))
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        let path = rustix::fs::getpath(fd)
            .map_err(|e| fail(format!("cannot confirm opened search path: {e}")))?;
        Ok(Path::new(OsStr::from_bytes(path.as_bytes())).starts_with(root))
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )))]
    {
        let _ = (fd, root);
        Err(fail("cannot confirm opened search path on this platform"))
    }
}

fn open_child(dir: &OwnedFd, name: &OsStr) -> Result<OwnedFd, Errno> {
    openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
}

fn checked_type(fd: &OwnedFd, root: &Path) -> Result<FileType, AgentError> {
    let stat = fstat(fd).map_err(|e| fail(format!("cannot stat opened search path: {e}")))?;
    let kind = FileType::from_raw_mode(stat.st_mode);
    if kind == FileType::RegularFile && stat.st_nlink != 1 {
        return Err(fail(
            "refusing to search a file with more than one hard link",
        ));
    }
    if !fd_inside(fd, root)? {
        return Err(fail("opened search path moved outside workspace"));
    }
    Ok(kind)
}

pub(crate) struct SearchWalker {
    root: PathBuf,
    dirs: Vec<(Dir, PathBuf)>,
    one_file: Option<(PathBuf, File)>,
}

impl SearchWalker {
    pub(crate) fn new(workspace: &str, path: &str) -> Result<Self, AgentError> {
        let wp = resolve_for_search(workspace, path)?;
        let mut fd = openat(
            rustix::fs::CWD,
            wp.root.as_path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| fail(format!("invalid workspace: {e}")))?;
        let mut names = wp.rel.iter().peekable();
        while let Some(name) = names.next() {
            let next = open_child(&fd, name).map_err(|e| {
                if e == Errno::LOOP || e == Errno::MLINK || e == Errno::NOTDIR {
                    fail("refusing to search through a symbolic link")
                } else {
                    fail(format!("invalid search path: {e}"))
                }
            })?;
            if names.peek().is_some() && checked_type(&next, &wp.root)? != FileType::Directory {
                return Err(fail("search path component is not a directory"));
            }
            fd = next;
        }
        Self::from_target(wp, fd)
    }

    fn from_target(wp: WorkspacePath, fd: OwnedFd) -> Result<Self, AgentError> {
        let kind = checked_type(&fd, &wp.root)?;
        let mut result = Self {
            root: wp.root,
            dirs: Vec::new(),
            one_file: None,
        };
        match kind {
            FileType::Directory => {
                let dir = Dir::read_from(&fd)
                    .map_err(|e| fail(format!("cannot list search directory: {e}")))?;
                result.dirs.push((dir, wp.rel));
            }
            FileType::RegularFile => result.one_file = Some((wp.rel, File::from(fd))),
            _ => return Err(fail("search path is not a regular file or directory")),
        }
        Ok(result)
    }

    pub(crate) fn next_file(
        &mut self,
        extension: Option<&str>,
        deadline: Instant,
    ) -> Result<Option<(PathBuf, File)>, AgentError> {
        if let Some((path, file)) = self.one_file.take() {
            return Ok(extension_matches(&path, extension).then_some((path, file)));
        }
        while let Some((dir, rel)) = self.dirs.last_mut() {
            if Instant::now() >= deadline {
                return Err(AgentError::Timeout(30_000));
            }
            let entry = match dir.read() {
                Some(Ok(entry)) => entry,
                Some(Err(e)) => return Err(fail(format!("cannot list search directory: {e}"))),
                None => {
                    self.dirs.pop();
                    continue;
                }
            };
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            if name == OsStr::new(".") || name == OsStr::new("..") {
                continue;
            }
            let path = rel.join(name);
            let fd = match openat(
                dir.fd()
                    .map_err(|e| fail(format!("invalid directory descriptor: {e}")))?,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(e) if e == Errno::LOOP || e == Errno::MLINK || e == Errno::NOENT => continue,
                Err(e) => return Err(fail(format!("cannot open search entry: {e}"))),
            };
            #[cfg(test)]
            tests::after_entry_open();
            let stat = fstat(&fd).map_err(|e| fail(format!("cannot stat search entry: {e}")))?;
            let kind = FileType::from_raw_mode(stat.st_mode);
            if kind == FileType::RegularFile && stat.st_nlink != 1 {
                continue;
            }
            if !fd_inside(&fd, &self.root)? {
                return Err(fail("opened search entry moved outside workspace"));
            }
            if kind == FileType::Directory {
                if ["target", "node_modules", ".git"]
                    .iter()
                    .any(|excluded| name == OsStr::new(excluded))
                {
                    continue;
                }
                let child = Dir::read_from(&fd)
                    .map_err(|e| fail(format!("cannot list search directory: {e}")))?;
                self.dirs.push((child, path));
            } else if kind == FileType::RegularFile && extension_matches(&path, extension) {
                return Ok(Some((path, File::from(fd))));
            }
        }
        Ok(None)
    }
}

fn extension_matches(path: &Path, extension: Option<&str>) -> bool {
    extension.is_none_or(|ext| path.extension() == Some(OsStr::new(ext)))
}

#[cfg(test)]
mod tests {
    use super::SearchWalker;
    use std::cell::RefCell;
    use std::time::{Duration, Instant};

    type Hook = Box<dyn FnOnce()>;
    thread_local! {
        static AFTER_ENTRY_OPEN: RefCell<Option<Hook>> = RefCell::new(None);
    }

    pub(super) fn after_entry_open() {
        if let Some(hook) = AFTER_ENTRY_OPEN.with(|cell| cell.borrow_mut().take()) {
            hook();
        }
    }

    #[test]
    fn moving_an_open_directory_outside_workspace_fails_closed() {
        let temp = tempfile::tempdir().expect("temp tree");
        let workspace = temp.path().join("ws");
        let source = workspace.join("inner");
        let outside = temp.path().join("moved-outside");
        std::fs::create_dir(&workspace).expect("workspace");
        std::fs::create_dir(&source).expect("inner");
        std::fs::write(source.join("secret.txt"), "NEEDLE").expect("file");
        let mut walker = SearchWalker::new(workspace.to_str().expect("utf8"), ".").expect("walker");
        AFTER_ENTRY_OPEN.with(|cell| {
            *cell.borrow_mut() = Some(Box::new(move || {
                std::fs::rename(&source, &outside).expect("move directory outside");
            }));
        });
        let result = walker.next_file(None, Instant::now() + Duration::from_secs(5));
        assert!(result.is_err(), "moved directory must not be searched");
    }
}
