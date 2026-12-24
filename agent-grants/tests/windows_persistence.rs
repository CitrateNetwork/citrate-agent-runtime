//! Native Windows coverage for strict persisted grant roots.

#![cfg(windows)]

use citrate_agent_grants::{
    Access, Decision, FolderGrants, Grant, GrantError, GrantKind, GrantRequest, GrantScope,
    GrantState, Op, STATE_VERSION,
};
use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf, Prefix};
use tempfile::TempDir;

const T0: u64 = 1_790_000_000;

fn state_with_root(root: PathBuf) -> GrantState {
    GrantState {
        version: STATE_VERSION,
        next_id: 2,
        grants: vec![Grant {
            id: "g-1".into(),
            kind: GrantKind::Folder,
            root,
            access: Access::Read,
            scope: GrantScope::Subtree,
            granted_at: T0,
            expires_at: None,
            granted_by: "member".into(),
            reason: "read the project".into(),
            revoked_at: None,
        }],
    }
}

fn assert_verbatim_disk(path: &Path) {
    assert!(
        matches!(
            path.components().next(),
            Some(Component::Prefix(prefix))
                if matches!(prefix.kind(), Prefix::VerbatimDisk(_))
        ),
        "expected a VerbatimDisk path, got {}",
        path.display()
    );
}

fn assert_slash_free(path: &Path) {
    assert!(
        !path
            .as_os_str()
            .encode_wide()
            .any(|unit| unit == b'/' as u16),
        "expected a slash-free path, got {}",
        path.display()
    );
}

fn assert_denied(grants: &FolderGrants, path: &Path) {
    assert!(
        matches!(grants.check(path, Op::Read, T0), Decision::Denied { .. }),
        "expected {} to be denied",
        path.display()
    );
}

#[test]
fn verbatim_disk_state_loads_unchanged_and_enforces_boundaries() {
    let tmp = TempDir::new().expect("tempdir");
    let base = std::fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
    let root = base.join("granted");
    let child = root.join("child.txt");
    let sibling = base.join("sibling.txt");
    std::fs::create_dir(&root).expect("create granted directory");
    std::fs::write(&child, b"inside").expect("write child");
    std::fs::write(&sibling, b"outside").expect("write sibling");

    let root = std::fs::canonicalize(root).expect("canonicalize grant root");
    let child = std::fs::canonicalize(child).expect("canonicalize child");
    let sibling = std::fs::canonicalize(sibling).expect("canonicalize sibling");
    assert_verbatim_disk(&root);

    let grants = FolderGrants::from_state(state_with_root(root.clone()), &base, &base)
        .expect("load VerbatimDisk state");
    assert_eq!(grants.state().grants[0].root, root);

    match grants.check(&child, Op::Read, T0) {
        Decision::Allowed { .. } => {}
        Decision::Denied { reason } => panic!("existing child was denied: {reason}"),
    }
    assert_denied(&grants, &sibling);
    assert_denied(&grants, &root.join("..").join("sibling.txt"));
}

#[test]
fn ordinary_disk_grant_persists_and_reloads_slash_free_verbatim_root() {
    let tmp = TempDir::new().expect("tempdir");
    let ordinary_root = tmp.path().join("granted");
    let child = ordinary_root.join("child.txt");
    std::fs::create_dir(&ordinary_root).expect("create granted directory");
    std::fs::write(&child, b"inside").expect("write child");
    assert!(matches!(
        ordinary_root.components().next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_))
    ));

    let base = std::fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
    let mut grants = FolderGrants::new(&base, &base);
    grants
        .grant(
            GrantRequest::folder(&ordinary_root, Access::Read, "member", "read the project"),
            T0,
        )
        .expect("grant ordinary Disk root");
    let stored = grants.state().grants[0].root.clone();
    assert_verbatim_disk(&stored);
    assert_slash_free(&stored);

    let json = grants.to_json().expect("serialize state");
    let loaded = FolderGrants::from_json(&json, &base, &base).expect("reload state");
    assert_eq!(loaded.state().grants[0].root, stored);
    match loaded.check(&child, Op::Read, T0) {
        Decision::Allowed { canonical, .. } => assert_eq!(
            std::fs::read(canonical.as_path()).expect("read through allowed canonical path"),
            b"inside"
        ),
        Decision::Denied { reason } => panic!("existing child was denied: {reason}"),
    }
}

fn assert_structurally_rejected(name: &str, root: PathBuf, base: &Path) {
    match FolderGrants::from_state(state_with_root(root), base, base) {
        Err(GrantError::InvalidState(message)) => assert!(
            message.contains("not absolute and normalized"),
            "{name}: unexpected InvalidState message: {message}"
        ),
        other => panic!("{name}: expected structural InvalidState, got {other:?}"),
    }
}

#[test]
fn non_canonical_windows_roots_are_rejected_structurally() {
    let tmp = TempDir::new().expect("tempdir");
    let base = std::fs::canonicalize(tmp.path()).expect("canonicalize tempdir");

    let cur_dir = PathBuf::from(r".\persisted\root");
    assert!(matches!(
        cur_dir.components().next(),
        Some(Component::CurDir)
    ));

    let prefix_only_disk = PathBuf::from(r"\\?\C:");
    assert!(matches!(
        prefix_only_disk.components().next(),
        Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::VerbatimDisk(b'C'))
    ));

    let mut unpaired_utf16: Vec<u16> = r"\\?\C:\persisted\".encode_utf16().collect();
    unpaired_utf16.push(0xd800);
    let unpaired_utf16 = PathBuf::from(OsString::from_wide(&unpaired_utf16));

    let cases = [
        ("prefix-only VerbatimDisk", prefix_only_disk),
        ("ordinary Disk", PathBuf::from(r"C:\persisted\root")),
        (
            "ordinary UNC",
            PathBuf::from(r"\\server\share\persisted\root"),
        ),
        (
            "drive-relative VerbatimDisk",
            PathBuf::from(r"\\?\C:persisted\root"),
        ),
        ("root-relative", PathBuf::from(r"\persisted\root")),
        ("CurDir", cur_dir),
        ("ParentDir", PathBuf::from(r"..\persisted\root")),
        ("DeviceNS", PathBuf::from(r"\\.\COM42")),
        ("generic Verbatim", PathBuf::from(r"\\?\persisted\root")),
        (
            "Verbatim GLOBALROOT",
            PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolume1\persisted"),
        ),
        (
            "mixed-separator VerbatimDisk",
            PathBuf::from(r"\\?\C:/persisted\root"),
        ),
        (
            "mixed-separator VerbatimUNC",
            PathBuf::from(r"\\?\UNC\server\share/persisted"),
        ),
        ("empty VerbatimUNC server", PathBuf::from(r"\\?\UNC\\share")),
        ("empty VerbatimUNC share", PathBuf::from(r"\\?\UNC\server\")),
        ("dot VerbatimUNC server", PathBuf::from(r"\\?\UNC\.\share")),
        (
            "dotdot VerbatimUNC server",
            PathBuf::from(r"\\?\UNC\..\share"),
        ),
        ("dot VerbatimUNC share", PathBuf::from(r"\\?\UNC\server\.")),
        (
            "dotdot VerbatimUNC share",
            PathBuf::from(r"\\?\UNC\server\.."),
        ),
        (
            "duplicate VerbatimDisk separator",
            PathBuf::from(r"\\?\C:\\persisted\root"),
        ),
        (
            "duplicate VerbatimUNC separator",
            PathBuf::from(r"\\?\UNC\server\share\\persisted"),
        ),
        (
            "duplicate VerbatimUNC root separator",
            PathBuf::from(r"\\?\UNC\server\share\\"),
        ),
        (
            "trailing VerbatimDisk separator",
            PathBuf::from(r"\\?\C:\persisted\root\"),
        ),
        (
            "trailing VerbatimUNC separator",
            PathBuf::from(r"\\?\UNC\server\share\persisted\"),
        ),
        (
            "VerbatimDisk traversal",
            PathBuf::from(r"\\?\C:\persisted\..\root"),
        ),
        (
            "VerbatimUNC traversal",
            PathBuf::from(r"\\?\UNC\server\share\persisted\..\root"),
        ),
        ("embedded NUL", PathBuf::from("\\\\?\\C:\\persisted\0root")),
        ("unpaired UTF-16", unpaired_utf16),
        ("relative", PathBuf::from(r"persisted\root")),
    ];

    for (name, root) in cases {
        assert_structurally_rejected(name, root, &base);
    }
}
