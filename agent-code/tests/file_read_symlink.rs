//! Unix file reads must use the workspace descriptor policy, including refusal
//! of symlinks whose targets remain within the workspace.
#![cfg(unix)]

use citrate_agent_code::tools::FileRead;
use citrate_agent_core::tool::{AgentTool, ToolContext};
use std::os::unix::fs::symlink;

fn context(root: &std::path::Path) -> ToolContext {
    ToolContext {
        session_id: "file-read-symlink-test".into(),
        wallet_address: None,
        chain_id: 40204,
        workspace_dir: root.to_str().expect("utf8 temp path").into(),
    }
}

#[tokio::test]
async fn refuses_final_symlink_even_when_target_is_inside_workspace() {
    let temp = tempfile::tempdir().expect("temp tree");
    std::fs::write(temp.path().join("real.txt"), "inside").expect("file");
    symlink("real.txt", temp.path().join("link.txt")).expect("symlink");
    let result = FileRead
        .execute(
            serde_json::json!({"path":"link.txt"}),
            &context(temp.path()),
        )
        .await;
    assert!(result.is_err() || !result.expect("result").success);
}

#[tokio::test]
async fn refuses_intermediate_symlink_even_when_target_is_inside_workspace() {
    let temp = tempfile::tempdir().expect("temp tree");
    std::fs::create_dir(temp.path().join("real")).expect("dir");
    std::fs::write(temp.path().join("real/data.txt"), "inside").expect("file");
    symlink("real", temp.path().join("link")).expect("symlink");
    let result = FileRead
        .execute(
            serde_json::json!({"path":"link/data.txt"}),
            &context(temp.path()),
        )
        .await;
    assert!(result.is_err() || !result.expect("result").success);
}

#[tokio::test]
async fn regular_file_still_reads() {
    let temp = tempfile::tempdir().expect("temp tree");
    std::fs::write(temp.path().join("data.txt"), "inside").expect("file");
    let result = FileRead
        .execute(
            serde_json::json!({"path":"data.txt"}),
            &context(temp.path()),
        )
        .await
        .expect("read");
    assert!(result.success);
    assert!(result.output.contains("inside"));
}

#[tokio::test]
async fn refuses_hard_link_with_an_outside_name() {
    let temp = tempfile::tempdir().expect("temp tree");
    let ws = temp.path().join("ws");
    std::fs::create_dir(&ws).expect("workspace");
    let outside = temp.path().join("outside.txt");
    std::fs::write(&outside, "outside").expect("outside file");
    std::fs::hard_link(&outside, ws.join("link.txt")).expect("hard link");
    let result = FileRead
        .execute(serde_json::json!({"path":"link.txt"}), &context(&ws))
        .await;
    assert!(result.is_err() || !result.expect("result").success);
}

#[tokio::test]
async fn refuses_absolute_path_outside_workspace() {
    let temp = tempfile::tempdir().expect("temp tree");
    let ws = temp.path().join("ws");
    std::fs::create_dir(&ws).expect("workspace");
    let outside = temp.path().join("outside.txt");
    std::fs::write(&outside, "outside").expect("outside file");
    let result = FileRead
        .execute(serde_json::json!({"path":outside}), &context(&ws))
        .await;
    assert!(result.is_err() || !result.expect("result").success);
}
