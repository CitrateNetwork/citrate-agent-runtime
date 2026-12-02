//! SearchCode may read only single-link regular files reached through Unix
//! workspace descriptors. These cases call the real AgentTool entry point.
#![cfg(unix)]

use citrate_agent_code::tools::SearchCode;
use citrate_agent_core::tool::{AgentTool, ToolContext};
use std::os::unix::fs::symlink;

fn context(root: &std::path::Path) -> ToolContext {
    ToolContext {
        session_id: "search-code-symlink-test".into(),
        wallet_address: None,
        chain_id: 40204,
        workspace_dir: root.to_str().expect("utf8 temporary path").into(),
    }
}

#[tokio::test]
async fn explicit_file_symlink_inside_workspace_is_refused() {
    let temp = tempfile::tempdir().expect("temp tree");
    std::fs::write(temp.path().join("real.txt"), "NEEDLE\n").expect("real file");
    symlink("real.txt", temp.path().join("link.txt")).expect("symlink");
    let result = SearchCode
        .execute(
            serde_json::json!({"pattern":"NEEDLE","path":"link.txt"}),
            &context(temp.path()),
        )
        .await;
    assert!(result.is_err() || !result.expect("result").success);
}

#[tokio::test]
async fn explicit_directory_symlink_inside_workspace_is_refused() {
    let temp = tempfile::tempdir().expect("temp tree");
    std::fs::create_dir(temp.path().join("real")).expect("dir");
    std::fs::write(temp.path().join("real/data.txt"), "NEEDLE\n").expect("real file");
    symlink("real", temp.path().join("link")).expect("symlink");
    let result = SearchCode
        .execute(
            serde_json::json!({"pattern":"NEEDLE","path":"link"}),
            &context(temp.path()),
        )
        .await;
    assert!(result.is_err() || !result.expect("result").success);
}

#[tokio::test]
async fn hard_link_to_outside_file_is_skipped() {
    let temp = tempfile::tempdir().expect("temp tree");
    let ws = temp.path().join("ws");
    std::fs::create_dir(&ws).expect("ws");
    let outside = temp.path().join("outside.txt");
    std::fs::write(&outside, "NEEDLE\n").expect("outside file");
    std::fs::hard_link(&outside, ws.join("link.txt")).expect("hard link");
    let result = SearchCode
        .execute(serde_json::json!({"pattern":"NEEDLE"}), &context(&ws))
        .await
        .expect("search");
    assert_eq!(result.data.expect("data")["total_matches"], 0);
}

#[tokio::test]
async fn regular_file_still_searches_with_line_number() {
    let temp = tempfile::tempdir().expect("temp tree");
    std::fs::write(temp.path().join("data.rs"), "first\nNEEDLE\n").expect("file");
    let result = SearchCode
        .execute(
            serde_json::json!({"pattern":"NEEDLE"}),
            &context(temp.path()),
        )
        .await
        .expect("search");
    assert!(result.success);
    assert!(result.output.contains("data.rs:2:NEEDLE"));
}
