//! A timed-out tool call must not leave a child running with a removed scratch HOME.
#![cfg(target_os = "linux")]

use citrate_agent_code::tools::ShellExec;
use citrate_agent_core::error::AgentError;
use citrate_agent_core::tool::{AgentTool, ToolContext};
use std::time::Duration;

fn running(pid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    // A zombie is no longer executing, but the runtime should reap it soon.
    stat.rsplit_once(") ")
        .and_then(|(_, tail)| tail.chars().next())
        .is_some_and(|state| state != 'Z')
}

#[tokio::test]
async fn shell_exec_timeout_stops_the_child_before_returning() {
    let ws = tempfile::tempdir().expect("private workspace");
    let script = ws.path().join("linger.py");
    let pidfile = ws.path().join("child.pid");
    std::fs::write(
        &script,
        "import os,sys,time\nwith open(sys.argv[1], 'w') as f:\n f.write(str(os.getpid()))\n f.flush()\ntime.sleep(30)\n",
    )
    .expect("write fixture");
    let ctx = ToolContext {
        session_id: "timeout-child-test".into(),
        wallet_address: None,
        chain_id: 40204,
        workspace_dir: ws.path().to_str().expect("UTF-8 workspace").into(),
    };
    let command = format!("python3 {} {}", script.display(), pidfile.display());
    let result = ShellExec
        .execute(
            serde_json::json!({"command": command, "timeout_ms": 1500}),
            &ctx,
        )
        .await;
    assert!(
        matches!(result, Err(AgentError::Timeout(1500))),
        "{result:?}"
    );
    let pid: u32 = std::fs::read_to_string(&pidfile)
        .expect("child reached fixture")
        .parse()
        .expect("PID");
    // Give the runtime up to 2 s to reap. Record survival BEFORE the cleanup kill: killing first
    // and then asserting made the test pass on code that leaves the process running.
    let mut survived = true;
    for _ in 0..40 {
        if !running(pid) {
            survived = false;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Clean up the baseline failure rather than leaving a process behind.
    let _ = std::process::Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status();
    assert!(!survived, "timed-out child {pid} survived tool return");
}

#[tokio::test]
async fn shell_exec_timeout_stops_the_grandchildren_too() {
    // The tool's child starts its own child (a grandchild of the tool) and keeps running: a
    // timeout must stop the whole process group, not only the direct child.
    let ws = tempfile::tempdir().expect("private workspace");
    let script = ws.path().join("spawner.py");
    let pidfile = ws.path().join("grandchild.pid");
    std::fs::write(
        &script,
        "import subprocess,sys,time\np = subprocess.Popen(['sleep', '30'])\nwith open(sys.argv[1], 'w') as f:\n f.write(str(p.pid))\n f.flush()\ntime.sleep(30)\n",
    )
    .expect("write fixture");
    let ctx = ToolContext {
        session_id: "timeout-grandchild-test".into(),
        wallet_address: None,
        chain_id: 40204,
        workspace_dir: ws.path().to_str().expect("UTF-8 workspace").into(),
    };
    let command = format!("python3 {} {}", script.display(), pidfile.display());
    let result = ShellExec
        .execute(
            serde_json::json!({"command": command, "timeout_ms": 1500}),
            &ctx,
        )
        .await;
    assert!(
        matches!(result, Err(AgentError::Timeout(1500))),
        "{result:?}"
    );
    let pid: u32 = std::fs::read_to_string(&pidfile)
        .expect("grandchild started")
        .parse()
        .expect("PID");
    // Give the runtime up to 2 s to reap. Record survival BEFORE the cleanup kill: killing first
    // and then asserting made the test pass on code that leaves the process running.
    let mut survived = true;
    for _ in 0..40 {
        if !running(pid) {
            survived = false;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = std::process::Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status();
    assert!(!survived, "the timed-out tool's grandchild {pid} survived");
}
