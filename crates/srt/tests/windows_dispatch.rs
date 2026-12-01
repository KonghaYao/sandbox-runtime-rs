// 仅在 Windows 运行；本轮只有 GNU 交叉构建，没有 Windows 运行时。
#![cfg(windows)]
use std::process::Command;

#[test]
fn multicall_sentinel_reaches_vendor_before_root_cli() {
    let output = Command::new(env!("CARGO_BIN_EXE_srt"))
        .args(["--srt-win", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("srt-win"));
}

#[test]
fn mxc_is_refused_without_starting_a_command() {
    let dir = std::env::temp_dir().join(format!("srt-phase6-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("settings.json");
    std::fs::write(&path, r#"{"network":{"allowedDomains":[],"deniedDomains":[]},"filesystem":{"denyRead":[],"allowWrite":[],"denyWrite":[]},"windows":{"backend":"mxc"}}"#).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_srt"))
        .arg("--settings")
        .arg(&path)
        .args(["-c", "echo SHOULD_NOT_RUN"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("backend_unsupported"));
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
