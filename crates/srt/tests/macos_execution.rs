#![cfg(target_os = "macos")]
use serde_json::json;
use std::{fs, process::Command};

#[test]
fn real_seatbelt_execution_and_boundaries() {
    let base = std::path::Path::new("/tmp").join(format!("srt-phase2-test-{}", std::process::id()));
    fs::create_dir_all(base.join("allowed")).unwrap();
    fs::create_dir_all(base.join("outside")).unwrap();
    let settings = base.join("settings.json");
    let config = json!({"network":{"allowedDomains":[],"deniedDomains":[],"httpProxyPort":9,"socksProxyPort":9},"filesystem":{"denyRead":[],"allowWrite":[base.join("allowed")],"denyWrite":[]}});
    fs::write(&settings, config.to_string()).unwrap();
    let run = |command: &str| {
        Command::new(env!("CARGO_BIN_EXE_srt"))
            .args(["-s", settings.to_str().unwrap(), "-c", command])
            .env("HOME", &base)
            .env("PATH", "/bin:/usr/bin")
            .env_remove("SRT_DEBUG")
            .current_dir(&base)
            .output()
            .unwrap()
    };
    let hello = run("echo hello");
    assert_eq!(hello.status.code(), Some(0));
    assert_eq!(hello.stdout, b"hello\n");
    assert!(hello.stderr.is_empty());
    let allowed = run("echo data > allowed/new");
    assert!(allowed.status.success());
    assert_eq!(fs::read(base.join("allowed/new")).unwrap(), b"data\n");
    let denied = run("echo data > outside/new");
    assert_eq!(denied.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&denied.stderr).contains("Operation not permitted"));
    assert!(!base.join("outside/new").exists());
    let mandatory = run("echo bad > allowed/.bashrc");
    assert_eq!(mandatory.status.code(), Some(1));
    assert!(!base.join("allowed/.bashrc").exists());
    assert_eq!(run("exit 7").status.code(), Some(7));
    assert_eq!(run("kill -TERM $$").status.code(), Some(0));
    let killed = run("kill -KILL $$");
    assert_eq!(killed.status.code(), Some(1));
    assert_eq!(killed.stderr, b"Process killed by signal: SIGKILL\n");
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn unsupported_capability_refuses_before_spawn() {
    let base =
        std::path::Path::new("/tmp").join(format!("srt-phase2-safety-{}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
    {
        let (key, value) = ("decider", json!({}));
        let mut config = json!({"network":{"allowedDomains":[],"deniedDomains":[],"httpProxyPort":9,"socksProxyPort":9},"filesystem":{"disabled":true,"denyRead":[],"allowWrite":[],"denyWrite":[]}});
        config[key] = value;
        let settings = base.join("settings.json");
        fs::write(&settings, config.to_string()).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_srt"))
            .args([
                "-s",
                settings.to_str().unwrap(),
                "-c",
                "echo UNSANDBOXED; touch marker",
            ])
            .env("HOME", &base)
            .env_remove("SRT_DEBUG")
            .current_dir(&base)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains(&format!(
            "Unsupported configuration keys in this build: {key}."
        )));
        assert!(!base.join("marker").exists());
    }
    fs::remove_dir_all(base).unwrap();
}
