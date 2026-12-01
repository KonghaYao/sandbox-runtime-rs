use std::{fs, process::Command};

#[test]
fn unsupported_keys_are_sorted_and_do_not_claim_default_fallback() {
    let dir = std::env::temp_dir().join(format!("srt-unsupported-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("settings.json");
    fs::write(
        &path,
        r#"{"network":{"allowedDomains":[],"deniedDomains":[],"decider":{}},"filesystem":{"denyRead":[],"allowWrite":[],"denyWrite":[]},"seccomp":{},"decider":{}}"#,
    )
    .unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_srt"))
        .args(["-s", path.to_str().unwrap(), "-c", "echo SHOULD-NOT-RUN"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&result.stderr),
        "Error: Unsupported configuration keys in this build: decider, network.decider. Refusing to run without the requested configuration.\n"
    );
    fs::remove_file(path).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[cfg(windows)]
#[test]
fn windows_rejects_secret_source_and_private_ca_keys_before_execution() {
    use serde_json::json;

    let dir = std::env::temp_dir().join(format!("srt-unsupported-source-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("settings.json");
    for (config, keys) in [
        (
            json!({"credentials":{"source":{"fd":4}}}),
            "credentials.source",
        ),
        (json!({"credentials":{"entries":[]}}), "credentials.entries"),
        (json!({"credentials":{"hosts":{}}}), "credentials.hosts"),
        (
            json!({"network":{"tlsTerminate":{"caKeyDir":"C:\\srt-ca"}}}),
            "network.tlsTerminate.caKeyDir",
        ),
        (
            json!({"credentials":{"source":{"fd":4},"entries":[],"hosts":{}},"network":{"tlsTerminate":{"caKeyDir":"C:\\srt-ca"}}}),
            "credentials.entries, credentials.hosts, credentials.source, network.tlsTerminate.caKeyDir",
        ),
    ] {
        fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_srt"))
            .args(["-s", path.to_str().unwrap(), "-c", "echo SHOULD-NOT-RUN"])
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1), "{keys}");
        assert!(result.stdout.is_empty(), "{keys}");
        assert_eq!(
            String::from_utf8_lossy(&result.stderr),
            format!(
                "Error: Unsupported configuration keys in this build: {keys}. Refusing to run without the requested configuration.\n"
            )
        );
    }
    fs::remove_file(path).unwrap();
    fs::remove_dir(dir).unwrap();
}
