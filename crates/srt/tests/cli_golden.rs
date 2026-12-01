use serde_json::Value;
use std::{fs, process::Command};

#[test]
fn cli_golden() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../../../testdata/ts-golden/cli.json")).unwrap();
    let temp = std::path::Path::new("/tmp").join(format!("srt-rust-golden-{}", std::process::id()));
    fs::create_dir_all(&temp).unwrap();
    let home = temp.join("home");
    fs::create_dir_all(&home).unwrap();
    let fixtures = |name: &str| -> Option<&str> {
        match name {
            "empty" | "defaultEmpty" => Some(""),
            "whitespace" => Some(" \n\t"),
            "schema" | "defaultSchema" => Some("{}"),
            "network" => Some("{\"network\":{}}"),
            "root" => Some("null"),
            "invalid" => Some("{ invalid }"),
            _ => None,
        }
    };
    let mut failures = Vec::new();
    for case in &cases {
        let fixture = case["fixture"].as_str().unwrap();
        let settings = if fixture.starts_with("default") {
            home.join(".srt-settings.json")
        } else {
            temp.join("settings.json")
        };
        if settings.is_dir() {
            fs::remove_dir(&settings).unwrap();
        } else if settings.exists() {
            fs::remove_file(&settings).unwrap();
        }
        if fixture == "directory" {
            fs::create_dir(&settings).unwrap();
        } else if let Some(content) = fixtures(fixture) {
            fs::write(&settings, content).unwrap();
        }
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_srt"));
        for arg in case["argv"].as_array().unwrap() {
            cmd.arg(
                arg.as_str()
                    .unwrap()
                    .replace("$SETTINGS", &settings.to_string_lossy()),
            );
        }
        cmd.env("HOME", &home)
            .env_remove("SRT_DEBUG")
            .env_remove("DEBUG");
        for (key, value) in case["env"].as_object().unwrap() {
            cmd.env(key, value.as_str().unwrap());
        }
        let result = cmd.output().unwrap();
        let norm = |s: &[u8]| {
            String::from_utf8_lossy(s)
                .replace(settings.to_str().unwrap(), "$SETTINGS")
                .replace(home.to_str().unwrap(), "$HOME")
        };
        let mut stderr = norm(&result.stderr);
        if case["normalization"] == "json-syntax-message" {
            stderr = stderr
                .lines()
                .map(|line| {
                    line.split_once("is not valid JSON: ").map_or_else(
                        || line.to_owned(),
                        |(prefix, _)| format!("{prefix}is not valid JSON: <JSON syntax error>"),
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
        }
        let actual = serde_json::json!({"code":result.status.code(),"stdout":norm(&result.stdout),"stderr":stderr});
        if actual["code"] != case["code"]
            || actual["stdout"] != case["stdout"]
            || actual["stderr"] != case["stderr"]
        {
            failures.push(format!("{}\nTS: {}\nRS: {}",case["name"],serde_json::json!({"code":case["code"],"stdout":case["stdout"],"stderr":case["stderr"]}),actual));
        }
    }
    fs::remove_dir_all(&temp).unwrap();
    eprintln!("CLI: {} cases, {} failures", cases.len(), failures.len());
    assert!(cases.len() >= 60);
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures
            .iter()
            .take(20)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[cfg(unix)]
#[test]
fn home_boundaries() {
    let passwd_home = nix::unistd::User::from_uid(nix::unistd::Uid::current())
        .unwrap()
        .unwrap()
        .dir;
    for (home, expected) in [
        (
            None,
            passwd_home
                .join(".srt-settings.json")
                .to_string_lossy()
                .into_owned(),
        ),
        (
            Some(""),
            passwd_home
                .join(".srt-settings.json")
                .to_string_lossy()
                .into_owned(),
        ),
        (Some("/"), "/.srt-settings.json".into()),
        (Some("."), ".srt-settings.json".into()),
    ] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_srt"));
        cmd.current_dir(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
            .args(["--control-fd", "20"])
            .env_remove("HOME")
            .env("SRT_DEBUG", "1");
        if let Some(home) = home {
            cmd.env("HOME", home);
        }
        let output = cmd.output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            String::from_utf8(output.stderr).unwrap(),
            format!(
                "[SandboxDebug] No config found at {expected}, using default config\nError: --control-fd 20 is not usable: EBADF: bad file descriptor, read. Refusing to run the command without the control channel it asks for.\n"
            )
        );
    }
}

#[test]
fn unsupported_execution_is_closed() {
    let base = std::path::Path::new("/tmp");
    let marker = base.join(format!("srt-no-child-{}", std::process::id()));
    let home = base.join(format!("srt-empty-home-{}", std::process::id()));
    fs::create_dir_all(&home).unwrap();
    let settings = home.join(".srt-settings.json");
    fs::write(&settings, r#"{"network":{"allowedDomains":[],"deniedDomains":[],"parentProxy":{}},"filesystem":{"denyRead":[],"allowWrite":[],"denyWrite":[]}}"#).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_srt"))
        .args(["-c", &format!("echo CHILD; touch '{}'", marker.display())])
        .env("HOME", &home)
        .env_remove("SRT_DEBUG")
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&result.stderr)
            .contains("Unsupported configuration keys in this build: network.parentProxy.")
    );
    assert!(!marker.exists());
    fs::remove_file(settings).unwrap();
    fs::remove_dir(&home).unwrap();
}
