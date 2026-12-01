use std::process::Command;

#[test]
fn node_cli_regressions() {
    let cases: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../../testdata/ts-golden/phase1-node-regressions.json"
    ))
    .unwrap();
    for case in &cases {
        let result = Command::new(env!("CARGO_BIN_EXE_srt"))
            .args(
                case["argv"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap()),
            )
            .env("HOME", "/tmp/srt-node-regressions-no-home")
            .env_remove("SRT_DEBUG")
            .output()
            .unwrap();
        assert_eq!(
            result.status.code(),
            case["ts"]["code"].as_i64().map(|n| n as i32),
            "{}",
            case["argv"]
        );
        assert_eq!(
            String::from_utf8_lossy(&result.stdout),
            case["ts"]["stdout"].as_str().unwrap(),
            "{}",
            case["argv"]
        );
        assert_eq!(
            String::from_utf8_lossy(&result.stderr),
            case["ts"]["stderr"].as_str().unwrap(),
            "{}",
            case["argv"]
        );
    }
}

#[cfg(unix)]
#[test]
fn non_utf8_argv_and_home() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};
    for args in [vec!["--version"], vec!["-s"]] {
        let result = Command::new(env!("CARGO_BIN_EXE_srt"))
            .args(&args)
            .arg(OsString::from_vec(vec![0xff]))
            .output()
            .unwrap();
        assert_eq!(
            result.status.code(),
            Some(if args[0] == "--version" { 0 } else { 1 })
        );
        assert!(!String::from_utf8_lossy(&result.stderr).contains("panicked"));
        if args[0] == "-s" {
            assert!(String::from_utf8_lossy(&result.stderr).contains("� does not exist"));
        }
    }
    let result = Command::new(env!("CARGO_BIN_EXE_srt"))
        .args(["--control-fd", "2147483648"])
        .env("HOME", OsString::from_vec(b"/tmp/srt-home-\xff".to_vec()))
        .env("SRT_DEBUG", "1")
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&result.stderr).starts_with(
        "[SandboxDebug] No config found at /tmp/srt-home-�/.srt-settings.json, using default config\n"
    ));
}

#[cfg(unix)]
#[test]
fn closed_output_streams_preserve_exit_codes() {
    use std::{
        fs,
        io::Read,
        os::{fd::OwnedFd, unix::net::UnixStream},
        process::Stdio,
    };
    for arg in ["--help", "--version"] {
        let (reader, writer) = UnixStream::pair().unwrap();
        drop(reader);
        let fd: OwnedFd = writer.into();
        let result = Command::new(env!("CARGO_BIN_EXE_srt"))
            .arg(arg)
            .stdout(Stdio::from(fd))
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(0));
        assert!(result.stderr.is_empty());
    }
    let result = Command::new("bash")
        .args([
            "-c",
            "exec 2>&-; exec \"$1\" -s /tmp/srt-regression-missing",
            "_",
            env!("CARGO_BIN_EXE_srt"),
        ])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());

    let path =
        std::path::Path::new("/tmp").join(format!("srt-control-data-{}", std::process::id()));
    fs::write(&path, b"hello-control").unwrap();
    let mut reader = fs::File::open(&path).unwrap();
    let result = Command::new("bash")
        .args([
            "-c",
            "exec 20<&0; exec \"$1\" --control-fd 20 -c 'sleep 0.2; echo CHILD'",
            "_",
            env!("CARGO_BIN_EXE_srt"),
        ])
        .stdin(Stdio::from(reader.try_clone().unwrap()))
        .env("HOME", "/tmp/srt-node-regressions-no-home")
        .env_remove("SRT_DEBUG")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .output()
        .unwrap();
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        assert_eq!(result.status.code(), Some(0));
        assert_eq!(result.stdout, b"CHILD\n");
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(stderr.contains(
            "Invalid config on control fd 20: ignored, previous config still in force\n"
        ));
        assert!(!stderr.contains("seccomp not available"));
        let mut data = String::new();
        reader.read_to_string(&mut data).unwrap();
        assert!(data.is_empty());
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    assert_eq!(result.status.code(), Some(1));
    fs::remove_file(path).unwrap();
}
