use serde_json::json;
use srt_platform::windows::*;
use std::collections::BTreeMap;

#[test]
fn backend_never_falls_back() {
    assert!(validate_backend(&json!({})).is_ok());
    assert!(validate_backend(&json!({"windows":{"backend":"srt-win"}})).is_ok());
    assert_eq!(
        Helper::resolve(&json!({"windows":{"backend":"mxc","srtWin":{"path":"/absent"}}}))
            .unwrap_err()
            .code,
        "backend_unsupported"
    );
    assert_eq!(
        Helper::resolve(&json!({})).unwrap().exe,
        std::env::current_exe().unwrap()
    );
    assert_eq!(
        Helper::resolve(&json!({"windows":{"srtWin":{"path":"/absent/srt-win.exe"}}}))
            .unwrap_err()
            .message,
        "windows.srtWin.path is set to '/absent/srt-win.exe' but the file does not exist"
    );
    let path = std::env::current_exe().unwrap();
    let helper = Helper::resolve(&json!({"windows":{"srtWin":{"path":path}}})).unwrap();
    assert_eq!(
        helper.argv(&["status".into()])[1..],
        ["--srt-win", "status"]
    );
}
#[test]
fn port_ranges_are_bounded_and_ordered() {
    assert_eq!(port_range(&json!({})).unwrap(), [60080, 60089]);
    for range in [
        json!([0, 4]),
        json!([1, 4]),
        json!([5, 4]),
        json!([2, 65536]),
        json!([2.5, 4]),
        json!([2]),
    ] {
        assert!(port_range(&json!({"windows":{"proxyPortRange":range}})).is_err());
    }
    assert_eq!(
        port_range(&json!({"windows":{"proxyPortRange":[2,65535]}})).unwrap(),
        [2, 65535]
    );
    assert!(check_proxy_ports(DEFAULT_PORT_RANGE, [60080, 60089]).is_ok());
    assert!(check_proxy_ports(DEFAULT_PORT_RANGE, [0, 60090]).is_err());
}
#[test]
fn windows_path_normalization_is_host_independent() {
    let normalize = |path| normalize_path(path, r"C:\Users\owner", r"D:\work");
    assert_eq!(
        normalize("~/tools/../.cargo/").unwrap(),
        "C:\\Users\\owner\\.cargo\\"
    );
    assert_eq!(normalize("../readme").unwrap(), r"D:\readme");
    assert_eq!(normalize("C:/你好/../data").unwrap(), r"C:\data");
    assert_eq!(normalize("C:/").unwrap(), "C:\\");
    for path in [
        r"\\server\share",
        r"\rooted",
        "C:relative",
        "C:/file:stream",
        "\0",
        "C:",
    ] {
        assert!(normalize(path).is_err(), "{path}");
    }
    assert!(normalize_path("x", "", "é").is_err());
}
#[test]
fn path_entries_refuse_globs_but_preserve_literals_and_missing_denies() {
    let config = json!({"filesystem":{"denyRead":["*.key"]}});
    assert!(fs_paths(&config, "denyRead", r"C:\Users\owner", r"C:\work").is_err());
    let config =
        json!({"filesystem":{"denyRead":[{"path":"[literal].key","literal":true},"missing/"]}});
    assert_eq!(
        fs_paths(&config, "denyRead", r"C:\Users\owner", r"C:\work").unwrap(),
        [r"C:\work\[literal].key", "C:\\work\\missing\\"]
    );
}
#[test]
fn environment_merge_is_case_insensitive_and_proxy_names_are_canonical() {
    let a = BTreeMap::from([
        ("Path".into(), "old".into()),
        ("HTTPS_PROXY".into(), "old".into()),
    ]);
    let b = BTreeMap::from([
        ("PATH".into(), "new".into()),
        ("Https_Proxy".into(), "new".into()),
    ]);
    assert_eq!(
        merge_env(&[&a, &b]),
        BTreeMap::from([
            ("PATH".into(), "new".into()),
            ("https_proxy".into(), "new".into())
        ])
    );
}
fn build(command: &[String], allow: bool, paths: &[String]) -> Result<Spawn, Error> {
    let helper = Helper {
        exe: "C:/Program Files/srt.exe".into(),
    };
    let inherited = BTreeMap::from([
        ("Path".into(), r"C:\tools".into()),
        ("USERPROFILE".into(), r"C:\Users\owner".into()),
        ("PRIVATE_TEST_VAR".into(), "not-forwarded".into()),
    ]);
    let profile = BTreeMap::from([("CARGO_HOME".into(), r"C:\Users\owner\.cargo".into())]);
    wrap_with_sandbox_argv(&Exec {
        helper: &helper,
        command,
        inherited: &inherited,
        profile_env: &profile,
        deny_read: paths,
        deny_read_except: &[],
        deny_write: &[],
        write_roots: &[],
        proxy_ports: [60080, 60081],
        allow_loopback: allow,
        holder: 42,
        cwd: r"C:\work",
        quiet: true,
    })
}
#[test]
fn exec_argv_keeps_command_bytes_off_host_shell() {
    let command = shell_command("echo \"a & b\" | more", r"C:\Windows");
    let spawn = build(&command, false, &[r"C:\deny".into()]).unwrap();
    assert_eq!(
        &spawn.argv[..7],
        [
            "C:/Program Files/srt.exe",
            "--srt-win",
            "exec",
            "--quiet",
            "--held-by",
            "42",
            "--write-restricted-token"
        ]
    );
    let split = spawn.argv.iter().position(|s| s == "--").unwrap();
    assert_eq!(&spawn.argv[split + 1..], command);
    assert!(
        spawn
            .argv
            .windows(2)
            .any(|a| a == ["--deny-read", r"C:\deny"])
    );
    let overlay: Vec<_> = spawn
        .argv
        .windows(2)
        .filter(|a| a[0] == "--env")
        .map(|a| a[1].as_str())
        .collect();
    assert!(overlay.contains(&"http_proxy=http://localhost:60080"));
    assert!(overlay.contains(&"CARGO_HOME=C:\\Users\\owner\\.cargo"));
    assert!(!overlay.iter().any(|v| v.starts_with("TMPDIR=")
        || v.starts_with("no_proxy=")
        || v.starts_with("USERPROFILE=")
        || v.starts_with("PRIVATE_TEST_VAR=")));
    assert_eq!(spawn.env["PRIVATE_TEST_VAR"], "not-forwarded");
}
#[test]
fn loopback_env_and_length_limits() {
    let spawn = build(&["tool.exe".into()], true, &[]).unwrap();
    assert!(spawn.argv.iter().any(|s| s == "--allow-loopback"));
    assert!(
        spawn
            .argv
            .iter()
            .any(|s| s == "no_proxy=localhost,127.0.0.1,::1")
    );
    assert_eq!(
        build(&["😀".repeat(16000)], false, &[]).err().unwrap().code,
        "argv_too_long"
    );
    assert_eq!(
        build(&["x\0y".into()], false, &[]).err().unwrap().code,
        "spawn_failed"
    );
    assert_eq!(
        wrap_with_sandbox("anything").unwrap_err().message,
        SHELL_STRING_ERROR
    );
}
#[test]
fn profile_status_requires_known_current_record() {
    let mut raw = json!({"state":"current","record_version":1,"exclusions":["C:/private"],"ungranted_only":[],"env":{"CARGO_HOME":"C:/cargo","PRIVATE_TEST_VAR":"not-forwarded"}});
    assert_eq!(
        profile_env(&raw).unwrap(),
        BTreeMap::from([("CARGO_HOME".into(), "C:/cargo".into())])
    );
    for (key, value) in [
        ("state", json!("incomplete")),
        ("record_version", json!(2)),
        ("exclusions", json!([])),
        ("ungranted_only", json!(null)),
    ] {
        let mut bad = raw.clone();
        bad[key] = value;
        assert!(profile_env(&bad).is_err());
    }
    raw["state"] = json!("none");
    assert!(profile_env(&raw).is_err());
}
#[test]
fn unsupported_session_features_fail_closed() {
    let base = json!({"network":{"httpProxyPort":60080,"socksProxyPort":60081},"filesystem":{}});
    assert!(validate_session(&base).is_ok());
    for (pointer, value) in [
        ("tlsTerminate", json!({})),
        ("allowUnixSockets", json!(["x"])),
        ("allowAllUnixSockets", json!(true)),
    ] {
        let mut config = base.clone();
        config["network"][pointer] = value;
        assert!(validate_session(&config).is_err());
    }
    for key in ["allowRead", "allowWrite"] {
        let mut config = base.clone();
        config["filesystem"][key] = json!(["C:/work"]);
        assert!(validate_session(&config).is_err());
    }
    assert!(validate_session(&json!({})).is_err());
}
#[test]
fn wfp_exit_zero_is_not_proof() {
    assert!(verify_result(0, &json!({}), false).is_err());
    assert!(verify_result(0, &json!({"egress_probe":"blocked"}), false).is_ok());
    for key in [
        "egress_probe",
        "low_integrity_probe",
        "untrusted_integrity_loopback_probe",
    ] {
        let mut raw = json!({"egress_probe":"blocked"});
        raw[key] = json!("connected");
        assert_eq!(
            verify_result(0, &raw, false).unwrap_err().code,
            "wfp_fence_inactive"
        );
    }
    assert_eq!(
        verify_result(19, &json!({}), false).unwrap_err().code,
        "wfp_loopback_mismatch"
    );
    assert!(verify_result(0,&json!({"egress_probe":"blocked","allow_loopback":true,"open_loopback_probe":"connected"}),true).is_ok());
    assert!(
        verify_result(
            0,
            &json!({"egress_probe":"blocked","allow_loopback":true}),
            true
        )
        .is_err()
    );
}
#[test]
fn management_profile_arguments_are_separate_from_elevated_install() {
    let args = [
        "--sublayer-guid=g",
        "--proxy-port-range",
        "60080-60089",
        "--force",
        "--profile-exclude",
        "private",
        "--profile-include=tools",
        "--skip-profile-grant",
        "ignored",
    ];
    let plan = management_args(true, &args.map(String::from));
    assert_eq!(
        plan.action,
        [
            "install",
            "--sublayer-guid",
            "g",
            "--proxy-port-range",
            "60080-60089",
            "--force"
        ]
    );
    assert_eq!(
        plan.profile,
        [
            "profile",
            "grant",
            "--json",
            "--exclude",
            "private",
            "--include",
            "tools"
        ]
    );
    assert_eq!(plan.status, ["status", "--sublayer-guid", "g"]);
    assert!(plan.skip_profile);
    assert_eq!(management_args(false, &[]).action, ["uninstall"]);
}

#[test]
fn exit_and_structured_error_mapping() {
    for (code, expected) in [(0, 0), (10, 2), (12, 1), (13, 1), (14, 1), (17, 1), (25, 1)] {
        assert_eq!(management_exit(code), expected);
    }
    for (code, expected) in [
        (12, "install_wfp_failed"),
        (13, "install_config_conflict"),
        (14, "install_user_failed"),
        (17, "install_ambient_failed"),
        (1, "install_failed"),
    ] {
        assert_eq!(install_error(code), expected);
    }
    assert_eq!(EXIT_PROFILE_BUSY, 25);
    assert_eq!(EXIT_SESSION_ENDED, 26);
    for code in [
        "profile_operation_in_progress",
        "session_ended",
        "mapped_drive_cwd",
        "wfp_loopback_mismatch",
        "seclogon_disabled",
    ] {
        assert_eq!(
            launch_error(&format!(
                "progress\n{{}}\n{{\"code\":\"{code}\",\"message\":\"detail\"}}\n"
            ))
            .unwrap()
            .code,
            code
        );
    }
    assert!(launch_error("{\"code\":\"unknown\"}").is_none());
}
