use std::process::Command;

#[test]
fn hidden_dispatch_is_before_cli_and_fails_closed() {
    let out = Command::new(env!("CARGO_BIN_EXE_srt"))
        .arg("--srt-apply-seccomp")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("apply-seccomp:"));
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use serde_json::json;
    use std::{fs, path::PathBuf};

    fn probe() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/phase5b-probe.py")
    }
    #[test]
    fn helper_filters_namespaces_proc_threads_and_exit_status() {
        let run = |args: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_srt"))
                .args(["--srt-apply-seccomp", "python3"])
                .arg(probe())
                .args(args)
                .env_remove("SRT_ALLOW_NESTED_USERNS")
                .env_remove("SRT_OBSERVE_SOCK")
                .output()
                .unwrap()
        };
        for (args, expected) in [
            (vec!["socket", "1"], "EPERM\n"),
            (vec!["socket", "40"], "EPERM\n"),
            (vec!["syscall", "unshare", "0x10000000"], "EPERM\n"),
            (vec!["syscall", "unshare", "0x20000"], "EPERM\n"),
            (vec!["syscall", "clone3"], "ENOSYS\n"),
            (vec!["threads"], "THREADS-OK\n"),
            (vec!["proc"], "PROC-ISOLATED\n"),
            (vec!["env"], "ENV-CLEAN\n"),
        ] {
            let out = run(&args);
            assert!(
                out.status.success(),
                "{:?}: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(String::from_utf8_lossy(&out.stdout), expected);
        }
        let exit = Command::new(env!("CARGO_BIN_EXE_srt"))
            .args(["--srt-apply-seccomp", "/bin/sh", "-c", "exit 37"])
            .env_remove("SRT_OBSERVE_SOCK")
            .output()
            .unwrap();
        assert_eq!(exit.status.code(), Some(37));
    }
    #[test]
    fn unsupported_observation_never_runs_command() {
        let out = Command::new(env!("CARGO_BIN_EXE_srt"))
            .args(["--srt-apply-seccomp", "/bin/echo", "SHOULD-NOT-RUN"])
            .env("SRT_OBSERVE_SOCK", "/no/observer")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("USER_NOTIF"));
    }
    #[test]
    fn external_helpers_never_silently_disable_filtering() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("srt-phase5b-external-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let settings = dir.join("settings.json");
        let noexec = dir.join("noexec");
        fs::write(&noexec, "#!/bin/sh\nexit 99\n").unwrap();
        fs::set_permissions(&noexec, fs::Permissions::from_mode(0o644)).unwrap();
        let fake = dir.join("fake");
        fs::write(&fake, "#!/bin/sh\nexit 7\n").unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        let normal = dir.join("normal");
        let executable = srt_core::quote::quote(&[env!("CARGO_BIN_EXE_srt").to_owned()]);
        fs::write(
            &normal,
            format!(
                "#!/bin/sh\n[ \"${{ARGV0:-apply-seccomp}}\" = apply-seccomp ] || exit 99\nexec {executable} --srt-apply-seccomp \"$@\"\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&normal, fs::Permissions::from_mode(0o755)).unwrap();
        let marker = dir.join("target-executed");
        for multicall in [false, true] {
            for (path, code, expected) in [
                (dir.join("missing"), 0, "EPERM\n"),
                (noexec.clone(), 126, ""),
                (fake.clone(), 7, ""),
                (normal.clone(), 0, "EPERM\n"),
            ] {
                let mut config = json!({"seccomp":{"applyPath":path},"network":{"allowedDomains":[],"deniedDomains":[],"httpProxyPort":9,"socksProxyPort":9},"filesystem":{"denyRead":[],"allowWrite":[dir],"denyWrite":[]}});
                if multicall {
                    config["seccomp"]["argv0"] = json!("apply-seccomp");
                }
                fs::write(&settings, config.to_string()).unwrap();
                let command = format!(
                    "echo ran > {}; python3 {} socket 1",
                    srt_core::quote::quote(&[marker.to_string_lossy().into_owned()]),
                    srt_core::quote::quote(&[probe().to_string_lossy().into_owned()]),
                );
                let out = Command::new(env!("CARGO_BIN_EXE_srt"))
                    .args(["-s", settings.to_str().unwrap(), "-c", &command])
                    .env("HOME", &dir)
                    .env_remove("SRT_OBSERVE_SOCK")
                    .env_remove("SRT_DEBUG")
                    .current_dir(&dir)
                    .output()
                    .unwrap();
                assert_eq!(out.status.code(), Some(code), "{path:?}: {out:?}");
                assert_eq!(String::from_utf8_lossy(&out.stdout), expected);
                assert_eq!(marker.exists(), code == 0);
                if code == 126 {
                    assert!(String::from_utf8_lossy(&out.stderr).contains("Permission denied"));
                }
                if marker.exists() {
                    fs::remove_file(&marker).unwrap();
                }
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn bwrap_default_opt_out_weaker_and_nested_userns() {
        let dir = std::env::temp_dir().join(format!("srt-phase5b-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let settings = dir.join("settings.json");
        for (allow_unix, weaker, nested, mode, expected) in [
            (false, false, false, "socket 1", "EPERM\n"),
            (true, false, false, "socket 1", "OK\n"),
            (false, true, false, "threads", "THREADS-OK\n"),
            (false, false, true, "env", "ENV-CLEAN\n"),
        ] {
            let config = json!({"seccomp":{},"network":{"allowedDomains":[],"deniedDomains":[],"httpProxyPort":9,"socksProxyPort":9,"allowAllUnixSockets":allow_unix},"filesystem":{"denyRead":[],"allowWrite":[],"denyWrite":[]},"enableWeakerNestedSandbox":weaker,"allowNestedUserNamespaces":nested});
            fs::write(&settings, config.to_string()).unwrap();
            let out = Command::new(env!("CARGO_BIN_EXE_srt"))
                .args([
                    "-s",
                    settings.to_str().unwrap(),
                    "-c",
                    &format!("python3 {} {mode}", probe().display()),
                ])
                .env("HOME", &dir)
                .env("SRT_ALLOW_NESTED_USERNS", "1")
                .env_remove("SRT_OBSERVE_SOCK")
                .env_remove("SRT_DEBUG")
                .current_dir(&dir)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(String::from_utf8_lossy(&out.stdout), expected);
            assert!(out.stderr.is_empty());
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
