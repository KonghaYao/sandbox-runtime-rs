use serde_json::Value;
use srt_platform::windows::{
    self, Error, Exec, Helper,
    process::{self, strings},
};
use std::{collections::BTreeMap, process::Command, time::Duration};

pub fn run(
    config: &Value,
    command: Option<&str>,
    operands: &[String],
    debug: bool,
) -> Result<i32, Error> {
    windows::validate_session(config)?;
    let helper = Helper::resolve(config)?;
    let range = windows::port_range(config)?;
    let ports = ["httpProxyPort", "socksProxyPort"].map(|key| {
        config["network"][key]
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .unwrap_or(0)
    });
    windows::check_proxy_ports(range, ports)?;
    let cwd = std::env::current_dir()
        .map_err(|_| Error::new("spawn_failed", "could not resolve working directory"))?;
    let cwd = cwd.to_string_lossy();
    let home = std::env::var("USERPROFILE")
        .map_err(|_| Error::new("backend_unsupported", "USERPROFILE is required on Windows"))?;
    let deny_read = windows::fs_paths(config, "denyRead", &home, &cwd)?;
    let deny_write = windows::fs_paths(config, "denyWrite", &home, &cwd)?;
    let user = process::json(
        &helper,
        &strings(&["user", "status"]),
        Duration::from_secs(15),
    )?;
    check_user(&user)?;
    let profile = process::json(
        &helper,
        &strings(&["profile", "status", "--paths"]),
        Duration::from_secs(15),
    )?;
    let profile_env = windows::profile_env(&profile)?;
    let sid = user
        .pointer("/user/sid")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            Error::new(
                "user_not_provisioned",
                "sandbox user SID missing from `srt-win user status` after provisioning gate",
            )
        })?;
    let session = Session {
        helper: &helper,
        sid,
        holder: std::process::id(),
    };
    // 即使访问集为空也记录 session；拒绝管理命令与正在运行的 session 并发。
    let grant = vec![
        "acl".into(),
        "grant".into(),
        "--holder-pid".into(),
        session.holder.to_string(),
        "--sandbox-user-sid".into(),
        sid.into(),
        "--persistent".into(),
    ];
    let output = process::run(
        &helper,
        &grant,
        Some(&serde_json::json!({"read":[],"write":[],"denyRead":[],"denyWrite":[]})),
        Duration::from_secs(600),
    )?;
    if output.code != 0 {
        return Err(Error::new(
            "acl_grant_failed",
            format!("srt-win acl grant --persistent exited {}", output.code),
        ));
    }
    let allow_loopback = config.pointer("/network/allowLocalBinding") == Some(&Value::Bool(true));
    verify_fence(&helper, range, allow_loopback)?;
    let inherited = std::env::vars().collect::<BTreeMap<_, _>>();
    let target = if let Some(command) = command.filter(|s| !s.is_empty()) {
        windows::shell_command(
            command,
            inherited
                .get("SystemRoot")
                .map_or("C:\\Windows", String::as_str),
        )
    } else {
        operands.to_vec()
    };
    let spawn = windows::wrap_with_sandbox_argv(&Exec {
        helper: &helper,
        command: &target,
        inherited: &inherited,
        profile_env: &profile_env,
        deny_read: &deny_read,
        deny_read_except: &[],
        deny_write: &deny_write,
        write_roots: &[],
        proxy_ports: ports,
        allow_loopback,
        holder: session.holder,
        cwd: &cwd,
        quiet: !debug,
    })?;
    // 无 host shell；子进程继承终端，vendor 保留真实 child 退出码和结构化错误。
    let status = Command::new(&spawn.argv[0])
        .args(&spawn.argv[1..])
        .env_clear()
        .envs(spawn.env)
        .status()
        .map_err(|_| Error::new("spawn_failed", "srt-win exec: spawn failed"))?;
    Ok(status.code().unwrap_or(1))
}
fn check_user(user: &Value) -> Result<(), Error> {
    if user.pointer("/user/exists") != Some(&Value::Bool(true)) || user["cred_present"] != true {
        return Err(Error::new(
            "user_not_provisioned",
            "Windows sandbox user is not provisioned. Run `srt windows-install`.",
        ));
    }
    if !user["setup_version"].is_u64() || user["marker_version"] != user["setup_version"] {
        return Err(Error::new(
            "setup_version_mismatch",
            "Windows sandbox setup version does not match. Run `srt windows-install` again.",
        ));
    }
    for capability in [
        "profile-deny-expansion",
        "kept-grant-holders",
        "profile-session-grant-check",
        "read-deny-except",
        "exec-holder",
        "profile-retry-stale",
    ] {
        if !user["capabilities"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == capability))
        {
            return Err(Error::new(
                "srt_win_outdated",
                format!(
                    "srt-win is missing capability '{capability}'; run windows-install with the current build"
                ),
            ));
        }
    }
    Ok(())
}
fn verify_fence(helper: &Helper, range: [u16; 2], allow: bool) -> Result<(), Error> {
    let mut listener = None;
    for _ in 0..5 {
        let candidate =
            std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).map_err(|_| {
                Error::new(
                    "wfp_verify_bind_failed",
                    "could not bind loopback fence probe",
                )
            })?;
        let port = candidate
            .local_addr()
            .map_err(|_| Error::new("wfp_verify_bind_failed", "could not read fence probe port"))?
            .port();
        if !(range[0]..=range[1]).contains(&port) {
            listener = Some((candidate, port));
            break;
        }
    }
    let (listener, port) = listener.ok_or_else(|| {
        Error::new(
            "wfp_verify_bind_failed",
            "could not bind outside the WFP permit range in 5 attempts",
        )
    })?;
    listener
        .set_nonblocking(true)
        .map_err(|_| Error::new("wfp_verify_bind_failed", "could not configure fence probe"))?;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stopping = std::sync::Arc::clone(&stop);
    let acceptor = std::thread::spawn(move || {
        while !stopping.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = listener.accept();
            std::thread::sleep(Duration::from_millis(10));
        }
    });
    let mut args = vec![
        "wfp".into(),
        "verify".into(),
        "--target".into(),
        format!("127.0.0.1:{port}"),
        "--write-restricted-token".into(),
    ];
    if allow {
        args.push("--allow-loopback".into());
    }
    let output = process::run(helper, &args, None, Duration::from_secs(30));
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = acceptor.join();
    let output = output?;
    let raw = serde_json::from_slice(&output.stdout).map_err(|_| {
        Error::new(
            "wfp_verify_unparseable",
            "WFP egress fence could not be verified: unparseable output",
        )
    })?;
    windows::verify_result(output.code, &raw, allow)
}
struct Session<'a> {
    helper: &'a Helper,
    sid: &'a str,
    holder: u32,
}
impl Drop for Session<'_> {
    fn drop(&mut self) {
        let args = |action| {
            vec![
                "acl".into(),
                action,
                "--holder-pid".into(),
                self.holder.to_string(),
                "--sandbox-user-sid".into(),
                self.sid.into(),
                "--json".into(),
            ]
        };
        let revoke = process::run(
            self.helper,
            &args("revoke".into()),
            None,
            Duration::from_secs(30),
        );
        if !revoke.is_ok_and(|r| {
            r.code == 0
                && serde_json::from_slice::<Value>(&r.stdout)
                    .ok()
                    .and_then(|v| v.as_array().cloned())
                    .is_some_and(|rows| {
                        rows.iter().all(|row| {
                            let Some(path) = row["path"].as_str() else {
                                return false;
                            };
                            match row["status"].as_str() {
                                Some(
                                    "revoked" | "stillHeld" | "downgraded" | "relocated" | "noRow"
                                    | "gone",
                                ) => true,
                                Some("missing") => std::fs::symlink_metadata(path)
                                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
                                _ => false,
                            }
                        })
                    })
        }) {
            eprintln!(
                "Error: acl_revoke_failed: session ACL release incomplete; denies were not restored"
            );
            return;
        }
        if !process::run(
            self.helper,
            &args("restore".into()),
            None,
            Duration::from_secs(30),
        )
        .is_ok_and(|r| r.code == 0)
        {
            eprintln!("Error: acl_restore_failed: session deny cleanup incomplete");
        }
    }
}
