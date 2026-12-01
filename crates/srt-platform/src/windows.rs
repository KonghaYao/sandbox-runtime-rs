//! Windows 的无副作用策略与 argv 构造；系统调用由 CLI 编排。
#[cfg(windows)]
pub mod process;

use serde_json::Value;
use std::{collections::BTreeMap, path::PathBuf};

pub const DISPATCH: &str = "--srt-win";
pub const DEFAULT_PORT_RANGE: [u16; 2] = [60080, 60089];
pub const SHELL_STRING_ERROR: &str = "wrapWithSandbox() returns a shell string and is not supported on Windows. Use SandboxManager.wrapWithSandboxArgv() and spawn the result with {shell: false}.";
pub const ALLOW_LOOPBACK_EFFECT: &str = "Loopback is open: sandboxed commands can connect to every TCP and UDP port on localhost (127.0.0.0/8 and ::1; port 1 alone stays blocked, so the sandbox can check its own fence). Every service listening on localhost is reachable from them, and any local forwarder (a DNS stub, a SOCKS or HTTP proxy, a VPN or security agent, a tunnel) reachable there gives them a way off the machine that the network restrictions do not cover.";
pub const EXIT_PROFILE_BUSY: i32 = 25;
pub const EXIT_SESSION_ENDED: i32 = 26;

#[derive(Debug, PartialEq, Eq)]
pub struct Error {
    pub code: &'static str,
    pub message: String,
}
impl Error {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for Error {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Helper {
    pub exe: PathBuf,
}
impl Helper {
    pub fn resolve(config: &Value) -> Result<Self, Error> {
        validate_backend(config)?;
        let exe = if let Some(path) = config
            .pointer("/windows/srtWin/path")
            .and_then(Value::as_str)
        {
            let path = PathBuf::from(path);
            if !path.is_file() {
                return Err(Error::new(
                    "srt_win_not_found",
                    format!(
                        "windows.srtWin.path is set to '{}' but the file does not exist",
                        path.display()
                    ),
                ));
            }
            path
        } else {
            std::env::current_exe()
                .map_err(|_| Error::new("srt_win_not_found", "current_exe could not be resolved"))?
        };
        Ok(Self { exe })
    }
    pub fn argv(&self, args: &[String]) -> Vec<String> {
        let mut argv = vec![self.exe.to_string_lossy().into_owned(), DISPATCH.into()];
        argv.extend_from_slice(args);
        argv
    }
}
pub fn validate_backend(config: &Value) -> Result<(), Error> {
    match config.pointer("/windows/backend").and_then(Value::as_str) {
        None | Some("srt-win") => Ok(()),
        Some("mxc") => Err(Error::new(
            "backend_unsupported",
            "windows.backend 'mxc' is not supported in this build; no fallback to srt-win",
        )),
        Some(_) => Err(Error::new(
            "backend_unsupported",
            "Invalid enum value. Expected 'mxc' | 'srt-win'",
        )),
    }
}
pub fn port_range(config: &Value) -> Result<[u16; 2], Error> {
    let Some(value) = config.pointer("/windows/proxyPortRange") else {
        return Ok(DEFAULT_PORT_RANGE);
    };
    let pair = value.as_array().filter(|v| v.len() == 2).and_then(|v| {
        Some([
            u16::try_from(v[0].as_u64()?).ok()?,
            u16::try_from(v[1].as_u64()?).ok()?,
        ])
    });
    match pair {
        Some([lo, hi]) if lo > 1 && lo <= hi => Ok([lo, hi]),
        _ => Err(Error::new(
            "backend_unsupported",
            "windows.proxyPortRange must be an ordered integer port range excluding reserved probe port 1",
        )),
    }
}
pub fn check_proxy_ports(range: [u16; 2], ports: [u16; 2]) -> Result<(), Error> {
    if ports.iter().all(|p| (range[0]..=range[1]).contains(p)) {
        return Ok(());
    }
    Err(Error::new(
        "backend_unsupported",
        "network proxy ports must be inside windows.proxyPortRange; refusing unreachable proxy configuration",
    ))
}

/// Windows 路径按组件归一化；不在宿主上解释盘符，也不展开 glob。
pub fn normalize_path(raw: &str, home: &str, cwd: &str) -> Result<String, Error> {
    let mut path = raw.replace('/', "\\");
    if path == "~" {
        path = home.into();
    } else if let Some(rest) = path.strip_prefix("~\\") {
        path = format!("{home}\\{rest}");
    }
    if path.contains('\0')
        || path.starts_with("\\\\")
        || path.starts_with('\\')
        || (path.as_bytes().get(1) == Some(&b':') && path.as_bytes().get(2) != Some(&b'\\'))
    {
        return Err(Error::new(
            "backend_unsupported",
            "UNC, device, rooted and drive-relative filesystem paths are not supported in this build",
        ));
    }
    if path.as_bytes().get(1) != Some(&b':') {
        path = format!("{cwd}\\{path}");
    }
    if path.as_bytes().get(1) != Some(&b':')
        || path.as_bytes().get(2) != Some(&b'\\')
        || !path.as_bytes()[0].is_ascii_alphabetic()
    {
        return Err(Error::new(
            "backend_unsupported",
            "filesystem paths require an absolute Windows drive path",
        ));
    }
    if path[2..].contains(':') {
        return Err(Error::new(
            "backend_unsupported",
            "alternate data stream filesystem paths are not supported in this build",
        ));
    }
    let mut parts = Vec::new();
    for part in path[3..].split('\\') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    let trailing = raw.ends_with(['/', '\\']);
    let mut normalized = format!("{}\\{}", &path[..2], parts.join("\\"));
    if trailing && !normalized.ends_with('\\') {
        normalized.push('\\');
    }
    Ok(normalized)
}
pub fn fs_paths(config: &Value, key: &str, home: &str, cwd: &str) -> Result<Vec<String>, Error> {
    config.pointer(&format!("/filesystem/{key}")).and_then(Value::as_array).into_iter().flatten()
        .map(|v| {
            let entry = srt_core::path_entries::PathEntry::from_json(v)
                .ok_or_else(|| Error::new("backend_unsupported", "invalid Windows filesystem entry"))?;
            if !entry.literal() && entry.path().contains(['*', '?', '[', ']', '{', '}']) {
                return Err(Error::new("backend_unsupported", "Windows filesystem glob expansion is not supported in this build; use literal paths"));
            }
            normalize_path(entry.path(), home, cwd)
        }).collect()
}

pub fn merge_env(layers: &[&BTreeMap<String, String>]) -> BTreeMap<String, String> {
    let mut merged = BTreeMap::<String, (String, String)>::new();
    for layer in layers {
        for (key, value) in *layer {
            let folded = key.to_ascii_lowercase();
            let name = match folded.as_str() {
                "http_proxy" | "https_proxy" | "ftp_proxy" | "all_proxy" | "no_proxy"
                | "grpc_proxy" => folded.clone(),
                "rsync_proxy" => "RSYNC_PROXY".into(),
                _ => key.clone(),
            };
            merged.insert(folded, (name, value.clone()));
        }
    }
    merged.into_values().collect()
}

pub struct Exec<'a> {
    pub helper: &'a Helper,
    pub command: &'a [String],
    pub inherited: &'a BTreeMap<String, String>,
    pub profile_env: &'a BTreeMap<String, String>,
    pub deny_read: &'a [String],
    pub deny_read_except: &'a [String],
    pub deny_write: &'a [String],
    pub write_roots: &'a [String],
    pub proxy_ports: [u16; 2],
    pub allow_loopback: bool,
    pub holder: u32,
    pub cwd: &'a str,
    pub quiet: bool,
}
// 刻意不派生 Debug：env 中可能有代理认证材料。
pub struct Spawn {
    pub argv: Vec<String>,
    pub env: BTreeMap<String, String>,
}
pub fn wrap_with_sandbox(_: &str) -> Result<String, Error> {
    Err(Error::new("backend_unsupported", SHELL_STRING_ERROR))
}
pub fn shell_command(command: &str, system_root: &str) -> Vec<String> {
    vec![
        format!("{}\\System32\\cmd.exe", system_root.trim_end_matches('\\')),
        "/d".into(),
        "/s".into(),
        "/c".into(),
        command.into(),
    ]
}
pub fn wrap_with_sandbox_argv(p: &Exec<'_>) -> Result<Spawn, Error> {
    let [http, socks] = p.proxy_ports;
    let generated: BTreeMap<_, _> = srt_core::env::generate_proxy_env(
        &srt_core::env::ProxyEnv {
            http_port: Some(http),
            socks_port: Some(socks),
            skip_tmpdir: true,
            platform: "windows",
            ..Default::default()
        },
        p.inherited,
    )
    .into_iter()
    .filter_map(|s| s.split_once('=').map(|(k, v)| (k.into(), v.into())))
    .filter(|(k, _): &(String, String)| !k.eq_ignore_ascii_case("no_proxy"))
    .collect();
    let mut base = BTreeMap::new();
    for key in ["PATH", "PATHEXT"] {
        if let Some((_, value)) = p
            .inherited
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
        {
            base.insert(key.into(), value.clone());
        }
    }
    base.insert("NODE_USE_ENV_PROXY".into(), "1".into());
    if p.allow_loopback {
        base.insert("no_proxy".into(), "localhost,127.0.0.1,::1".into());
    }
    let mut git = BTreeMap::from([
        (
            "GIT_CONFIG_COUNT".into(),
            (p.write_roots.len() + 2).to_string(),
        ),
        ("GIT_CONFIG_KEY_0".into(), "http.sslBackend".into()),
        ("GIT_CONFIG_VALUE_0".into(), "openssl".into()),
    ]);
    for (i, path) in std::iter::once(p.cwd)
        .chain(p.write_roots.iter().map(String::as_str))
        .enumerate()
    {
        git.insert(format!("GIT_CONFIG_KEY_{}", i + 1), "safe.directory".into());
        git.insert(
            format!("GIT_CONFIG_VALUE_{}", i + 1),
            path.replace('\\', "/"),
        );
    }
    let overlay = merge_env(&[&base, p.profile_env, &generated, &git]);
    let mut args = vec!["exec".into()];
    if p.quiet {
        args.push("--quiet".into());
    }
    args.extend([
        "--held-by".into(),
        p.holder.to_string(),
        "--write-restricted-token".into(),
    ]);
    for (flag, paths) in [
        ("--write-root", p.write_roots),
        ("--deny-read", p.deny_read),
        ("--deny-read-except", p.deny_read_except),
        ("--deny-write", p.deny_write),
    ] {
        for path in paths {
            args.extend([flag.into(), path.clone()]);
        }
    }
    if p.allow_loopback {
        args.push("--allow-loopback".into());
    }
    for (key, value) in overlay {
        args.extend(["--env".into(), format!("{key}={value}")]);
    }
    args.push("--".into());
    args.extend_from_slice(p.command);
    let argv = p.helper.argv(&args);
    if argv.iter().any(|s| s.contains('\0')) {
        return Err(Error::new(
            "spawn_failed",
            "Windows sandbox argv contains NUL",
        ));
    }
    let estimate = argv
        .iter()
        .map(|s| s.encode_utf16().count() + 3)
        .sum::<usize>();
    if estimate > 30_000 {
        return Err(Error::new(
            "argv_too_long",
            format!(
                "Windows sandbox argv is ~{estimate} chars (CreateProcessW limit is 32 767). Besides the command itself it carries {} per-command read denies, {} session grants beneath them, {} write denies and {} write roots; the command was not run with fewer.",
                p.deny_read.len(),
                p.deny_read_except.len(),
                p.deny_write.len(),
                p.write_roots.len()
            ),
        ));
    }
    Ok(Spawn {
        argv,
        env: merge_env(&[p.inherited, &generated]),
    })
}

pub fn validate_session(config: &Value) -> Result<(), Error> {
    validate_backend(config)?;
    // Unix 代理尚未移植到 Windows；不允许没有代理时以直接网络替代。
    let unsupported = [
        "/network/tlsTerminate",
        "/credentials",
        "/seccomp",
        "/windows/sublayerGuid",
        "/windows/wfpSublayerGuid",
        "/windows/sandboxUser",
    ];
    if config.pointer("/filesystem/disabled") == Some(&Value::Bool(true)) {
        return Err(Error::new(
            "backend_unsupported",
            "filesystem.disabled is not supported on Windows in this build",
        ));
    }
    for key in unsupported {
        if config.pointer(key).is_some() {
            return Err(Error::new(
                "backend_unsupported",
                format!("{key} is not supported on Windows in this build"),
            ));
        }
    }
    for key in ["allowRead", "allowWrite"] {
        if config
            .pointer(&format!("/filesystem/{key}"))
            .and_then(Value::as_array)
            .is_some_and(|v| !v.is_empty())
        {
            return Err(Error::new(
                "backend_unsupported",
                format!(
                    "filesystem.{key}: Windows session grant/ranking is not supported in this build"
                ),
            ));
        }
    }
    for key in ["allowUnixSockets", "allowMachLookup"] {
        if config["network"][key]
            .as_array()
            .is_some_and(|a| !a.is_empty())
        {
            return Err(Error::new(
                "backend_unsupported",
                format!("network.{key} is not supported on Windows"),
            ));
        }
    }
    for key in [
        "allowAllUnixSockets",
        "allowAppleEvents",
        "allowPty",
        "enableWeakerNestedSandbox",
        "allowNestedUserNamespaces",
        "enableWeakerNetworkIsolation",
    ] {
        if config[key] == true || config["network"][key] == true {
            return Err(Error::new(
                "backend_unsupported",
                format!("{key} is not supported on Windows"),
            ));
        }
    }
    for key in ["httpProxyPort", "socksProxyPort"] {
        if config["network"][key]
            .as_u64()
            .is_none_or(|p| p == 0 || p > 65535)
        {
            return Err(Error::new(
                "backend_unsupported",
                "Windows local proxy is not supported in this build; configure both network.httpProxyPort and network.socksProxyPort for an externally enforced proxy",
            ));
        }
    }
    Ok(())
}
pub fn profile_env(raw: &Value) -> Result<BTreeMap<String, String>, Error> {
    if raw["state"] != "current"
        || raw["record_version"] != 1
        || !raw["exclusions"]
            .as_array()
            .is_some_and(|a| !a.is_empty() && a.iter().all(Value::is_string))
        || !raw["ungranted_only"]
            .as_array()
            .is_some_and(|a| a.iter().all(Value::is_string))
    {
        return Err(Error::new(
            "profile_grant_failed",
            "Windows profile read grant is not current or its record is unsupported. Run `srt windows-install` again.",
        ));
    }
    let mut env = BTreeMap::new();
    for name in [
        "NPM_CONFIG_USERCONFIG",
        "GIT_CONFIG_GLOBAL",
        "PIP_CONFIG_FILE",
        "MAVEN_ARGS",
        "RUSTUP_HOME",
        "CARGO_HOME",
    ] {
        if let Some(value) = raw["env"][name].as_str().filter(|s| !s.is_empty()) {
            env.insert(name.into(), value.into());
        }
    }
    Ok(env)
}
pub fn verify_result(status: i32, raw: &Value, allow: bool) -> Result<(), Error> {
    if status == 19
        || raw["allow_loopback_mismatch"] == true
        || raw["allow_loopback"].as_bool().is_some_and(|v| v != allow)
    {
        return Err(Error::new(
            "wfp_loopback_mismatch",
            "WFP egress fence does not match network.allowLocalBinding",
        ));
    }
    for key in [
        "egress_probe",
        "low_integrity_probe",
        "low_integrity_loopback_probe",
        "untrusted_integrity_probe",
        "untrusted_integrity_loopback_probe",
    ] {
        if matches!(raw[key].as_str(), Some("connected" | "refused")) || status == 3 {
            return Err(Error::new(
                "wfp_fence_inactive",
                "WFP egress fence is not active — a direct outbound connect was not blocked",
            ));
        }
    }
    if status != 0
        || raw["egress_probe"] != "blocked"
        || (allow && raw["open_loopback_probe"] != "connected")
    {
        return Err(Error::new(
            "wfp_verify_inconclusive",
            "WFP egress fence could not be verified; the command was not run",
        ));
    }
    Ok(())
}

pub struct Management {
    pub action: Vec<String>,
    pub profile: Vec<String>,
    pub status: Vec<String>,
    pub skip_profile: bool,
}
/// 输入已经由 commander 兼容层校验；只把已识别选项交给 vendor。
pub fn management_args(install: bool, args: &[String]) -> Management {
    let mut plan = Management {
        action: vec![if install {
            "install".into()
        } else {
            "uninstall".into()
        }],
        profile: vec!["profile".into(), "grant".into(), "--json".into()],
        status: vec!["status".into()],
        skip_profile: false,
    };
    let mut i = 0;
    while i < args.len() {
        let (name, attached) = args[i]
            .split_once('=')
            .map_or((args[i].as_str(), None), |(a, b)| (a, Some(b)));
        match name {
            "--skip-profile-grant" => plan.skip_profile = true,
            "--profile-exclude" | "--profile-include" | "--sublayer-guid"
            | "--proxy-port-range" | "--sandbox-user" => {
                let value = attached.or_else(|| {
                    i += 1;
                    args.get(i).map(String::as_str)
                });
                if let Some(value) = value {
                    if name.starts_with("--profile-") {
                        plan.profile.extend([
                            if name == "--profile-exclude" {
                                "--exclude".into()
                            } else {
                                "--include".into()
                            },
                            value.into(),
                        ]);
                    } else {
                        plan.action.extend([name.into(), value.into()]);
                        if name == "--sublayer-guid" {
                            plan.status.extend([name.into(), value.into()]);
                        }
                    }
                }
            }
            "--force" | "--allow-loopback" => plan.action.push(name.into()),
            _ => {}
        }
        i += 1;
    }
    plan
}

pub fn management_exit(status: i32) -> i32 {
    if status == 10 {
        2
    } else if status == 0 {
        0
    } else {
        1
    }
}
pub fn install_error(status: i32) -> &'static str {
    match status {
        12 => "install_wfp_failed",
        13 => "install_config_conflict",
        14 => "install_user_failed",
        17 => "install_ambient_failed",
        _ => "install_failed",
    }
}
pub fn launch_error(stderr: &str) -> Option<Error> {
    for line in stderr.lines() {
        let Ok(value) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        let (code, default) = match value["code"].as_str().unwrap_or("") {
            "profile_operation_in_progress" => (
                "profile_operation_in_progress",
                "a profile grant or forget is in progress",
            ),
            "session_ended" => (
                "session_ended",
                "the session that started this command ended; the command was terminated",
            ),
            "mapped_drive_cwd" => ("mapped_drive_cwd", "mapped/network-drive working directory"),
            "wfp_loopback_mismatch" => (
                "wfp_loopback_mismatch",
                "the installed loopback mode is not this session's",
            ),
            "seclogon_disabled" => (
                "seclogon_disabled",
                "Secondary Logon service is disabled or missing",
            ),
            _ => continue,
        };
        return Some(Error::new(
            code,
            value["message"].as_str().unwrap_or(default),
        ));
    }
    None
}
