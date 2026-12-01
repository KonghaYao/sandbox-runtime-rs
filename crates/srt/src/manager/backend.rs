use serde_json::Value;

// 必须检查原始 JSON：Phase 1 schema 会剥离未知字段，不能丢掉 decider 等安全请求。
pub fn unsupported(config: &Value) -> Option<String> {
    #[cfg(windows)]
    if let Err(error) = srt_platform::windows::validate_backend(config) {
        // 非法枚举交给 schema 生成 TS 同款 issue；MXC 不得回落。
        if config.pointer("/windows/backend").and_then(Value::as_str) == Some("mxc") {
            return Some(error.to_string());
        }
    }
    let mut keys = std::collections::BTreeSet::new();
    #[cfg(windows)]
    for pointer in [
        "/credentials/source",
        "/credentials/entries",
        "/credentials/hosts",
        "/network/tlsTerminate/caKeyDir",
    ] {
        if config.pointer(pointer).is_some() {
            keys.insert(pointer.trim_start_matches('/').replace('/', "."));
        }
    }
    if config
        .pointer("/git/safeDirectories")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
    {
        keys.insert("git.safeDirectories".to_owned());
    }
    if let Some(root) = config.as_object() {
        const SUPPORTED_ROOT: &[&str] = &[
            #[cfg(windows)]
            "windows",
            "network",
            "filesystem",
            "credentials",
            "ignoreViolations",
            "enableWeakerNestedSandbox",
            "allowNestedUserNamespaces",
            "enableWeakerNetworkIsolation",
            "allowAppleEvents",
            "ripgrep",
            "mandatoryDenySearchDepth",
            "allowPty",
            "seccomp",
            "git",
            #[cfg(target_os = "linux")]
            "bwrapPath",
            #[cfg(target_os = "linux")]
            "socatPath",
        ];
        for key in root.keys() {
            if !SUPPORTED_ROOT.contains(&key.as_str()) {
                keys.insert(key.clone());
            }
        }
    }
    #[cfg(windows)]
    if let Some(windows) = config.get("windows").and_then(Value::as_object) {
        for key in windows.keys() {
            if ![
                "backend",
                "sandboxUser",
                "sublayerGuid",
                "wfpSublayerGuid",
                "proxyPortRange",
                "srtWin",
            ]
            .contains(&key.as_str())
            {
                keys.insert(format!("windows.{key}"));
            }
        }
        if let Some(helper) = windows.get("srtWin").and_then(Value::as_object) {
            for key in helper.keys() {
                if key != "path" {
                    keys.insert(format!("windows.srtWin.{key}"));
                }
            }
        }
    }
    if let Some(seccomp) = config.get("seccomp").and_then(Value::as_object) {
        for key in seccomp.keys() {
            if !["applyPath", "argv0"].contains(&key.as_str()) {
                keys.insert(format!("seccomp.{key}"));
            }
        }
    }
    if let Some(filesystem) = config.get("filesystem").and_then(Value::as_object) {
        const SUPPORTED_FS: &[&str] = &[
            "disabled",
            "denyRead",
            "allowRead",
            "allowWrite",
            "denyWrite",
            "allowGitConfig",
        ];
        for key in filesystem.keys() {
            if !SUPPORTED_FS.contains(&key.as_str()) {
                keys.insert(format!("filesystem.{key}"));
            }
        }
    }
    if let Some(network) = config.get("network").and_then(Value::as_object) {
        // 未列出的网络能力必须在 schema 剥离字段前拒绝，避免静默丢掉安全请求。
        const SUPPORTED: &[&str] = &[
            "allowedDomains",
            "deniedDomains",
            "deniedDomainReasons",
            "strictAllowlist",
            "tlsTerminate",
            "refuseOpaqueTunnels",
            "requireHostMatch",
            "deniedResolvedAddresses",
            "httpProxyPort",
            "socksProxyPort",
            "allowUnixSockets",
            "allowAllUnixSockets",
            "allowLocalBinding",
            "allowMachLookup",
        ];
        for key in network.keys() {
            if !SUPPORTED.contains(&key.as_str()) {
                keys.insert(format!("network.{key}"));
            }
        }
    }
    (!keys.is_empty()).then(|| {
        format!(
            "Unsupported configuration keys in this build: {}. Refusing to run without the requested configuration.",
            keys.into_iter().collect::<Vec<_>>().join(", ")
        )
    })
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn run(
    config: &Value,
    home: &str,
    command: &str,
    control_fd: Option<i32>,
    _debug: bool,
) -> Result<(i32, String), String> {
    use srt_core::env::{ProxyEnv, generate_proxy_env};
    #[cfg(target_os = "macos")]
    use srt_core::{
        defaults::default_write_paths,
        path,
        path_entries::{ListKind, PathEntry},
    };
    #[cfg(target_os = "macos")]
    use srt_platform::macos::{Policy, both_spellings, entries, mandatory};
    use std::collections::BTreeMap;
    #[cfg(target_os = "linux")]
    let _reaper =
        srt_platform::linux::reaper::ProcessReaper::new().map_err(|e| format!("Error: {e}\n"))?;
    #[cfg(target_os = "linux")]
    let deps = srt_platform::linux::dependencies::Dependencies::check(config)?;
    #[cfg(target_os = "linux")]
    if _debug {
        for warning in &deps.warnings {
            eprintln!("{}", srt_core::util::debug::format(warning));
        }
    }
    let network = &config["network"];
    let port = |key: &str| {
        network[key]
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .filter(|n| *n > 0)
    };
    let external = port("httpProxyPort").zip(port("socksProxyPort"));
    let proxy = if external.is_none() {
        if ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"]
            .iter()
            .any(|key| std::env::var_os(key).is_some_and(|v| !v.is_empty()))
        {
            return Err("Error: parent proxy environment is not supported in this build\n".into());
        }
        Some(srt_proxy::Proxy::start(config.clone()).map_err(|e| {
            if e.to_string().starts_with("credentials.")
                || e.kind() == std::io::ErrorKind::InvalidInput
                    && e.to_string().starts_with("extract pattern /")
            {
                return format!("Error: {e}\n");
            }
            format!(
                "Error: Failed to start local proxy ({})\n",
                if e.kind() == std::io::ErrorKind::InvalidInput {
                    e.to_string()
                } else {
                    srt_core::config::loader::errno_name(&e).to_owned()
                }
            )
        })?)
    } else {
        None
    };
    let external_ca = if external.is_some() {
        config
            .pointer("/network/tlsTerminate")
            .map(|_| srt_proxy::mitm::MitmCa::create_checked(config))
            .transpose()
            .map_err(|e| format!("Error: {e}\n"))?
    } else {
        None
    };
    let ca = proxy.as_ref().and_then(|p| p.ca()).or(external_ca.as_ref());
    let (http_port, socks_port) = external.unwrap_or_else(|| {
        let port = proxy.as_ref().expect("本地代理已启动").port;
        (port, port)
    });
    let standalone;
    let credentials = if let Some(proxy) = &proxy {
        proxy.state.credential_restrictions()
    } else {
        standalone = srt_proxy::credential::Credentials::build(config, &std::env::vars().collect())
            .map_err(|e| format!("Error: {e}\n"))?;
        if !standalone.set_env.is_empty() {
            return Err(
                "Error: credential injection requires the local proxy in this build\n".into(),
            );
        }
        &standalone
    };
    let _control = control_fd.map(|fd| {
        super::control::Control::start(fd, proxy.as_ref().map(|p| std::sync::Arc::clone(&p.state)))
    });
    let cwd = std::env::current_dir().map_err(|e| format!("Error: {e}\n"))?;
    let fs = &config["filesystem"];
    #[cfg(target_os = "macos")]
    let policy = {
        let list = |key: &str| {
            fs[key]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(PathEntry::from_json)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        };
        let deny = list("denyRead");
        let allow = list("allowRead");
        let mut writes = default_write_paths(home, &deny, &allow, &cwd)
            .into_iter()
            .map(PathEntry::Literal)
            .collect::<Vec<_>>();
        writes.extend(list("allowWrite"));
        let strings = |key: &str| {
            network[key]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        };
        let mut write_denies = entries(&list("denyWrite"), ListKind::Deny, home, &cwd);
        write_denies.extend(mandatory(&cwd, fs["allowGitConfig"] == true, home));
        let mut policy = Policy {
            http_port,
            socks_port,
            disabled: fs["disabled"] == true,
            read_denies: both_spellings(entries(&deny, ListKind::Deny, home, &cwd), ListKind::Deny),
            read_allows: both_spellings(
                entries(&allow, ListKind::Allow, home, &cwd),
                ListKind::Allow,
            ),
            own_read: both_spellings(
                ca.map(|ca| {
                    vec![srt_platform::macos::Entry::literal(
                        ca.trust_bundle_path.to_string_lossy().into_owned(),
                    )]
                })
                .unwrap_or_default(),
                ListKind::Allow,
            ),
            protected_read: both_spellings(
                ca.map(|ca| {
                    [&ca.cert_path, &ca.key_path]
                        .into_iter()
                        .map(std::path::PathBuf::as_path)
                        .chain(ca.key_dir())
                        .map(|p| {
                            srt_platform::macos::Entry::literal(path::normalize(
                                &p.to_string_lossy(),
                                true,
                                home,
                                &cwd,
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default(),
                ListKind::Deny,
            ),
            protected_write: both_spellings(
                ca.and_then(|ca| ca.key_dir())
                    .map(|p| {
                        vec![srt_platform::macos::Entry::literal(
                            p.to_string_lossy().into_owned(),
                        )]
                    })
                    .unwrap_or_default(),
                ListKind::Deny,
            ),
            write_roots: entries(&writes, ListKind::Allow, home, &cwd),
            write_denies,
            unix_sockets: strings("allowUnixSockets")
                .iter()
                .map(|p| path::normalize(p, false, home, &cwd))
                .collect(),
            all_unix_sockets: network["allowAllUnixSockets"] == true,
            local_binding: network["allowLocalBinding"] == true,
            mach_lookup: strings("allowMachLookup"),
            pty: config["allowPty"] == true,
            apple_events: config["allowAppleEvents"] == true,
            weaker_network: config["enableWeakerNetworkIsolation"] == true,
        };
        policy.protected_read.extend(both_spellings(
            entries(
                &credentials
                    .deny_files
                    .iter()
                    .cloned()
                    .map(PathEntry::Literal)
                    .chain(
                        credentials
                            .deny_file_patterns
                            .iter()
                            .cloned()
                            .map(PathEntry::Spelled),
                    )
                    .collect::<Vec<_>>(),
                ListKind::Deny,
                home,
                &cwd,
            ),
            ListKind::Deny,
        ));
        policy
    };
    let inherited = std::env::vars_os()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    use base64::Engine;
    let encoded_command = if let Some(proxy) = &proxy {
        proxy.state.register_command(command, None)
    } else {
        base64::engine::general_purpose::STANDARD
            .encode(srt_core::attribution::cut_utf16(command, 100))
    };
    let mut env = generate_proxy_env(
        &ProxyEnv {
            http_port: Some(if cfg!(target_os = "linux") {
                3128
            } else {
                http_port
            }),
            socks_port: Some(if cfg!(target_os = "linux") {
                1080
            } else {
                socks_port
            }),
            auth_token: proxy.as_ref().map(|p| p.token.as_str()),
            ca_cert_path: ca.and_then(|ca| ca.trust_bundle_path.to_str()),
            encoded_command: Some(&encoded_command),
            skip_tmpdir: fs["disabled"] == true,
            platform: if cfg!(target_os = "linux") {
                "linux"
            } else {
                "macos"
            },
        },
        &inherited,
    )
    .into_iter()
    .filter_map(|s| s.split_once('=').map(|(k, v)| (k.to_owned(), v.to_owned())))
    .collect::<BTreeMap<_, _>>();
    env.insert("PWD".into(), cwd.to_string_lossy().into_owned());
    let java = inherited
        .get("JAVA_TOOL_OPTIONS")
        .filter(|s| !s.is_empty())
        .map_or(String::new(), |s| format!("{s} "));
    env.insert(
        "JAVA_TOOL_OPTIONS".into(),
        format!("{java}-Djava.net.preferIPv4Stack=true"),
    );
    let shell =
        srt_core::util::which::which("bash", &std::env::var_os("PATH").unwrap_or_default(), &cwd)
            .ok_or("Error: Shell 'bash' not found in PATH\n")?;
    // CLI 与 TS 一样不启用 log stream（initialize 的第三个参数默认 false）。
    env.extend(credentials.set_env.clone());
    // macOS 的 env preamble 最后施加 deny；Linux 按 TS 先 unset 再设置代理 env。
    #[cfg(target_os = "macos")]
    for name in &credentials.unset_env {
        env.remove(name);
    }
    #[cfg(target_os = "linux")]
    {
        use srt_platform::linux::{Invocation, bridge::Bridge, mounts::MountPlan};
        let bridge = Bridge::start(&deps.socat, http_port, socks_port)
            .map_err(|e| format!("Error: {e}\n"))?;
        let mut protected = credentials.deny_files.clone();
        protected.extend(
            credentials
                .deny_file_patterns
                .iter()
                .map(|p| {
                    srt_core::path::lexical_absolute(&srt_core::path::expand_tilde(p, home), &cwd)
                        .to_string_lossy()
                        .into_owned()
                })
                .collect::<Vec<_>>(),
        );
        if credentials
            .deny_file_patterns
            .iter()
            .any(|p| srt_core::glob::contains_glob_for_platform(p))
        {
            return Err(
                "Error: Linux credential deny glob expansion is not implemented in Phase 5a\n"
                    .into(),
            );
        }
        if let Some(ca) = ca {
            if let Some(dir) = ca.key_dir() {
                protected.push(dir.to_string_lossy().into_owned());
            }
            protected.extend([
                ca.cert_path.to_string_lossy().into_owned(),
                ca.key_path.to_string_lossy().into_owned(),
            ]);
        }
        let own_read = ca
            .map(|ca| vec![ca.trust_bundle_path.to_string_lossy().into_owned()])
            .unwrap_or_default();
        let plan = MountPlan::build(config, &deps, home, &protected, &own_read)
            .map_err(|e| format!("Error: {e}\n"))?;
        if std::env::var_os("SRT_DEBUG").is_some() {
            for p in &plan.skipped {
                eprintln!("[Sandbox Linux] Skipping write path: {p}");
            }
        }
        env.insert(
            "CLAUDE_CODE_HOST_HTTP_PROXY_PORT".into(),
            http_port.to_string(),
        );
        env.insert(
            "CLAUDE_CODE_HOST_SOCKS_PROXY_PORT".into(),
            socks_port.to_string(),
        );
        let invocation = Invocation::build(
            config,
            &deps,
            &plan,
            &bridge,
            (&env, &credentials.unset_env),
            &shell,
            command,
        );
        srt_platform::linux::execute(&deps.bwrap, &invocation).map_err(|e| format!("Error: {e}\n"))
    }
    #[cfg(target_os = "macos")]
    srt_platform::macos::execute(
        &policy.profile(),
        &shell,
        command,
        &env,
        &credentials.unset_env,
    )
    .map_err(|e| format!("{e}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn safety_capabilities_are_not_silently_dropped() {
        for value in [
            json!({"seccomp":{"unknown":true}}),
            json!({"network":{"decider":{}}}),
            json!({"network":{"mitmProxy":{}}}),
            json!({"network":{"filterRequest":{}}}),
            json!({"network":{"mitmProxy":{}}}),
            json!({"network":{"filterRequest":{}}}),
            json!({"network":{"parentProxy":{}}}),
        ] {
            assert!(
                unsupported(&value)
                    .unwrap()
                    .starts_with("Unsupported configuration keys in this build: ")
            );
        }
        assert!(unsupported(&json!({"seccomp":{}})).is_none());
        assert!(unsupported(&json!({"network":{"tlsTerminate":{}}})).is_none());
        assert!(unsupported(&json!({"credentials":{}})).is_none());
    }
}
