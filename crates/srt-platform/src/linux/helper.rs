use serde_json::Value;
use srt_core::quote::quote;
use std::{os::unix::fs::PermissionsExt, path::PathBuf};

pub const UNAVAILABLE: &str = "seccomp not available - unix socket access not restricted";
pub const DISABLED: &str = "[Sandbox Linux] apply-seccomp binary not available - unix socket blocking disabled. Install @anthropic-ai/sandbox-runtime globally for full protection.";

pub struct Helper {
    pub path: PathBuf,
    builtin: bool,
    argv0: Option<String>,
}
impl Helper {
    pub fn resolve(config: &Value) -> Result<Option<Self>, String> {
        if config["seccomp"]["argv0"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
            && !config["seccomp"]["applyPath"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        {
            return Err("seccompConfig.argv0 requires seccompConfig.applyPath".into());
        }
        if config["network"]["allowAllUnixSockets"] == true {
            return Ok(None);
        }
        let explicit = config["seccomp"]["applyPath"]
            .as_str()
            .filter(|s| !s.is_empty())
            .filter(|s| {
                !matches!(std::fs::metadata(s), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            });
        if explicit.is_none() && !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
            return Err(format!(
                "[SeccompFilter] Unsupported architecture: {}. Only x64 and arm64 are supported.",
                std::env::consts::ARCH
            ));
        }
        let path = match explicit {
            Some(p) => PathBuf::from(p),
            None => std::env::current_exe()
                .map_err(|e| format!("Cannot resolve seccomp executable: {e}"))?,
        };
        // 显式存在的 helper 交给 shell 启动：权限错误必须返回 126，不能禁用过滤。
        // 缺失 override 已回退到内置入口；内置入口若不可用则明确失败。
        if explicit.is_none()
            && !(std::fs::metadata(&path)
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o444 != 0)
                && nix::unistd::access(
                    &path,
                    nix::unistd::AccessFlags::R_OK | nix::unistd::AccessFlags::X_OK,
                )
                .is_ok())
        {
            return Err("Built-in seccomp executable must be readable and executable".into());
        }
        Ok(Some(Self {
            path,
            builtin: explicit.is_none(),
            argv0: explicit.and_then(|_| {
                config["seccomp"]["argv0"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            }),
        }))
    }
    pub fn command(&self, config: &Value, shell: &std::path::Path, command: &str) -> String {
        let mut words = vec![self.path.to_string_lossy().into_owned()];
        if self.builtin {
            words.push("--srt-apply-seccomp".into());
        }
        words.extend([
            shell.to_string_lossy().into_owned(),
            "-c".into(),
            command.into(),
        ]);
        let argv0 = self
            .argv0
            .as_ref()
            .map(|s| format!("ARGV0={} ", quote(std::slice::from_ref(s))))
            .unwrap_or_default();
        format!(
            "SRT_ALLOW_NESTED_USERNS={} {argv0}{}",
            if config["allowNestedUserNamespaces"] == true {
                "1"
            } else {
                "0"
            },
            quote(&words)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn selection_and_environment_are_explicit() {
        let helper = Helper::resolve(&json!({"seccomp":{}})).unwrap().unwrap();
        let cmd = helper.command(&json!({}), std::path::Path::new("/bin/bash"), "echo 'ok'");
        assert!(cmd.starts_with("SRT_ALLOW_NESTED_USERNS=0 "));
        assert!(cmd.contains("--srt-apply-seccomp"));
        assert!(
            Helper::resolve(&json!({"network":{"allowAllUnixSockets":true}}))
                .unwrap()
                .is_none()
        );
        for argv0 in [None, Some("apply-seccomp")] {
            let fallback = Helper::resolve(&json!({"seccomp":{
                "applyPath":"/no/such/srt-helper", "argv0":argv0
            }}))
            .unwrap()
            .unwrap();
            assert_eq!(fallback.path, helper.path);
            assert!(fallback.builtin);
            assert!(fallback.argv0.is_none());
        }
        assert!(Helper::resolve(&json!({"seccomp":{"argv0":"apply-seccomp"}})).is_err());
        let external =
            Helper::resolve(&json!({"seccomp":{"applyPath":"/bin/sh","argv0":"apply-seccomp"}}))
                .unwrap()
                .unwrap();
        let cmd = external.command(
            &json!({"allowNestedUserNamespaces":true}),
            std::path::Path::new("/bin/bash"),
            "true",
        );
        assert!(cmd.starts_with("SRT_ALLOW_NESTED_USERNS=1 ARGV0="));
        assert!(!cmd.contains("--srt-apply-seccomp"));
    }
}
