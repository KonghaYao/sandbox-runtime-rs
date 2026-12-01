use serde_json::Value;
use srt_core::util::which::which;
use std::{path::PathBuf, process::Command};

pub const SETFCAP_MISSING: &str = "running as uid 0 without CAP_SETFCAP in this process's capability bounding set - on kernels that enforce the CAP_SETFCAP requirement for mapping uid 0 into a user namespace (Linux 5.12 and distribution backports) every sandboxed command fails while writing a uid map (\"Operation not permitted\"). Grant CAP_SETFCAP to this process, or run as a non-root user";
pub struct Dependencies {
    pub bwrap: PathBuf,
    pub socat: PathBuf,
    pub rg: PathBuf,
    pub disable_userns: bool,
    pub helper: Option<super::helper::Helper>,
    pub add_setfcap: bool,
    pub warnings: Vec<String>,
}
fn resolve(config: &Value, key: &str, bin: &str, label: &str) -> Result<PathBuf, String> {
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let search = std::env::var_os("PATH").unwrap_or_default();
    if let Some(p) = config[key].as_str().filter(|s| !s.is_empty()) {
        let path = PathBuf::from(p);
        return nix::unistd::access(&path, nix::unistd::AccessFlags::X_OK)
            .map(|_| path)
            .map_err(|_| format!("{label} not executable at {p}"));
    }
    which(bin, &search, &cwd).ok_or_else(|| format!("{label} not installed"))
}
pub fn capability_bits(status: &str) -> Option<u64> {
    let read = |key: &str| {
        status.lines().find_map(|line| {
            line.strip_prefix(key)
                .and_then(|s| u64::from_str_radix(s.trim(), 16).ok())
        })
    };
    Some(read("CapBnd:")? | read("CapInh:")?)
}
impl Dependencies {
    fn probe(path: &std::path::Path, args: &[&str]) -> std::io::Result<std::process::Output> {
        super::probe::output(
            Command::new(path).args(args),
            std::time::Duration::from_secs(5),
        )
    }
    pub fn check(config: &Value) -> Result<Self, String> {
        let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
        let mut errors = Vec::new();
        let bwrap = resolve(config, "bwrapPath", "bwrap", "bubblewrap (bwrap)");
        let socat = resolve(config, "socatPath", "socat", "socat");
        for error in [&bwrap, &socat]
            .into_iter()
            .filter_map(|r| r.as_ref().err())
        {
            errors.push(error.clone());
        }
        let rg_name = config
            .pointer("/ripgrep/command")
            .and_then(Value::as_str)
            .unwrap_or("rg");
        let rg = which(rg_name, &std::env::var_os("PATH").unwrap_or_default(), &cwd);
        if rg.is_none() {
            errors.push(format!("ripgrep ({rg_name}) not found"));
        }
        let bits = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| capability_bits(&s))
            .unwrap_or(0);
        if nix::unistd::geteuid().is_root() && bits & (1 << 31) == 0 {
            if let Ok(bwrap) = &bwrap {
                let probe = Self::probe(bwrap, &["--unshare-user", "--dev-bind", "/", "/", "true"]);
                match probe {
                    Ok(output) if output.status.success() => {}
                    Ok(output) => {
                        let text = String::from_utf8_lossy(&output.stderr);
                        let refusal = text
                            .lines()
                            .map(str::trim)
                            .find(|s| !s.is_empty())
                            .unwrap_or("")
                            .chars()
                            .take(200)
                            .collect::<String>();
                        errors.push(if refusal.is_empty() {
                            SETFCAP_MISSING.into()
                        } else {
                            format!("{SETFCAP_MISSING} (bubblewrap: {refusal})")
                        });
                    }
                    Err(_) => errors.push(SETFCAP_MISSING.into()),
                }
            }
        }
        if !errors.is_empty() {
            return Err(format!(
                "Error: Sandbox dependencies not available: {}\n",
                errors.join(", ")
            ));
        }
        let bwrap = bwrap.expect("依赖已检查");
        let helper = super::helper::Helper::resolve(config).map_err(|e| format!("Error: {e}\n"))?;
        let mut warnings = Vec::new();
        if helper.is_none() && config["network"]["allowAllUnixSockets"] != true {
            warnings.extend([
                super::helper::UNAVAILABLE.into(),
                super::helper::DISABLED.into(),
            ]);
        }
        if let Ok(output) = Self::probe(&bwrap, &["--version"]) {
            let text = String::from_utf8_lossy(&output.stdout);
            if let Some(version) = text
                .split_whitespace()
                .find(|s| s.starts_with(|c: char| c.is_ascii_digit()))
            {
                let parts = version
                    .split('.')
                    .map(|s| s.parse::<u32>().unwrap_or(0))
                    .collect::<Vec<_>>();
                if (
                    parts.first().copied().unwrap_or(0),
                    parts.get(1).copied().unwrap_or(0),
                ) < (0, 5)
                {
                    warnings.push(format!("bubblewrap {version} at {} is older than 0.5.0: a denyRead entry or credential mask naming a path that is not a regular file (a fifo, socket or device node) cannot be applied on it. Everything else is unaffected", bwrap.display()));
                }
            }
        }
        use std::os::unix::fs::PermissionsExt;
        let disable_userns = std::fs::metadata(&bwrap)
            .is_ok_and(|m| m.permissions().mode() & 0o4000 == 0)
            && Self::probe(&bwrap, &["--help"])
                .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("--disable-userns"));
        if helper.is_none()
            && (!disable_userns || config["enableWeakerNestedSandbox"] == true)
            && config["allowNestedUserNamespaces"] != true
        {
            warnings.push("[Sandbox Linux] no seccomp helper in use, and bubblewrap cannot disable user namespaces (needs 0.8.0 or later, not setuid, and no enableWeakerNestedSandbox) - a sandboxed command that creates one can undo the write denies".into());
        }
        Ok(Self {
            bwrap,
            socat: socat.expect("依赖已检查"),
            rg: rg.expect("依赖已检查"),
            add_setfcap: helper.is_some()
                && nix::unistd::geteuid().is_root()
                && bits & (1 << 31) != 0,
            helper,
            disable_userns,
            warnings,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounding_union_not_effective() {
        assert_eq!(
            capability_bits("CapEff:\tffffffff\nCapBnd:\t80000000\nCapInh:\t1\n"),
            Some(0x80000001)
        );
        assert_eq!(capability_bits("CapEff:\tffffffff\n"), None);
    }
}
