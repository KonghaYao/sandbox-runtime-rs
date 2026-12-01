pub mod bridge;
pub mod dependencies;
pub mod error;
mod helper;
pub mod mounts;
mod probe;
pub mod reaper;
pub mod seccomp;
mod spawn;
mod temp;
pub use spawn::execute;

use dependencies::Dependencies;
use mounts::MountPlan;
use serde_json::Value;
use std::{collections::BTreeMap, path::Path};

// 不派生 Debug：argv 的环境操作含代理认证材料。
pub struct Invocation {
    pub args: Vec<String>,
    pub mounts_start: usize,
    pub mounts_end: usize,
}
impl Invocation {
    pub fn build(
        config: &Value,
        deps: &Dependencies,
        plan: &MountPlan,
        bridge: &bridge::Bridge,
        environment: (&BTreeMap<String, String>, &[String]),
        shell: &Path,
        command: &str,
    ) -> Self {
        let (env, unset) = environment;
        let mut args: Vec<String> = ["--new-session", "--die-with-parent"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        for key in unset {
            args.extend(["--unsetenv".into(), key.clone()]);
        }
        args.push("--unshare-net".into());
        for socket in [&bridge.http, &bridge.socks] {
            if socket == &bridge.socks
                && bridge.http == bridge.socks
                && args.iter().any(|s| s == &socket.to_string_lossy())
            {
                continue;
            }
            args.extend([
                "--bind".into(),
                socket.to_string_lossy().into_owned(),
                socket.to_string_lossy().into_owned(),
            ]);
        }
        for (key, value) in env {
            args.extend(["--setenv".into(), key.clone(), value.clone()]);
        }
        let mounts_start = args.len();
        args.extend(plan.mounts.iter().flat_map(|m| m.words()));
        for dest in &plan.read_only_tmpfs {
            args.extend(["--remount-ro".into(), dest.clone()]);
        }
        if let Some(helper) = &deps.helper {
            let exe = helper.path.to_string_lossy().into_owned();
            args.extend(["--ro-bind".into(), exe.clone(), exe]);
        }
        let mounts_end = args.len();
        args.extend(
            [
                "--dev",
                "/dev",
                "--unshare-pid",
                "--unshare-user",
                "--cap-drop",
                "ALL",
            ]
            .into_iter()
            .map(str::to_owned),
        );
        if deps.add_setfcap {
            args.extend(["--cap-add".into(), "CAP_SETFCAP".into()]);
        }
        if config["enableWeakerNestedSandbox"] == true {
            args.extend(["--bind", "/proc", "/proc"].into_iter().map(str::to_owned));
        } else {
            args.extend(["--proc", "/proc"].into_iter().map(str::to_owned));
        }
        args.extend(["--unsetenv".into(), "SRT_ALLOW_NESTED_USERNS".into()]);
        if deps.helper.is_none()
            && deps.disable_userns
            && config["allowNestedUserNamespaces"] != true
            && config["enableWeakerNestedSandbox"] != true
        {
            args.push("--disable-userns".into());
        }
        let workload = deps
            .helper
            .as_ref()
            .map(|helper| helper.command(config, shell, command))
            .unwrap_or_else(|| command.to_owned());
        args.extend([
            "--".into(),
            shell.to_string_lossy().into_owned(),
            "-c".into(),
            bridge::script(&deps.socat, &bridge.http, &bridge.socks, &workload),
        ]);
        Self {
            args,
            mounts_start,
            mounts_end,
        }
    }
}
