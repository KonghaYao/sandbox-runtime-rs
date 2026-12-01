use nix::{
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
use signal_hook::{
    consts::{SIGINT, SIGTERM},
    iterator::Signals,
};
use std::{
    collections::BTreeMap,
    os::unix::process::{CommandExt, ExitStatusExt},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
};

// signal-hook 安全封装信号处理；本 crate 不包含 unsafe 或 pre_exec。
pub fn execute(
    profile: &str,
    shell: &std::path::Path,
    command: &str,
    env: &BTreeMap<String, String>,
    unset_env: &[String],
) -> Result<(i32, String), String> {
    // 单次 CLI 执行：在启动信号线程前禁止继承宿主额外 fd，保持 TS 的
    // POSIX_SPAWN_CLOEXEC_DEFAULT 语义。失败必须拒绝，而不能泄漏描述符。
    close_on_exec()?;
    let mut signals = Signals::new([SIGINT, SIGTERM])
        .map_err(|_| "Failed to install signal handlers".to_owned())?;
    let handle = signals.handle();
    // 从注册信号到 spawn 之间的中断不能丢失；互斥量把生成子进程与转发串行化。
    let state = Arc::new(Mutex::new((None::<Pid>, None::<i32>)));
    let forwarding = Arc::clone(&state);
    let worker = std::thread::spawn(move || {
        for signal in signals.forever() {
            let mut state = forwarding.lock().expect("信号状态锁");
            state.1 = Some(signal);
            if let Some(pid) = state.0 {
                let _ = killpg(pid, Signal::try_from(signal).expect("已注册信号"));
                let watchdog = Arc::clone(&forwarding);
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    let state = watchdog.lock().expect("信号状态锁");
                    if state.0 == Some(pid) {
                        let _ = killpg(pid, Signal::SIGKILL);
                    }
                });
            }
        }
    });
    let result = (|| {
        let mut spawning = state.lock().expect("信号状态锁");
        if let Some(signal) = spawning.1 {
            return Err(format!(
                "Error: interrupted by {}",
                Signal::try_from(signal).expect("已注册信号")
            ));
        }
        let mut child_command = Command::new("/usr/bin/sandbox-exec");
        for name in unset_env {
            child_command.env_remove(name);
        }
        let mut child = child_command
            .args(["-p", profile])
            .arg(shell)
            .args(["-c", command])
            .process_group(0)
            .envs(env)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("Failed to execute command: {}", spawn_error(&e)))?;
        spawning.0 = Some(Pid::from_raw(child.id() as i32));
        drop(spawning);
        let status = child
            .wait()
            .map_err(|e| format!("Failed to execute command: {e}"))?;
        let mut state = state.lock().expect("信号状态锁");
        if let Some(pid) = state.0.take() {
            let _ = killpg(pid, Signal::SIGKILL);
        }
        drop(state);
        if let Some(code) = status.code() {
            return Ok((code, String::new()));
        }
        match status.signal() {
            Some(SIGINT | SIGTERM) => Ok((0, String::new())),
            Some(signal) => {
                let name =
                    Signal::try_from(signal).map_or_else(|_| signal.to_string(), |s| s.to_string());
                Ok((1, format!("Process killed by signal: {name}\n")))
            }
            None => Ok((0, String::new())),
        }
    })();
    state.lock().expect("信号状态锁").0 = None;
    handle.close();
    let _ = worker.join();
    result
}
fn close_on_exec() -> Result<(), String> {
    use nix::fcntl::{FcntlArg, FdFlag, fcntl};
    let descriptors = std::fs::read_dir("/dev/fd")
        .map_err(|_| "Failed to prepare sandbox file descriptors".to_owned())?;
    for entry in descriptors {
        let entry = entry.map_err(|_| "Failed to inspect sandbox file descriptors".to_owned())?;
        let Some(fd) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
            .filter(|fd| *fd >= 3)
        else {
            continue;
        };
        match fcntl(fd, FcntlArg::F_GETFD) {
            Ok(flags) => {
                let flags = FdFlag::from_bits_truncate(flags) | FdFlag::FD_CLOEXEC;
                fcntl(fd, FcntlArg::F_SETFD(flags))
                    .map_err(|_| "Failed to protect sandbox file descriptors".to_owned())?;
            }
            Err(nix::errno::Errno::EBADF) => {}
            Err(_) => return Err("Failed to inspect sandbox file descriptors".into()),
        }
    }
    Ok(())
}

fn spawn_error(e: &std::io::Error) -> String {
    let name = srt_core::config::loader::errno_name(e);
    if name == "UNKNOWN" {
        e.to_string()
    } else {
        format!("spawn /usr/bin/sandbox-exec {name}")
    }
}
