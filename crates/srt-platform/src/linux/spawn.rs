use super::{
    Invocation,
    error::{ProfileError, ProfileErrorCode},
};
use nix::{
    fcntl::{FcntlArg, FdFlag, fcntl},
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
use signal_hook::{
    consts::{SIGINT, SIGTERM},
    iterator::Signals,
};
use std::{
    fs::{self, File},
    io::Write,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{OpenOptionsExt, PermissionsExt},
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::Path,
    process::Command,
    sync::{Arc, Mutex},
};

fn prepare(bwrap: &Path, invocation: &Invocation) -> Result<(Command, Option<File>), ProfileError> {
    use srt_core::quote::quote;
    let args = &invocation.args;
    if args.len() > 9000 {
        return Err(ProfileError::new(
            ProfileErrorCode::TooManyArguments,
            format!(
                "Sandbox profile has {} bwrap arguments and bwrap accepts at most 9000 (about 3000 mounts)",
                args.len()
            ),
        ));
    }
    if args.iter().any(|s| s.contains('\0')) {
        return Err(ProfileError::new(
            ProfileErrorCode::NulInPath,
            "Sandbox profile contains a path with a NUL byte, which neither a command line nor a file of bwrap arguments can carry",
        ));
    }
    let page = nix::unistd::sysconf(nix::unistd::SysconfVar::PAGE_SIZE)
        .ok()
        .flatten()
        .unwrap_or(4096) as usize;
    let limit = 32 * page - 1;
    let inline = quote(&[vec![bwrap.to_string_lossy().into_owned()], args.clone()].concat());
    if inline.len() <= limit - 4096 {
        let mut cmd = Command::new(bwrap);
        cmd.args(args);
        return Ok((cmd, None));
    }
    if args.len() + 2 > 9000 {
        return Err(ProfileError::new(
            ProfileErrorCode::TooManyArguments,
            "Sandbox profile is too long for the command line and, passed through a file, would exceed the 9000 arguments bwrap accepts",
        ));
    }
    // O_TMPFILE 无名称，其他沙箱无法替换 profile；父进程持有至命令结束。
    let mut file = ["/tmp", "/dev/shm"]
        .into_iter()
        .find_map(|dir| {
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .mode(0o600)
                .custom_flags(nix::libc::O_TMPFILE)
                .open(dir)
                .ok()
        })
        .ok_or_else(|| ProfileError::new(ProfileErrorCode::ArgsFileUnavailable,
            "Sandbox profile is too long for the command line and cannot be passed through a file"))?;
    for word in &args[invocation.mounts_start..invocation.mounts_end] {
        file.write_all(word.as_bytes())
            .and_then(|_| file.write_all(&[0]))
            .map_err(|_| {
                ProfileError::new(
                    ProfileErrorCode::ArgsFileUnavailable,
                    "Cannot write bwrap args file",
                )
            })?;
    }
    file.set_permissions(fs::Permissions::from_mode(0o400))
        .map_err(|_| {
            ProfileError::new(
                ProfileErrorCode::ArgsFileUnavailable,
                "Cannot protect bwrap args file",
            )
        })?;
    let path = format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd());
    let words = [
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "exec 9<\"$1\" && shift && exec \"$@\"".into(),
            "srt-args".into(),
            path,
            bwrap.to_string_lossy().into_owned(),
        ],
        args[..invocation.mounts_start].to_vec(),
        vec!["--args".into(), "9".into()],
        args[invocation.mounts_end..].to_vec(),
    ]
    .concat();
    let bytes = quote(&words).len();
    if bytes > limit {
        return Err(ProfileError::new(
            ProfileErrorCode::CommandTooLong,
            format!(
                "Sandboxed command is too long for one shell argument even with the mounts passed through a file ({bytes} bytes; the limit here is {limit})"
            ),
        ));
    }
    let mut cmd = Command::new(&words[0]);
    cmd.args(&words[1..]);
    Ok((cmd, Some(file)))
}

#[cfg(test)]
#[path = "spawn_tests.rs"]
mod tests;

pub fn execute(bwrap: &Path, invocation: &Invocation) -> Result<(i32, String), String> {
    for entry in
        fs::read_dir("/proc/self/fd").map_err(|_| "Failed to prepare sandbox file descriptors")?
    {
        let entry = entry.map_err(|_| "Failed to inspect sandbox file descriptors")?;
        if let Some(fd) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
            .filter(|n| *n >= 3)
        {
            if let Ok(flags) = fcntl(fd, FcntlArg::F_GETFD) {
                fcntl(
                    fd,
                    FcntlArg::F_SETFD(FdFlag::from_bits_truncate(flags) | FdFlag::FD_CLOEXEC),
                )
                .map_err(|_| "Failed to protect sandbox file descriptors")?;
            }
        }
    }
    let (mut command, _profile) = prepare(bwrap, invocation).map_err(|e| e.to_string())?;
    let mut signals =
        Signals::new([SIGINT, SIGTERM]).map_err(|_| "Failed to install signal handlers")?;
    let handle = signals.handle();
    let state = Arc::new(Mutex::new((None::<Pid>, None::<i32>)));
    let forwarding = Arc::clone(&state);
    let worker = std::thread::spawn(move || {
        for signal in signals.forever() {
            let mut state = forwarding.lock().expect("信号状态锁");
            state.1 = Some(signal);
            if let Some(pid) = state.0 {
                // 有意不同于 TS 的 child.kill：中断整个进程组，避免包装进程退出后
                // 后代继续执行；SIGINT 也保留超时强杀。对照见 phase5a 回归报告。
                let _ = killpg(pid, Signal::try_from(signal).expect("已注册信号"));
                let watchdog = Arc::clone(&forwarding);
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    if watchdog.lock().expect("信号状态锁").0 == Some(pid) {
                        let _ = killpg(pid, Signal::SIGKILL);
                    }
                });
            }
        }
    });
    let result = (|| {
        let mut state = state.lock().expect("信号状态锁");
        if state.1.is_some() {
            return Ok((0, String::new()));
        }
        let mut child = command
            .process_group(0)
            .spawn()
            .map_err(|e| format!("Failed to execute command: {e}"))?;
        state.0 = Some(Pid::from_raw(child.id() as i32));
        drop(state);
        let status = child
            .wait()
            .map_err(|e| format!("Failed to execute command: {e}"))?;
        Ok((
            status.code().unwrap_or_else(|| {
                if matches!(status.signal(), Some(SIGINT | SIGTERM)) {
                    0
                } else {
                    1
                }
            }),
            String::new(),
        ))
    })();
    if let Some(pid) = state.lock().expect("信号状态锁").0.take() {
        let _ = killpg(pid, Signal::SIGKILL);
    }
    handle.close();
    let _ = worker.join();
    result
}
