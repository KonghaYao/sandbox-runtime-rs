//! 单线程隐藏入口专用；不得从代理运行时或其它多线程进程调用。
#![allow(unsafe_code)]

use nix::{
    libc,
    sys::{
        signal::{self, SaFlags, SigAction, SigHandler, SigSet, Signal},
        wait::{WaitStatus, waitpid},
    },
    unistd::{self, ForkResult, Pid},
};
use std::{
    ffi::OsString,
    io,
    os::unix::process::CommandExt,
    process::Command,
    sync::atomic::{AtomicI32, Ordering},
};

mod bpf;

static FORWARD_TARGET: AtomicI32 = AtomicI32::new(-1);
extern "C" fn forward(sig: libc::c_int) {
    let pid = FORWARD_TARGET.load(Ordering::Relaxed);
    if pid > 0 {
        // SAFETY: kill 是 async-signal-safe；目标来自成功的 fork。
        unsafe {
            libc::kill(pid, sig);
        }
    }
}
fn forwarders(target: Pid) -> Result<(), String> {
    FORWARD_TARGET.store(target.as_raw(), Ordering::Relaxed);
    let action = SigAction::new(
        SigHandler::Handler(forward),
        SaFlags::empty(),
        SigSet::empty(),
    );
    for sig in [
        Signal::SIGTERM,
        Signal::SIGINT,
        Signal::SIGHUP,
        Signal::SIGQUIT,
        Signal::SIGUSR1,
        Signal::SIGUSR2,
    ] {
        // SAFETY: handler 只做原子读取和 async-signal-safe 的 kill。
        unsafe { signal::sigaction(sig, &action) }.map_err(|e| format!("sigaction: {e}"))?;
    }
    Ok(())
}
fn reap(child: Pid) -> i32 {
    loop {
        match waitpid(Pid::from_raw(-1), None) {
            Ok(WaitStatus::Exited(pid, code)) if pid == child => return code,
            Ok(WaitStatus::Signaled(pid, sig, _)) if pid == child => return 128 + sig as i32,
            Ok(_) | Err(nix::errno::Errno::EINTR) => {}
            Err(_) => return 1,
        }
    }
}
fn checked(ret: libc::c_int, operation: &str) -> Result<(), String> {
    if ret < 0 {
        Err(format!("{operation}: {}", nix::errno::Errno::last().desc()))
    } else {
        Ok(())
    }
}
fn prctl(option: libc::c_int, value: libc::c_ulong, operation: &str) -> Result<(), String> {
    // SAFETY: 此处的 prctl 选项只接受整数，不接受指针。
    unsafe { checked(libc::prctl(option, value, 0, 0, 0), operation) }
}
fn unshare(flags: libc::c_int, operation: &str) -> Result<(), String> {
    // SAFETY: 只传内核定义的 namespace 标志；入口在启动其它线程之前执行。
    unsafe { checked(libc::unshare(flags), operation) }
}
fn write(path: &str, bytes: &str) -> Result<(), String> {
    use std::io::Write;
    std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|mut f| f.write_all(bytes.as_bytes()))
        .map_err(|e| format!("write {path}: {e}"))
}
fn fork() -> Result<ForkResult, String> {
    // SAFETY: 隐藏 dispatch 在 CLI/线程/异步运行时初始化前调用。
    unsafe { unistd::fork() }.map_err(|e| format!("fork: {e}"))
}
fn install(namespace: bool) -> Result<(), String> {
    let mut filter = if namespace {
        bpf::namespaces()
    } else {
        bpf::unix()
    };
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: prog 及连续 sock_filter 数组在 syscall 期间有效，内核会复制它们。
    unsafe {
        checked(
            libc::prctl(libc::PR_SET_SECCOMP, 2, &prog),
            "prctl(PR_SET_SECCOMP)",
        )
    }
}
fn fork_ready(protect_parent: bool) -> Result<ForkResult, String> {
    use std::{
        io::{Read, Write},
        os::unix::net::UnixStream,
    };
    // 防止父进程过滤器/信号设置失败时，已 fork 的 worker 仍抢先执行命令。
    let (mut receive, mut send) = UnixStream::pair().map_err(|e| format!("socketpair: {e}"))?;
    let result = fork()?;
    match result {
        ForkResult::Parent { child } => {
            drop(receive);
            forwarders(child)?;
            if protect_parent {
                prctl(
                    libc::PR_SET_NO_NEW_PRIVS,
                    1,
                    "prctl(PR_SET_NO_NEW_PRIVS, stub)",
                )?;
                install(true)?;
            }
            send.write_all(&[1])
                .map_err(|e| format!("release child: {e}"))?;
        }
        ForkResult::Child => {
            drop(send);
            let mut ready = [0];
            receive
                .read_exact(&mut ready)
                .map_err(|e| format!("parent setup failed: {e}"))?;
        }
    }
    Ok(result)
}
fn inner(args: &[OsString], allow_nested: bool, made_userns: bool) -> Result<i32, String> {
    prctl(libc::PR_SET_DUMPABLE, 0, "prctl(PR_SET_DUMPABLE)")?;
    // SAFETY: 所有 C 字符串均静态且 NUL 结尾；不使用 data 指针。
    unsafe {
        checked(
            libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ),
            "mount(MS_PRIVATE)",
        )?;
        let ret = libc::mount(
            c"proc".as_ptr(),
            c"/proc".as_ptr(),
            c"proc".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            std::ptr::null(),
        );
        // 与 C helper 一致：被屏蔽的 /proc 的 domination check 可返回 EPERM。
        if ret < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            checked(ret, "mount(/proc)")?;
        }
    }
    if !allow_nested && made_userns {
        if let Err(e) = write("/proc/sys/user/max_user_namespaces", "0") {
            if std::env::var_os("SRT_DEBUG").is_some_and(|v| !v.is_empty()) {
                eprintln!(
                    "apply-seccomp: could not set user.max_user_namespaces ({e}); the seccomp filter alone keeps the command from making namespaces"
                );
            }
        }
    }
    // PR_CAP_AMBIENT_CLEAR_ALL = 4；清除 bwrap 为映射 uid 0 保留的 ambient capability。
    prctl(libc::PR_CAP_AMBIENT, 4, "prctl(PR_CAP_AMBIENT_CLEAR_ALL)")?;
    if let ForkResult::Parent { child } = fork_ready(false)? {
        return Ok(reap(child));
    }
    prctl(libc::PR_SET_NO_NEW_PRIVS, 1, "prctl(PR_SET_NO_NEW_PRIVS)")?;
    if !allow_nested {
        install(true)?;
    }
    install(false)?;
    let error = Command::new(&args[0])
        .args(&args[1..])
        .env_remove("SRT_ALLOW_NESTED_USERNS")
        .env_remove("SRT_OBSERVE_SOCK")
        .env_remove("SRT_ENCODED_CMD")
        .exec();
    Err(format!("execvp: {error}"))
}
fn run(args: &[OsString]) -> Result<i32, String> {
    if args.is_empty() {
        return Err("Usage: --srt-apply-seccomp <command> [args...]".into());
    }
    if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        return Err(format!(
            "[SeccompFilter] Unsupported architecture: {}. Only x64 and arm64 are supported.",
            std::env::consts::ARCH
        ));
    }
    if std::env::var_os("SRT_OBSERVE_SOCK").is_some_and(|v| !v.is_empty()) {
        return Err(
            "SRT_OBSERVE_SOCK / USER_NOTIF observation is not supported in this build".into(),
        );
    }
    let allow_nested = std::env::var_os("SRT_ALLOW_NESTED_USERNS").is_some_and(|v| v == "1");
    let mut made_userns = false;
    // SAFETY: 单线程入口，只传 namespace 标志；立即保存 errno。
    let first = unsafe { libc::unshare(libc::CLONE_NEWPID | libc::CLONE_NEWNS) };
    if first < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EPERM) {
            return Err(format!(
                "unshare(CLONE_NEWPID|CLONE_NEWNS): {}",
                nix::errno::Errno::from_i32(error.raw_os_error().unwrap_or(libc::EIO)).desc()
            ));
        }
        let uid = unistd::geteuid();
        let gid = unistd::getegid();
        prctl(libc::PR_SET_DUMPABLE, 1, "prctl(PR_SET_DUMPABLE)")?;
        unshare(libc::CLONE_NEWUSER, "unshare(CLONE_NEWUSER)")?;
        made_userns = true;
        write("/proc/self/setgroups", "deny")?;
        write("/proc/self/uid_map", &format!("{uid} {uid} 1\n"))?;
        write("/proc/self/gid_map", &format!("{gid} {gid} 1\n"))?;
        unshare(
            libc::CLONE_NEWPID | libc::CLONE_NEWNS,
            "unshare(CLONE_NEWPID|CLONE_NEWNS) after userns",
        )?;
    }
    prctl(libc::PR_SET_DUMPABLE, 0, "prctl(PR_SET_DUMPABLE)")?;
    match fork_ready(!allow_nested)? {
        ForkResult::Parent { child } => Ok(reap(child)),
        ForkResult::Child => inner(args, allow_nested, made_userns),
    }
}
/// 仅由 argv[1] 隐藏 dispatch 调用；任何失败都不会执行用户命令。
pub fn apply(args: &[OsString]) -> i32 {
    match run(args) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("apply-seccomp: {error}");
            1
        }
    }
}
