use nix::{
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
use std::{
    io::{self, Read},
    os::unix::process::CommandExt,
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

// 同时读两条管道，防止 rg 输出填满后阻塞；所有 probe 有截止时间。
pub(super) fn output(command: &mut Command, timeout: Duration) -> io::Result<Output> {
    let mut child = command
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdout = child.stdout.take().expect("stdout 已设为管道");
    let mut stderr = child.stderr.take().expect("stderr 已设为管道");
    let out = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.read_to_end(&mut bytes).map(|_| bytes)
    });
    let err = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr.read_to_end(&mut bytes).map(|_| bytes)
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if start.elapsed() < timeout => std::thread::sleep(Duration::from_millis(5)),
            result => {
                let _ = killpg(Pid::from_raw(child.id() as i32), Signal::SIGKILL);
                let _ = child.wait();
                break Err(result.err().unwrap_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "sandbox dependency probe timed out",
                    )
                }));
            }
        }
    };
    // probe 派生的进程也不能持有输出管道导致 join 永不结束。
    let _ = killpg(Pid::from_raw(child.id() as i32), Signal::SIGKILL);
    let stdout = out
        .join()
        .map_err(|_| io::Error::other("stdout reader failed"))??;
    let stderr = err
        .join()
        .map_err(|_| io::Error::other("stderr reader failed"))??;
    Ok(Output {
        status: status?,
        stdout,
        stderr,
    })
}
