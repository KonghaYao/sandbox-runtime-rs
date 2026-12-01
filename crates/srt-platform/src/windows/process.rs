//! Windows 子进程执行；不把 argv/env 或子进程输出拼入错误，避免泄露凭证。
use super::{DISPATCH, Error, Helper};
use serde_json::Value;
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub struct ResultOutput {
    pub code: i32,
    pub stdout: Vec<u8>,
}
pub fn run(
    helper: &Helper,
    args: &[String],
    input: Option<&Value>,
    timeout: Duration,
) -> Result<ResultOutput, Error> {
    let mut child = Command::new(&helper.exe)
        .arg(DISPATCH)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|_| Error::new("spawn_failed", format!("srt-win {}: spawn failed", args[0])))?;
    let mut stdout = child.stdout.take().expect("已设置 stdout pipe");
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        // 持续排空管道，限制保留的 JSON 大小。
        let mut chunk = [0; 8192];
        let mut oversized = false;
        loop {
            let n = stdout.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            if bytes.len() + n > 8 * 1024 * 1024 {
                oversized = true;
            } else if !oversized {
                bytes.extend_from_slice(&chunk[..n]);
            }
        }
        if oversized {
            Err(std::io::Error::other("output limit exceeded"))
        } else {
            Ok(bytes)
        }
    });
    let writer = input.map(|value| {
        let mut stdin = child.stdin.take().expect("已设置 stdin pipe");
        let bytes = serde_json::to_vec(value).expect("Value 可序列化");
        std::thread::spawn(move || stdin.write_all(&bytes))
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if start.elapsed() < timeout => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                break Err(Error::new(
                    "srt_win_timeout",
                    format!(
                        "srt-win {} timed out after {}ms",
                        args[0],
                        timeout.as_millis()
                    ),
                ));
            }
            Err(_) => break Err(Error::new("spawn_failed", "could not wait for srt-win")),
        }
    };
    if status.is_err() {
        let _ = child.kill();
        let _ = child.wait();
        // UAC 的提升进程可能仍持有 pipe：不在超时路径 join。
        return Err(status.expect_err("已检查错误"));
    }
    if let Some(writer) = writer {
        writer
            .join()
            .ok()
            .and_then(Result::ok)
            .ok_or_else(|| Error::new("spawn_failed", "could not send Windows ACL input"))?;
    }
    let stdout = reader.join().ok().and_then(Result::ok).ok_or_else(|| {
        Error::new(
            "srt_win_json_invalid",
            "could not read bounded srt-win output",
        )
    })?;
    Ok(ResultOutput {
        code: status?.code().unwrap_or(1),
        stdout,
    })
}
pub fn json(helper: &Helper, args: &[String], timeout: Duration) -> Result<Value, Error> {
    let output = run(helper, args, None, timeout)?;
    if output.code != 0 {
        return Err(Error::new(
            "srt_win_failed",
            format!("srt-win {} exited {}", args[0], output.code),
        ));
    }
    serde_json::from_slice(&output.stdout).map_err(|_| {
        Error::new(
            "srt_win_json_invalid",
            format!("srt-win {}: unparseable JSON output", args[0]),
        )
    })
}
pub fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| (*s).into()).collect()
}
