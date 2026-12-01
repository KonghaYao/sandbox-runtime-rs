use crate::cli::{Output, parse::Options};
use srt_core::config::loader::{LoadResult, load_guarded};

const FILE_RULES: &str =
    "this file's rules (its denyRead, allowRead and credential entries included)";
fn refuse(reason: &str, lost: &str) -> Output {
    Output::error(
        1,
        format!(
            "Error: {reason}\nRefusing to run with the built-in defaults, which would drop {lost}.\n"
        ),
    )
}
#[cfg(unix)]
fn probe_control_fd(fd: i32) -> nix::Result<usize> {
    nix::sys::uio::readv(fd, &mut [std::io::IoSliceMut::new(&mut [])])
}

pub fn run(o: Options) -> Output {
    let settings = o.settings.as_deref().filter(|s| !s.is_empty());
    let home = std::env::var_os("HOME")
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            #[cfg(unix)]
            {
                nix::unistd::User::from_uid(nix::unistd::Uid::current())
                    .ok()
                    .flatten()
                    .map(|u| u.dir.to_string_lossy().into_owned())
            }
            #[cfg(not(unix))]
            {
                std::env::var("USERPROFILE").ok()
            }
        })
        .unwrap_or_default();
    let default = srt_core::path::node_normalize(&format!("{home}/.srt-settings.json"));
    let path = settings.unwrap_or(&default);
    let debug = o.debug || std::env::var_os("SRT_DEBUG").is_some_and(|s| !s.is_empty());
    let mut prefix = String::new();
    let mut config = serde_json::json!({"network":{"allowedDomains":[],"deniedDomains":[]},"filesystem":{"denyRead":[],"allowWrite":[],"denyWrite":[]}});
    let mut unsupported = false;
    match load_guarded(path, |value| {
        let reason = super::backend::unsupported(value);
        unsupported = reason.is_some();
        reason
    }) {
        LoadResult::Ok(value) => config = value,
        LoadResult::Missing if settings.is_some() => {
            return refuse(
                &format!("{path} does not exist."),
                "the rules --settings asked for",
            );
        }
        LoadResult::Missing => {
            if debug {
                prefix =
                    format!("[SandboxDebug] No config found at {path}, using default config\n");
            }
        }
        LoadResult::Empty => {
            return refuse(
                &format!("{path} is empty. Delete it, or put a config in it."),
                FILE_RULES,
            );
        }
        LoadResult::Invalid(s) if unsupported => {
            return Output::error(1, format!("Error: {s}\n"));
        }
        LoadResult::Unreadable(s) | LoadResult::Invalid(s) => return refuse(&s, FILE_RULES),
    }
    #[cfg(unix)]
    if config
        .pointer("/credentials/source/fd")
        .and_then(serde_json::Value::as_i64)
        .is_some_and(|source| {
            o.control_fd.as_deref().and_then(|s| s.parse::<i64>().ok()) == Some(source)
        })
    {
        return Output::error(
            1,
            "Error: credentials.source.fd must differ from --control-fd\n",
        );
    }
    // 只做零长度 readv 探测：不消费数据、不阻塞、不接管或关闭调用方 fd。
    #[cfg(not(unix))]
    if o.control_fd.is_some() {
        return Output::error(
            1,
            "Error: backend_unsupported: --control-fd is not supported on Windows in this build\n",
        );
    }
    #[cfg(unix)]
    if let Some(fd) = o.control_fd.as_deref() {
        let number = fd.parse::<f64>().unwrap_or(f64::INFINITY);
        let fd = if number.is_infinite() {
            "Infinity".to_owned()
        } else if number >= 1e21 {
            format!("{number:e}").replace('e', "e+")
        } else {
            number.to_string()
        };
        let reason = if number.is_infinite() {
            Some(
                "The value of \"fd\" is out of range. It must be an integer. Received Infinity"
                    .into(),
            )
        } else if number > f64::from(i32::MAX) {
            Some(format!(
                "The value of \"fd\" is out of range. It must be >= 0 && <= 2147483647. Received {fd}"
            ))
        } else {
            probe_control_fd(number as i32).err().map(|errno| {
                let message = match errno {
                    nix::errno::Errno::EBADF => "bad file descriptor".into(),
                    nix::errno::Errno::EISDIR => "illegal operation on a directory".into(),
                    _ => errno.desc().to_lowercase(),
                };
                format!("{errno:?}: {message}, read")
            })
        };
        if let Some(reason) = reason {
            return Output::error(
                1,
                format!(
                    "{prefix}Error: --control-fd {fd} is not usable: {reason}. Refusing to run the command without the control channel it asks for.\n"
                ),
            );
        }
    }
    if o.command.as_ref().is_none_or(|s| s.is_empty()) && o.operands.is_empty() {
        return Output::error(
            1,
            format!(
                "{prefix}Error: No command specified. Use -c <command> or provide command arguments.\n"
            ),
        );
    }
    #[cfg(unix)]
    let control_fd = o.control_fd.as_deref().and_then(|s| s.parse::<i32>().ok());
    #[cfg(windows)]
    return match super::windows::run(&config, o.command.as_deref(), &o.operands, debug) {
        Ok(code) => Output::error(code, prefix),
        Err(error) => Output::error(1, format!("{prefix}Error: {error}\n")),
    };
    #[cfg(not(windows))]
    let command = o
        .command
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| srt_core::quote::quote(&o.operands));
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    match super::backend::run(&config, &home, &command, control_fd, debug) {
        Ok((code, stderr)) => Output::error(code, format!("{prefix}{stderr}")),
        Err(error) => Output::error(1, format!("{prefix}{error}")),
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = (config, command);
        Output::error(
            1,
            format!("{prefix}Error: sandbox execution is not available in this build\n"),
        )
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::probe_control_fd;
    use std::{
        io::{Read, Write},
        os::fd::AsRawFd,
        os::unix::net::UnixStream,
    };

    #[test]
    fn control_probe_preserves_channel() {
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        assert_eq!(probe_control_fd(reader.as_raw_fd()), Ok(0));
        writer.write_all(b"x").unwrap();
        assert_eq!(probe_control_fd(reader.as_raw_fd()), Ok(0));
        let mut byte = [0];
        reader.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"x");
        assert_eq!(probe_control_fd(i32::MAX), Err(nix::errno::Errno::EBADF));
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .unwrap();
        assert_eq!(
            probe_control_fd(file.as_raw_fd()),
            Err(nix::errno::Errno::EBADF)
        );
    }
}
