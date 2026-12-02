//! Embeddable entry points for the `srt` sandbox runtime.
//!
//! These functions do not start an async runtime and never terminate the
//! process themselves. [`run_os`] resolves helper and `srt-proxy` argv0
//! dispatch like the `srt` binary, but returns the process status and buffered
//! output instead of exiting. Callers own writing [`Output::stdout`] and
//! [`Output::stderr`] to the inherited descriptors and exiting with
//! [`Output::code`].
//!
//! The helpers are the exception to buffered output: [`apply_seccomp`] and the
//! Windows multicall write to the inherited descriptors directly, as they must
//! to exec or isolate the workload.
#![forbid(unsafe_code)]

mod cli;
mod manager;
mod version;

use std::ffi::OsString;

pub use cli::Output;

/// Version shared by the `srt` CLI, `srt proxy`, and `srt-proxy` argv0 mode.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Runs the ordinary CLI with arguments after argv0.
///
/// This performs no helper or `srt-proxy` argv0 dispatch.
pub fn run_cli(args: &[String]) -> Output {
    cli::run(args)
}

/// Runs the full `srt` entry point for the supplied argv, including argv0.
///
/// Dispatch order matches the `srt` binary: Windows multicall, the hidden
/// `--srt-apply-seccomp` helper, `srt-proxy` argv0, then the ordinary CLI.
/// Arguments are converted with the same lossy conversion as the binary.
/// Returns the process status instead of exiting.
pub fn run_os<I: IntoIterator<Item = OsString>>(args: I) -> Output {
    let args = args.into_iter().collect::<Vec<_>>();
    #[cfg(windows)]
    {
        if args
            .get(1)
            .is_some_and(|s| s == srt_win::SRT_WIN_DISPATCH_ARG1)
            || args.first().is_some_and(|s| {
                std::path::Path::new(s)
                    .file_stem()
                    .is_some_and(|s| s.eq_ignore_ascii_case("srt-win"))
            })
        {
            return Output {
                code: srt_win::run_from_args(args),
                ..Output::default()
            };
        }
    }
    if args.get(1).is_some_and(|arg| arg == "--srt-apply-seccomp") {
        return Output {
            code: apply_seccomp(&args[2..]),
            ..Output::default()
        };
    }
    let args = args
        .into_iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    let proxy_name = args.first().is_some_and(|arg| {
        std::path::Path::new(arg)
            .file_stem()
            .is_some_and(|s| s == "srt-proxy")
    });
    if proxy_name {
        cli::proxy_args::run(&args[1..])
    } else {
        cli::run(&args[1..])
    }
}

/// Applies the Linux seccomp filter to the command described by `args`.
///
/// On Linux this delegates to `srt_platform::linux::seccomp::apply`, which runs
/// the command and returns its status. On other platforms it reports that the
/// helper is Linux-only to stderr and returns 1.
pub fn apply_seccomp(args: &[OsString]) -> i32 {
    #[cfg(target_os = "linux")]
    {
        srt_platform::linux::seccomp::apply(args)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = args;
        eprintln!("apply-seccomp: only supported on Linux");
        1
    }
}
