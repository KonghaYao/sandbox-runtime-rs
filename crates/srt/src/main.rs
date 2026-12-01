#![forbid(unsafe_code)]
mod cli;
mod manager;
mod version;

fn main() {
    #[cfg(windows)]
    {
        let args = std::env::args_os().collect::<Vec<_>>();
        if args
            .get(1)
            .is_some_and(|s| s == srt_win::SRT_WIN_DISPATCH_ARG1)
            || args.first().is_some_and(|s| {
                std::path::Path::new(s)
                    .file_stem()
                    .is_some_and(|s| s.eq_ignore_ascii_case("srt-win"))
            })
        {
            std::process::exit(srt_win::run_from_args(args));
        }
    }
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--srt-apply-seccomp")
    {
        #[cfg(target_os = "linux")]
        std::process::exit(srt_platform::linux::seccomp::apply(
            &std::env::args_os().skip(2).collect::<Vec<_>>(),
        ));
        #[cfg(not(target_os = "linux"))]
        {
            eprintln!("apply-seccomp: only supported on Linux");
            std::process::exit(1);
        }
    }
    let args = std::env::args_os()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    let proxy_name = std::path::Path::new(&args[0])
        .file_stem()
        .is_some_and(|s| s == "srt-proxy");
    let result = if proxy_name {
        cli::proxy_args::run(&args[1..])
    } else {
        cli::run(&args[1..])
    };
    use std::io::Write;
    let _ = std::io::stdout().lock().write_all(result.stdout.as_bytes());
    let _ = std::io::stderr().lock().write_all(result.stderr.as_bytes());
    std::process::exit(result.code);
}
