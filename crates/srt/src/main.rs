#![forbid(unsafe_code)]

fn main() {
    use std::io::Write;

    let result = srt::run_os(std::env::args_os());
    let _ = std::io::stdout().lock().write_all(result.stdout.as_bytes());
    let _ = std::io::stderr().lock().write_all(result.stderr.as_bytes());
    std::process::exit(result.code);
}
