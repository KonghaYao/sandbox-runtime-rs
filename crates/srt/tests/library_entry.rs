//! Library entry points for embedders (peri-sandbox). They must return output
//! instead of exiting and must not require an async runtime.
use std::ffi::OsString;

#[test]
fn version_through_cli_entry() {
    let out = srt::run_cli(&["--version".to_owned()]);
    assert_eq!(out.code, 0);
    assert_eq!(out.stdout, "0.0.83\n");
    assert_eq!(out.stderr, "");
    assert_eq!(srt::VERSION, "0.0.83");
}

#[test]
fn help_through_full_entry() {
    let out = srt::run_os([OsString::from("srt"), OsString::from("--help")]);
    assert_eq!(out.code, 0);
    assert!(out.stdout.starts_with("Usage: srt [options]"));
    assert_eq!(out.stderr, "");
}

#[test]
fn proxy_argv0_through_full_entry() {
    let out = srt::run_os([OsString::from("srt-proxy"), OsString::from("--version")]);
    assert_eq!(out.code, 0);
    assert_eq!(out.stdout, "srt-proxy 0.0.83\n");
    assert_eq!(out.stderr, "");
}

#[cfg(unix)]
#[test]
fn non_utf8_argv_uses_lossy_conversion() {
    use std::os::unix::ffi::OsStringExt;

    let invalid = || OsString::from_vec(vec![b'f', 0x80, b'o']);
    let out = srt::run_os([invalid(), OsString::from("--version")]);
    assert_eq!(out.code, 0);
    assert_eq!(out.stdout, "0.0.83\n");

    let out = srt::run_os([
        OsString::from("srt"),
        OsString::from("--version"),
        invalid(),
    ]);
    assert_eq!(out.code, 0);
    assert_eq!(out.stdout, "0.0.83\n");
}
