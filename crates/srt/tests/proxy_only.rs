use std::process::Command;
use std::{
    io::{BufRead, BufReader, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{net::UnixStream, process::CommandExt},
    },
};

fn start_proxy(flags: &[&str], argv0: bool) -> (std::process::Child, UnixStream, UnixStream) {
    let (peer, inherited) = UnixStream::pair().unwrap();
    peer.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    let (life, life_fd) = UnixStream::pair().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_srt"));
    if argv0 {
        command.arg0("srt-proxy");
    } else {
        command.arg("proxy");
    }
    command.args([
        "--decider-fd",
        &inherited.as_raw_fd().to_string(),
        "--lifeline-fd",
        &life_fd.as_raw_fd().to_string(),
    ]);
    command
        .args(flags)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    for fd in [inherited.as_raw_fd(), life_fd.as_raw_fd()] {
        nix::fcntl::fcntl(
            fd,
            nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::empty()),
        )
        .unwrap();
    }
    let child = command.spawn().unwrap();
    drop((inherited, life_fd));
    (child, peer, life)
}
fn handshake(peer: &mut UnixStream, hello: &[u8]) {
    let mut size = [0; 4];
    peer.read_exact(&mut size).unwrap();
    let mut data = vec![0; u32::from_be_bytes(size) as usize];
    peer.read_exact(&mut data).unwrap();
    assert_eq!(data, br#"{"t":"hello","proto":1}"#);
    peer.write_all(&(hello.len() as u32).to_be_bytes()).unwrap();
    peer.write_all(hello).unwrap();
}
const HELLO: &[u8] =
    br#"{"t":"hello","proto":1,"allowedDomains":["localhost"],"deniedDomains":[]}"#;

#[test]
fn startup_errors_have_oracle_exit_codes() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    for (flags, hello, expected) in [
        (
            vec!["--listen", address.as_str()],
            HELLO,
            format!("listen EADDRINUSE: address already in use {address}"),
        ),
        (
            vec!["--listen-fd", "99999"],
            HELLO,
            "listen EINVAL: invalid argument ::".into(),
        ),
        (
            vec!["--listen", "127.0.0.1:0"],
            br#"{"t":"hello","proto":2}"#.as_slice(),
            "decider unavailable: bad hello".into(),
        ),
    ] {
        let (child, mut peer, _life) = start_proxy(&flags, false);
        handshake(&mut peer, hello);
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(output.stderr, format!("srt proxy: {expected}\n").as_bytes());
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn debug_both_entries_and_default_silence() {
    for argv0 in [false, true] {
        for flag in [None, Some("-d"), Some("--debug")] {
            let mut flags = vec!["--listen", "127.0.0.1:0"];
            if let Some(flag) = flag {
                flags.push(flag);
            }
            let (mut child, mut peer, life) = start_proxy(&flags, argv0);
            handshake(&mut peer, HELLO);
            let mut stderr = BufReader::new(child.stderr.take().unwrap());
            let mut line = String::new();
            stderr.read_line(&mut line).unwrap();
            assert!(line.starts_with("srt proxy: serving "), "{line}");
            drop(life);
            let mut rest = String::new();
            stderr.read_to_string(&mut rest).unwrap();
            assert!(child.wait().unwrap().success());
            assert_eq!(
                rest.contains("[SandboxDebug] [proxy-only] shutting down: lifeline closed"),
                flag.is_some()
            );
        }
    }
}

#[test]
fn proxy_versions_never_touch_descriptors() {
    let binary = env!("CARGO_BIN_EXE_srt");
    for (args, expected) in [
        (vec!["proxy", "--ca-fd", "99999", "--version"], "0.0.83\n"),
        (
            vec!["proxy", "--", "--ca-fd", "99999", "--version"],
            "srt-proxy 0.0.83\n",
        ),
    ] {
        let output = Command::new(binary).args(args).output().unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, expected.as_bytes());
        assert!(output.stderr.is_empty());
    }
    use std::os::unix::process::CommandExt;
    let output = Command::new(binary)
        .arg0("srt-proxy")
        .args(["--listen-fd", "99999", "--version"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"srt-proxy 0.0.83\n");
    assert!(output.stderr.is_empty());
}

#[test]
fn proxy_argument_errors_are_before_fd_access() {
    for (args, message) in [
        (
            vec!["proxy"],
            "a decider is required (--decider-fd, or --decider-in and --decider-out)",
        ),
        (
            vec!["proxy", "--decider-fd", "99999", "--listen", "0.0.0.0:0"],
            "--listen \"0.0.0.0:0\" is not a loopback address (127.0.0.0/8, [::1] or localhost); pass --listen-any-interface to bind it anyway",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_srt"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(output.stderr, format!("srt proxy: {message}\n").as_bytes());
        assert!(output.stdout.is_empty());
    }
}
