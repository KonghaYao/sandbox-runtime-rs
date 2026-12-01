use super::*;
fn invocation(args: Vec<String>) -> Invocation {
    let mounts_end = args.len();
    Invocation {
        args,
        mounts_start: 0,
        mounts_end,
    }
}
#[test]
fn args_limit_and_nul_fail_before_spawn() {
    assert!(
        prepare(
            Path::new("/usr/bin/bwrap"),
            &invocation(vec!["x".into(); 9001])
        )
        .err()
        .unwrap()
        .message
        .contains("9001 bwrap arguments")
    );
    assert!(
        prepare(
            Path::new("/usr/bin/bwrap"),
            &invocation(vec!["bad\0path".into()])
        )
        .err()
        .unwrap()
        .message
        .contains("NUL byte")
    );
}
#[test]
fn large_mounts_use_an_unnamed_profile() {
    use std::os::unix::fs::MetadataExt;
    let value = invocation(vec!["mount-word".repeat(1000); 15]);
    let (command, file) = prepare(Path::new("/usr/bin/bwrap"), &value).unwrap();
    let file = file.expect("长参数进入文件");
    assert_eq!(file.metadata().unwrap().nlink(), 0);
    assert_eq!(command.get_program(), "/bin/sh");
    assert!(command.get_args().any(|arg| arg == "--args"));
}
#[test]
fn oversized_command_does_not_fit_after_spilling_mounts() {
    let value = Invocation {
        args: vec!["c".repeat(140_000)],
        mounts_start: 0,
        mounts_end: 0,
    };
    assert!(
        prepare(Path::new("/usr/bin/bwrap"), &value)
            .err()
            .unwrap()
            .message
            .contains("Sandboxed command is too long for one shell argument")
    );
}
#[test]
fn real_bwrap_reads_long_mount_profile() {
    let mut args = vec![
        "--ro-bind".into(),
        "/".into(),
        "/".into(),
        "--tmpfs".into(),
        "/tmp".into(),
    ];
    let path = format!("/tmp/{}", "x".repeat(190));
    for i in 0..650 {
        args.extend(["--dir".into(), format!("{path}-{i}")]);
    }
    let mounts_end = args.len();
    args.extend(["--".into(), "/bin/echo".into(), "args-file-ok".into()]);
    let value = Invocation {
        args,
        mounts_start: 0,
        mounts_end,
    };
    let (mut command, profile) = prepare(Path::new("/usr/bin/bwrap"), &value).unwrap();
    assert!(profile.is_some());
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"args-file-ok\n");
}
