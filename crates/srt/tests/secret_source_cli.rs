#![cfg(unix)]
use nix::unistd::{close, pipe, write};
use serde_json::json;
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
};

struct Case {
    root: PathBuf,
}
impl Case {
    fn new(name: &str) -> Self {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("srt-source-{name}-{}", std::process::id()));
        fs::create_dir_all(root.join("work")).unwrap();
        Self { root }
    }
    fn run(&self, frame: &[u8], command: &str, conflict: bool) -> Output {
        let (r, w) = pipe().unwrap();
        write(w, frame).unwrap();
        close(w).unwrap();
        let settings = self.root.join("settings.json");
        fs::write(&settings, json!({"network":{"allowedDomains":["api.example.com"],"deniedDomains":[],"tlsTerminate":{"caKeyDir":self.root.join("keys")}},
            "filesystem":{"denyRead":[],"allowWrite":[],"denyWrite":[]},
            "credentials":{"source":{"fd":r,"timeoutMs":200},"entries":[{"id":"token","mode":"mask","envVar":"UPSTREAM_TOKEN","sendAs":{"header":"Authorization"}}],
            "hosts":{"api.example.com":{"entries":["token"]}}}}).to_string()).unwrap();
        let command = command
            .replace("SOURCE_FD", &r.to_string())
            .replace("KEY_DIR", self.root.join("keys").to_str().unwrap());
        let mut child = Command::new(env!("CARGO_BIN_EXE_srt"));
        child
            .args(["-s", settings.to_str().unwrap(), "-c", &command])
            .env_clear()
            .env("HOME", self.root.join("work"))
            .env("PATH", std::env::var_os("PATH").unwrap())
            .current_dir(self.root.join("work"));
        if conflict {
            child.args(["--control-fd", &r.to_string()]);
        }
        let output = child.output().unwrap();
        close(r).unwrap();
        output
    }
}
impl Drop for Case {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}
fn frame() -> Vec<u8> {
    let mut payload = b"SRTS1\n\0\x01\0\x05token\0\0\0\x0dfixture-token".to_vec();
    let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
    frame.append(&mut payload);
    frame
}
#[test]
fn missing_value_and_fd_conflict_never_spawn() {
    let c = Case::new("missing");
    let out = c.run(&[], "touch marker; echo UNSAFE", false);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("credentials.source") && stderr.contains("token"),
        "{stderr}"
    );
    assert!(!stderr.contains("fixture-token"));
    assert!(out.stdout.is_empty());
    assert!(!c.root.join("work/marker").exists());
    let out = c.run(&frame(), "touch marker", true);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("must differ"));
    assert!(!c.root.join("work/marker").exists());
}
#[test]
fn child_gets_only_fake_and_cannot_read_ca_or_source_fd() {
    let c = Case::new("success");
    let out = c.run(
        &frame(),
        r#"
        case "$UPSTREAM_TOKEN" in fake_value_*) echo FAKE_OK;; *) exit 31;; esac
        if test -e /dev/fd/SOURCE_FD; then echo FD_LEAK; exit 32; fi
        if cat KEY_DIR/srt-ca-run-*/ca.key 2>/dev/null; then exit 33; fi
        if echo bad > KEY_DIR/overwrite 2>/dev/null; then exit 34; fi
        test -r "$SSL_CERT_FILE" || exit 35
        env
        cat ../settings.json
        if test -d /proc/self; then cat /proc/self/environ; tr '\0' ' ' < /proc/self/cmdline; fi
        echo SOURCE_SAFE
    "#,
        false,
    );
    assert!(out.status.success(), "status={:?}", out.status.code());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("FAKE_OK") && stdout.contains("SOURCE_SAFE"));
    assert!(
        !stdout.contains("fixture-token")
            && !stdout.contains("PRIVATE KEY")
            && !stdout.contains("FD_LEAK")
    );
    assert!(!String::from_utf8_lossy(&out.stderr).contains("fixture-token"));
    assert!(fs::read_dir(c.root.join("keys")).unwrap().next().is_none());
}
