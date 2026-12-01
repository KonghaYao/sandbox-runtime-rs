use nix::{
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
use std::os::unix::process::CommandExt;
use std::{
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

pub struct Bridge {
    pub http: PathBuf,
    pub socks: PathBuf,
    children: Vec<Child>,
    _directory: super::temp::TempDir,
}
impl Bridge {
    pub fn start(socat: &Path, http: u16, socks: u16) -> Result<Self, String> {
        let directory = super::temp::TempDir::new("srt-bridge-").map_err(|e| e.to_string())?;
        let mut bridge = Self {
            http: directory.path().join("http.sock"),
            socks: directory.path().join("socks.sock"),
            children: Vec::new(),
            _directory: directory,
        };
        if http == socks {
            bridge.socks = bridge.http.clone();
        }
        for (path, port) in [(&bridge.http, http), (&bridge.socks, socks)] {
            if !bridge.children.is_empty() && http == socks {
                break;
            }
            let child = Command::new(socat)
                .arg(format!("UNIX-LISTEN:{},fork,reuseaddr", path.display()))
                .arg(format!(
                    "TCP:localhost:{port},keepalive,keepidle=10,keepintvl=5,keepcnt=3"
                ))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .spawn()
                .map_err(|_| "Failed to start Linux bridge process".to_owned())?;
            bridge.children.push(child);
        }
        for _ in 0..50 {
            if bridge
                .children
                .iter_mut()
                .any(|c| !matches!(c.try_wait(), Ok(None)))
            {
                return Err("Linux bridge process died unexpectedly".into());
            }
            if bridge.http.exists() && bridge.socks.exists() {
                return Ok(bridge);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Err("Linux bridge sockets not ready".into())
    }
}
impl Drop for Bridge {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = killpg(Pid::from_raw(child.id() as i32), Signal::SIGKILL);
            let _ = child.wait();
        }
    }
}
pub fn script(socat: &Path, http: &Path, socks: &Path, command: &str) -> String {
    use srt_core::quote::quote;
    let socat = quote(&[socat.to_string_lossy().into_owned()]);
    let relay = |port, path: &Path| {
        let target = quote(&[format!("UNIX-CONNECT:{}", path.display())]);
        format!(
            "{{ {socat} TCP6-LISTEN:{port},ipv6only=0,fork,reuseaddr,backlog=4096 {target} || exec {socat} TCP4-LISTEN:{port},fork,reuseaddr,backlog=4096 {target}; }} >/dev/null 2>&1 &"
        )
    };
    [
        relay(3128, http),
        "_srt_http=$!".into(),
        relay(1080, socks),
        "_srt_socks=$!".into(),
        "trap 'rc=$?; kill %1 %2 2>/dev/null; exit $rc' EXIT".into(),
        r#"_srt_since=
while [ -r /proc/net/sockstat ] && kill -0 "$_srt_http" "$_srt_socks" 2>/dev/null; do
  _srt_up=0
  for _srt_counts in /proc/net/sockstat /proc/net/sockstat6; do
    [ -r "$_srt_counts" ] || continue
    while read -r _srt_kind _srt_skip _srt_inuse _srt_skip; do
      case "$_srt_kind" in TCP: | TCP6:) _srt_up=$((_srt_up + _srt_inuse)); break ;; esac
    done < "$_srt_counts"
  done
  [ "$_srt_up" -lt 2 ] || break
  read -r _srt_now _srt_skip 2>/dev/null < /proc/uptime || break
  _srt_now=1${_srt_now%.*}${_srt_now#*.}
  [ "$((_srt_now - ${_srt_since:=$_srt_now}))" -lt 30 ] || break
done
unset _srt_since _srt_now _srt_up _srt_counts _srt_kind _srt_skip _srt_inuse _srt_http _srt_socks"#
            .into(),
        format!("eval {}", quote(&[command.to_owned()])),
    ]
    .join("\n")
}
