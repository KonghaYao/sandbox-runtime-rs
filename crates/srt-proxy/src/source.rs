use nix::{
    errno::Errno,
    fcntl::{FcntlArg, FdFlag, OFlag, fcntl},
    poll::{PollFd, PollFlags, poll},
    unistd::{close, read},
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fmt,
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

const MAX_FRAME: usize = 1 << 20;
const MAGIC: &[u8] = b"SRTS1\n";

pub struct Secret(Zeroizing<String>);
impl Secret {
    pub fn bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum SourceError {
    Timeout { fd: i32, ms: u64, first_id: String },
    Io { fd: i32, errno: i32 },
    Frame { offset: usize, reason: &'static str },
    Missing { id: String },
    Unknown { id: String },
    Empty { id: String },
    Duplicate { id: String },
    Value { id: String, reason: &'static str },
    Trailing,
}
impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "credentials.source: ")?;
        match self {
            Self::Timeout { fd, ms, first_id } => {
                write!(f, "fd {fd} timeout after {ms}ms waiting for id {first_id}")
            }
            Self::Io { fd, errno } => write!(f, "fd {fd} errno {errno}"),
            Self::Frame { offset, reason } => write!(f, "frame offset {offset}: {reason}"),
            Self::Missing { id } => write!(f, "missing id {id}"),
            Self::Unknown { id } => write!(f, "unknown id {id}"),
            Self::Empty { id } => write!(f, "empty id {id}"),
            Self::Duplicate { id } => write!(f, "duplicate id {id}"),
            Self::Value { id, reason } => write!(f, "id {id}: {reason}"),
            Self::Trailing => write!(f, "trailing bytes"),
        }
    }
}
impl std::error::Error for SourceError {}
fn frame(offset: usize, reason: &'static str) -> SourceError {
    SourceError::Frame { offset, reason }
}
fn io(fd: i32, e: Errno) -> SourceError {
    SourceError::Io {
        fd,
        errno: e as i32,
    }
}
struct SourceFd(i32);
impl Drop for SourceFd {
    fn drop(&mut self) {
        let _ = close(self.0);
    }
}

// 接管继承的 fd；所有退出路径关闭原 fd，不复制描述符。
pub fn read_fd(fd: i32, config: &Value, timeout: Duration) -> Result<SourcePolicy, SourceError> {
    if fd < 3 {
        return Err(frame(0, "source fd must be at least 3"));
    }
    let owned = SourceFd(fd);
    let flags = fcntl(fd, FcntlArg::F_GETFD).map_err(|e| io(fd, e))?;
    fcntl(
        fd,
        FcntlArg::F_SETFD(FdFlag::from_bits_truncate(flags) | FdFlag::FD_CLOEXEC),
    )
    .map_err(|e| io(fd, e))?;
    let flags = fcntl(fd, FcntlArg::F_GETFL).map_err(|e| io(fd, e))?;
    fcntl(
        fd,
        FcntlArg::F_SETFL(OFlag::from_bits_truncate(flags) | OFlag::O_NONBLOCK),
    )
    .map_err(|e| io(fd, e))?;
    let deadline = Instant::now() + timeout;
    let mut prefix = [0; 4];
    read_exact(fd, &mut prefix, deadline, timeout, config)?;
    let len = u32::from_be_bytes(prefix) as usize;
    if !(1..=MAX_FRAME).contains(&len) {
        return Err(frame(0, "invalid frame length"));
    }
    let mut bytes = Zeroizing::new(vec![0; len + 4]);
    bytes[..4].copy_from_slice(&prefix);
    read_exact(fd, &mut bytes[4..], deadline, timeout, config)?;
    let mut extra = Zeroizing::new([0; 1]);
    match read(fd, extra.as_mut()) {
        Ok(0) | Err(Errno::EAGAIN) => (),
        Ok(_) => return Err(SourceError::Trailing),
        Err(e) => return Err(io(fd, e)),
    }
    let result = parse_frame(&bytes, config);
    bytes.zeroize();
    drop(owned);
    result
}
fn read_exact(
    fd: i32,
    mut out: &mut [u8],
    deadline: Instant,
    timeout: Duration,
    config: &Value,
) -> Result<(), SourceError> {
    while !out.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(SourceError::Timeout {
                fd,
                ms: timeout.as_millis() as u64,
                first_id: config["credentials"]["entries"][0]["id"]
                    .as_str()
                    .unwrap_or("undeclared")
                    .into(),
            });
        }
        let mut fds = [PollFd::new(fd, PollFlags::POLLIN)];
        match poll(
            &mut fds,
            remaining.as_millis().clamp(1, i32::MAX as u128) as i32,
        ) {
            Ok(0) | Err(Errno::EINTR) => continue,
            Err(e) => return Err(io(fd, e)),
            Ok(_) => (),
        }
        match read(fd, out) {
            Ok(0) => {
                return Err(SourceError::Missing {
                    id: config["credentials"]["entries"][0]["id"]
                        .as_str()
                        .unwrap_or("undeclared")
                        .into(),
                });
            }
            Ok(n) => out = &mut out[n..],
            Err(Errno::EAGAIN | Errno::EINTR) => (),
            Err(e) => return Err(io(fd, e)),
        }
    }
    Ok(())
}
struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], SourceError> {
        let end = self
            .offset
            .checked_add(n)
            .ok_or(frame(self.offset, "length overflow"))?;
        let out = self
            .bytes
            .get(self.offset..end)
            .ok_or(frame(self.offset, "truncated frame"))?;
        self.offset = end;
        Ok(out)
    }
    fn u16(&mut self) -> Result<usize, SourceError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("length")) as usize)
    }
    fn u32(&mut self) -> Result<usize, SourceError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("length")) as usize)
    }
}

pub fn parse_frame(bytes: &[u8], config: &Value) -> Result<SourcePolicy, SourceError> {
    let mut c = Cursor { bytes, offset: 0 };
    let len = c.u32()?;
    if !(1..=MAX_FRAME).contains(&len) {
        return Err(frame(0, "invalid frame length"));
    }
    if bytes.len() < len + 4 {
        return Err(frame(bytes.len(), "truncated frame"));
    }
    if bytes.len() > len + 4 {
        return Err(SourceError::Trailing);
    }
    if c.take(MAGIC.len())? != MAGIC {
        return Err(frame(4, "invalid magic"));
    }
    let count = c.u16()?;
    if !(1..=64).contains(&count) {
        return Err(frame(10, "invalid entry count"));
    }
    let mut values = BTreeMap::new();
    for _ in 0..count {
        let len = c.u16()?;
        if !(1..=64).contains(&len) {
            return Err(frame(c.offset, "invalid id length"));
        }
        let raw = c.take(len)?;
        if !raw[0].is_ascii_alphabetic()
            || !raw
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
        {
            return Err(frame(c.offset - len, "invalid id"));
        }
        let id = std::str::from_utf8(raw).expect("ASCII").to_owned();
        if values.contains_key(&id) {
            return Err(SourceError::Duplicate { id });
        }
        let len = c.u32()?;
        if len == 0 {
            return Err(SourceError::Empty { id });
        }
        if len > 65535 {
            return Err(SourceError::Value {
                id,
                reason: "value exceeds 65535 bytes",
            });
        }
        let raw = c.take(len)?;
        if !raw.iter().all(|b| (0x20..=0x7e).contains(b)) {
            return Err(SourceError::Value {
                id,
                reason: "value must be visible ASCII",
            });
        }
        let mut value = Zeroizing::new(String::with_capacity(raw.len()));
        for &byte in raw {
            value.push(char::from(byte));
        }
        values.insert(id, Secret(value));
    }
    if c.offset != bytes.len() {
        return Err(SourceError::Trailing);
    }
    compile(values, config)
}

struct Entry {
    id: String,
    value: Secret,
    header: String,
    before: String,
    after: String,
    env: Option<String>,
}
struct Host {
    entries: Vec<usize>,
    guarded: bool,
}
#[derive(Default)]
pub struct SourcePolicy {
    entries: Vec<Entry>,
    hosts: BTreeMap<String, Host>,
    declarations: Vec<Value>,
}
fn compile(
    mut values: BTreeMap<String, Secret>,
    config: &Value,
) -> Result<SourcePolicy, SourceError> {
    if srt_core::config::validate(config).is_err() {
        return Err(frame(0, "invalid source configuration"));
    }
    let mut out = SourcePolicy {
        declarations: ["source", "entries", "hosts"]
            .iter()
            .map(|key| config["credentials"][key].clone())
            .collect(),
        ..SourcePolicy::default()
    };
    for declaration in config["credentials"]["entries"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let id = declaration["id"].as_str().expect("validated").to_owned();
        let value = values
            .remove(&id)
            .ok_or_else(|| SourceError::Missing { id: id.clone() })?;
        let template = declaration["sendAs"]["template"]
            .as_str()
            .unwrap_or("{{value}}");
        let (before, after) = template.split_once("{{value}}").expect("validated");
        if before.len() + value.bytes().len() + after.len() > 8192 {
            return Err(SourceError::Value {
                id,
                reason: "rendered header exceeds 8192 bytes",
            });
        }
        out.entries.push(Entry {
            id,
            value,
            header: declaration["sendAs"]["header"]
                .as_str()
                .expect("validated")
                .to_ascii_lowercase(),
            before: before.into(),
            after: after.into(),
            env: declaration["envVar"].as_str().map(str::to_owned),
        });
    }
    if let Some((id, _)) = values.into_iter().next() {
        return Err(SourceError::Unknown { id });
    }
    for (host, rule) in config["credentials"]["hosts"]
        .as_object()
        .into_iter()
        .flatten()
    {
        let entries = rule["entries"]
            .as_array()
            .expect("validated")
            .iter()
            .map(|id| {
                out.entries
                    .iter()
                    .position(|e| e.id == id.as_str().expect("validated"))
                    .expect("validated")
            })
            .collect();
        out.hosts.insert(
            host.clone(),
            Host {
                entries,
                guarded: rule["responseGuard"] != "stream",
            },
        );
    }
    Ok(out)
}
impl SourcePolicy {
    pub(crate) fn matches_config(&self, config: &Value) -> bool {
        self.declarations
            == ["source", "entries", "hosts"]
                .iter()
                .map(|key| config["credentials"][key].clone())
                .collect::<Vec<_>>()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn contains_host(&self, host: &str) -> bool {
        self.hosts.contains_key(host)
    }
    pub fn guard(&self, host: &str) -> Option<Vec<&[u8]>> {
        self.hosts.get(host).filter(|h| h.guarded).map(|h| {
            h.entries
                .iter()
                .map(|&i| self.entries[i].value.bytes())
                .collect()
        })
    }
    pub fn redact(&self, text: &str) -> String {
        let mut entries: Vec<_> = self.entries.iter().collect();
        entries.sort_by_key(|e| std::cmp::Reverse(e.value.bytes().len()));
        let mut out = text.to_owned();
        let max_len = text.len().saturating_mul("[REDACTED]".len());
        // 替换可能产生新的匹配；限制轮次和增长，未稳定时整段脱敏。
        for _ in 0..8 {
            let previous = out.clone();
            for e in &entries {
                out = out.replace(e.value.0.as_str(), "[REDACTED]");
                if out.len() > max_len {
                    return "[REDACTED]".into();
                }
            }
            if out == previous {
                return out;
            }
        }
        "[REDACTED]".into()
    }
    pub fn mask_env(&self) -> BTreeMap<String, String> {
        self.entries
            .iter()
            .filter_map(|e| {
                e.env.as_ref().map(|name| {
                    (
                        name.clone(),
                        crate::credential::fake_value(e.value.bytes().len()),
                    )
                })
            })
            .collect()
    }
    pub fn inject(
        &self,
        host: &str,
        headers: &mut Vec<(String, Vec<u8>)>,
    ) -> Result<Vec<usize>, SourceError> {
        let mut indices = Vec::new();
        if let Some(h) = self.hosts.get(host) {
            for &i in &h.entries {
                let e = &self.entries[i];
                let mut value = Zeroizing::new(Vec::with_capacity(
                    e.before.len() + e.value.bytes().len() + e.after.len(),
                ));
                value.extend_from_slice(e.before.as_bytes());
                value.extend_from_slice(e.value.bytes());
                value.extend_from_slice(e.after.as_bytes());
                if value.len() > 8192 || !value.iter().all(|b| (0x20..=0x7e).contains(b)) {
                    return Err(SourceError::Value {
                        id: e.id.clone(),
                        reason: "invalid rendered header",
                    });
                }
                headers.retain(|(name, _)| !name.eq_ignore_ascii_case(&e.header));
                headers.push((e.header.clone(), value.to_vec()));
            }
            for (i, (name, _)) in headers.iter().enumerate() {
                if h.entries.iter().any(|&j| self.entries[j].header == *name) {
                    indices.push(i);
                }
            }
        }
        Ok(indices)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn config() -> Value {
        json!({"network":{"allowedDomains":["api.example.com"],"deniedDomains":[],"tlsTerminate":{"caKeyDir":"/run/srt-ca"}},
            "filesystem":{"denyRead":[],"allowWrite":[],"denyWrite":[]},
            "credentials":{"source":{"fd":4},"entries":[{"id":"token","mode":"mask","envVar":"TOKEN","sendAs":{"header":"Authorization","template":"Bearer {{value}}"}}],
            "hosts":{"api.example.com":{"entries":["token"]}}}})
    }
    fn encoded(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut payload = MAGIC.to_vec();
        payload.extend_from_slice(&(entries.len() as u16).to_be_bytes());
        for (id, value) in entries {
            payload.extend_from_slice(&(id.len() as u16).to_be_bytes());
            payload.extend_from_slice(id.as_bytes());
            payload.extend_from_slice(&(value.len() as u32).to_be_bytes());
            payload.extend_from_slice(value);
        }
        let mut out = (payload.len() as u32).to_be_bytes().to_vec();
        out.extend(payload);
        out
    }
    #[test]
    fn frame_contract_and_policy() {
        let p = parse_frame(&encoded(&[("token", b"fixture-token")]), &config()).unwrap();
        let mut h = vec![
            ("Authorization".into(), b"client".to_vec()),
            ("authorization".into(), b"duplicate".to_vec()),
            ("x-other".into(), b"client".to_vec()),
        ];
        assert!(
            p.inject("elsewhere.example.com", &mut h)
                .unwrap()
                .is_empty()
        );
        let indices = p.inject("api.example.com", &mut h).unwrap();
        assert_eq!(indices, [1]);
        assert_eq!(
            h[1],
            ("authorization".into(), b"Bearer fixture-token".to_vec())
        );
        assert_eq!(p.redact("a fixture-token b"), "a [REDACTED] b");
        assert_ne!(p.mask_env()["TOKEN"], "fixture-token");
        assert_eq!(
            p.guard("api.example.com").unwrap(),
            [b"fixture-token".as_slice()]
        );
    }
    #[test]
    fn redact_handles_prefixes_new_matches_and_bounded_replacement() {
        let mut config = config();
        config["credentials"]["entries"] = json!([
            {"id":"short","mode":"inject","sendAs":{"header":"X-Short"}},
            {"id":"long","mode":"inject","sendAs":{"header":"X-Long"}}
        ]);
        config["credentials"]["hosts"]["api.example.com"]["entries"] = json!(["short", "long"]);
        for values in [
            [("short", b"abc".as_slice()), ("long", b"abcdef".as_slice())],
            [("short", b"abcdef".as_slice()), ("long", b"abc".as_slice())],
        ] {
            let policy = parse_frame(&encoded(&values), &config).unwrap();
            assert_eq!(
                policy.redact("deny abcdef.example abc"),
                "deny [REDACTED].example [REDACTED]"
            );
        }
        let policy = parse_frame(
            &encoded(&[("short", b"abc"), ("long", b"x[REDACTED]y")]),
            &config,
        )
        .unwrap();
        assert_eq!(policy.redact("deny xabcy"), "deny [REDACTED]");
        let policy =
            parse_frame(&encoded(&[("short", b"["), ("long", b"unused")]), &config).unwrap();
        assert_eq!(policy.redact("deny ["), "[REDACTED]");
        assert_eq!(policy.redact("safe"), "safe");
    }
    #[test]
    fn rejects_bad_frames_without_value_diagnostics() {
        let good = encoded(&[("token", b"fixture-token")]);
        for n in 0..good.len() {
            assert!(parse_frame(&good[..n], &config()).is_err());
        }
        for entries in [
            vec![("token", b"".as_slice())],
            vec![("unknown", b"fixture-token")],
            vec![("token", b"non\nASCII")],
            vec![("token", b"\xff")],
            vec![("token", b"fixture-token"), ("token", b"fixture-token")],
        ] {
            let err = parse_frame(&encoded(&entries), &config()).err().unwrap();
            assert!(!err.to_string().contains("fixture-token"));
        }
        let mut trailing = good;
        trailing.push(0);
        assert!(matches!(
            parse_frame(&trailing, &config()),
            Err(SourceError::Trailing)
        ));
        assert!(parse_frame(&encoded(&[]), &config()).is_err());
    }
    #[test]
    fn fd_is_consumed_on_success_failure_and_timeout() {
        use nix::unistd::{pipe, write};
        for data in [encoded(&[("token", b"fixture-token")]), vec![0, 0, 0, 0]] {
            let (r, w) = pipe().unwrap();
            write(w, &data).unwrap();
            close(w).unwrap();
            let _ = read_fd(r, &config(), Duration::from_millis(200));
            assert_eq!(fcntl(r, FcntlArg::F_GETFD), Err(Errno::EBADF));
        }
        let (r, w) = pipe().unwrap();
        let err = read_fd(r, &config(), Duration::from_millis(200))
            .err()
            .unwrap();
        assert!(matches!(err, SourceError::Timeout { .. }));
        assert!(err.to_string().contains("token"));
        assert_eq!(fcntl(r, FcntlArg::F_GETFD), Err(Errno::EBADF));
        close(w).unwrap();
    }
}
