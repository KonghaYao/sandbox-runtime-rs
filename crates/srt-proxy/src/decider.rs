//! 外部 decider v1：严格帧解析、逐请求计时、有限正文预留与写队列。
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Map, Value};
use std::{
    collections::{HashMap, HashSet},
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, oneshot, watch},
};

pub const MAX_FRAME: usize = 1 << 20;
pub const MAX_BODY: usize = 32 << 20;
const MAX_QUEUED: usize = (64_usize << 20).div_ceil(3) * 4 + (32 << 20);
const MAX_ID: u64 = (1 << 53) - 1;
const CREDENTIAL: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
];
const FRAMING: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
    "proxy-connection",
];

pub(crate) fn fold(name: &str) -> String {
    name.to_ascii_lowercase().replace(['_', '.'], "-")
}
fn token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}
fn lower_name(s: &str) -> bool {
    token(s) && s == s.to_ascii_lowercase()
}
fn controls(s: &str) -> bool {
    s.chars()
        .any(|c| (c < ' ' && c != '\t') || ('\u{7f}'..='\u{9f}').contains(&c))
}
fn keys(v: &Value, names: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|o| o.keys().all(|k| names.contains(&k.as_str())))
}
fn integer(v: &Value, min: u64, max: u64) -> Option<u64> {
    v.as_f64()
        .filter(|n| n.is_finite() && n.fract() == 0.0 && *n >= min as f64 && *n <= max as f64)
        .map(|n| n as u64)
}
fn unique_strings(v: &Value, valid: impl Fn(&str) -> bool) -> bool {
    let Some(a) = v.as_array() else { return false };
    let mut seen = HashSet::new();
    a.iter()
        .all(|v| v.as_str().is_some_and(|s| valid(s) && seen.insert(s)))
}
pub fn is_egress_entry(s: &str) -> bool {
    if s.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let Some((host, rest)) = rest.split_once(']') else {
            return false;
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        (
            host,
            if rest.is_empty() {
                None
            } else {
                let Some(p) = rest.strip_prefix(':') else {
                    return false;
                };
                Some(p)
            },
        )
    } else {
        s.rsplit_once(':').map_or((s, None), |(h, p)| (h, Some(p)))
    };
    if port.is_some_and(|p| {
        p.starts_with('0')
            || !p.bytes().all(|b| b.is_ascii_digit())
            || p.parse::<u16>().ok().filter(|p| *p > 0).is_none()
    }) {
        return false;
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    let base = host.strip_prefix("*.").unwrap_or(host);
    let labels = base.split('.').collect::<Vec<_>>();
    !base.is_empty()
        && base.len() <= 253
        && (!host.starts_with("*.") || labels.len() >= 2)
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && labels
            .last()
            .is_some_and(|l| l.as_bytes()[0].is_ascii_lowercase())
}
fn header_map(v: &Value) -> bool {
    let Some(o) = v.as_object().filter(|o| !o.is_empty()) else {
        return false;
    };
    let mut entries = 0;
    let mut bytes = 0;
    o.iter().all(|(name, values)| {
        let Some(a) = values.as_array() else {
            return false;
        };
        entries += a.len().max(1);
        bytes += name.len();
        lower_name(name)
            && a.iter().all(|v| {
                v.as_str().is_some_and(|s| {
                    bytes += s.len();
                    !controls(s)
                })
            })
            && entries <= 190
            && bytes <= 65536
    })
}

// serde_json 拒绝非法 UTF-8/孤立代理对；额外扫描已验证的 JSON，保留重复键证据。
pub fn parse_strict(frame: &[u8]) -> Result<Value, &'static str> {
    let text = std::str::from_utf8(frame).map_err(|_| "frame is not UTF-8")?;
    let value: Value = serde_json::from_str(text).map_err(|e| {
        if e.to_string().contains("surrogate") || e.to_string().contains("hex escape") {
            "lone surrogate in frame"
        } else {
            "frame is not valid JSON"
        }
    })?;
    if !value.is_object() {
        return Err("frame is not one JSON object");
    }
    fn nonnull(v: &Value) -> bool {
        match v {
            Value::Null => false,
            Value::Array(a) => a.iter().all(nonnull),
            Value::Object(o) => o.values().all(nonnull),
            _ => true,
        }
    }
    if !nonnull(&value) {
        return Err("null in frame");
    }
    let mut stack: Vec<Option<HashSet<String>>> = Vec::new();
    let mut key = false;
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let start = i;
                i += 1;
                while bytes[i] != b'"' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                if key {
                    let name: String = serde_json::from_str(&text[start..=i])
                        .map_err(|_| "frame is not valid JSON")?;
                    if let Some(Some(names)) = stack.last_mut() {
                        if !names.insert(name) {
                            return Err("duplicate key in frame");
                        }
                    }
                    key = false;
                }
            }
            b'{' => {
                stack.push(Some(HashSet::new()));
                key = true;
            }
            b'[' => {
                stack.push(None);
                key = false;
            }
            b'}' | b']' => {
                stack.pop();
                key = false;
            }
            b',' => key = stack.last().is_some_and(Option::is_some),
            _ => {}
        }
        i += 1;
    }
    Ok(value)
}
fn valid_hello(v: &Value) -> bool {
    keys(v, &["t", "proto", "allowedDomains", "deniedDomains"])
        && v["t"] == "hello"
        && integer(&v["proto"], 1, 1).is_some()
        && unique_strings(&v["allowedDomains"], is_egress_entry)
        && unique_strings(&v["deniedDomains"], is_egress_entry)
}
fn valid_verdict(v: &Value) -> bool {
    if v["t"] != "verdict" || integer(&v["id"], 1, MAX_ID).is_none() {
        return false;
    }
    match v["action"].as_str() {
        Some("allow") => {
            keys(
                v,
                &[
                    "t",
                    "id",
                    "action",
                    "setHeaders",
                    "removeHeaders",
                    "cred",
                    "credential",
                ],
            ) && v.get("setHeaders").is_none_or(|s| {
                header_map(s)
                    && s.as_object().expect("已校验对象").keys().all(|n| {
                        !FRAMING.contains(&fold(n).as_str())
                            && !CREDENTIAL.contains(&fold(n).as_str())
                    })
            }) && v.get("removeHeaders").is_none_or(|r| {
                unique_strings(r, |n| lower_name(n) && !FRAMING.contains(&fold(n).as_str()))
                    && r.as_array().is_some_and(|a| {
                        !a.is_empty()
                            && a.len() <= 190
                            && a.iter()
                                .filter_map(Value::as_str)
                                .map(str::len)
                                .sum::<usize>()
                                <= 65536
                    })
            }) && v
                .get("cred")
                .is_none_or(|c| c.as_str().is_some_and(|s| !s.is_empty()))
                && v.get("credential").is_none_or(|c| {
                    c.as_str().is_some_and(|s| {
                        !s.is_empty()
                            && s.len() <= 8192
                            && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
                    })
                })
                && v.get("cred").is_some() == v.get("credential").is_some()
        }
        Some("deny") => {
            keys(v, &["t", "id", "action", "status", "reason"])
                && integer(&v["status"], 400, 599).is_some()
                && v.get("reason").is_none_or(|r| {
                    r.as_str()
                        .is_some_and(|s| !s.is_empty() && s.len() <= 1024 && !controls(s))
                })
        }
        Some("need_body") => {
            keys(v, &["t", "id", "action", "max"])
                && integer(&v["max"], 1, MAX_BODY as u64).is_some()
        }
        _ => false,
    }
}

#[derive(Clone, Copy)]
enum Stage {
    First,
    Reading,
    Shown,
    LateFirst,
    LateShown,
}
struct Pending {
    stage: Stage,
    tx: mpsc::UnboundedSender<Value>,
}
struct State {
    last: u64,
    pending: HashMap<u64, Pending>,
}
pub struct Decider {
    state: Mutex<State>,
    output: mpsc::UnboundedSender<QueuedFrame>,
    queued: Arc<AtomicUsize>,
    held: Arc<AtomicUsize>,
    pub(crate) budget: crate::budget::Budget,
    dead: watch::Sender<Option<String>>,
}
struct QueuedFrame {
    data: Vec<u8>,
    _budget: crate::budget::Reservation,
    queued: Arc<AtomicUsize>,
}
impl Drop for QueuedFrame {
    fn drop(&mut self) {
        self.queued.fetch_sub(self.data.len(), Ordering::SeqCst);
    }
}
pub(crate) struct Reservation {
    held: Arc<AtomicUsize>,
    size: usize,
    _budget: crate::budget::Reservation,
}
impl Drop for Reservation {
    fn drop(&mut self) {
        self.held.fetch_sub(self.size, Ordering::SeqCst);
    }
}
pub(crate) struct Request {
    pub id: u64,
    rx: mpsc::UnboundedReceiver<Value>,
    decider: Arc<Decider>,
}
impl Drop for Request {
    fn drop(&mut self) {
        self.decider.late(self.id);
    }
}
impl Request {
    pub async fn next(&mut self, timed: bool) -> Result<Value, String> {
        let mut dead = self.decider.subscribe();
        let dead_reason = |reason: &str| {
            if reason == "a second need_body"
                || reason == "a verdict other than deny while the body was read"
            {
                "decider broke the protocol".to_owned()
            } else {
                reason.to_owned()
            }
        };
        if let Some(why) = dead.borrow().as_deref() {
            return Err(dead_reason(why));
        }
        let wait = async {
            tokio::select! { v = self.rx.recv() => v.ok_or_else(|| "decider unavailable".to_owned()), _ = dead.changed() => Err(dead_reason(dead.borrow().as_deref().unwrap_or("decider unavailable"))) }
        };
        if timed {
            tokio::time::timeout(Duration::from_secs(5), wait)
                .await
                .map_err(|_| "decider timed out".to_owned())?
        } else {
            wait.await
        }
    }
    pub fn shown(&self) {
        if let Some(p) = self
            .decider
            .state
            .lock()
            .expect("decider 状态锁")
            .pending
            .get_mut(&self.id)
        {
            p.stage = Stage::Shown;
        }
    }
    pub fn finish(&self) {
        self.decider
            .state
            .lock()
            .expect("decider 状态锁")
            .pending
            .remove(&self.id);
    }
    pub fn body(&self, data: &[u8], cut: bool) -> Result<(), String> {
        let size = data.len().div_ceil(3) * 4 + 128;
        let budget = self.decider.budget.reserve(size)?;
        let mut msg = Vec::with_capacity(size);
        msg.extend_from_slice(
            format!("{{\"t\":\"body\",\"id\":{},\"data\":\"", self.id).as_bytes(),
        );
        let start = msg.len();
        msg.resize(start + data.len().div_ceil(3) * 4, 0);
        STANDARD
            .encode_slice(data, &mut msg[start..])
            .expect("base64 缓冲容量");
        msg.extend_from_slice(if cut { b"\",\"cut\":true}" } else { b"\"}" });
        self.decider.send_reserved(msg, budget)
    }
}
impl Decider {
    pub fn subscribe(&self) -> watch::Receiver<Option<String>> {
        self.dead.subscribe()
    }
    pub fn die(&self, why: impl Into<String>) {
        self.dead.send_if_modified(|dead| {
            if dead.is_some() {
                false
            } else {
                *dead = Some(why.into());
                true
            }
        });
    }
    fn late(&self, id: u64) {
        let mut state = self.state.lock().expect("decider 状态锁");
        if let Some(p) = state.pending.get_mut(&id) {
            p.stage = match p.stage {
                Stage::First => Stage::LateFirst,
                _ => Stage::LateShown,
            };
        }
    }
    fn send(&self, data: Vec<u8>) -> Result<(), String> {
        let budget = self.budget.reserve(data.len() + 4)?;
        self.send_reserved(data, budget)
    }
    fn send_reserved(
        &self,
        mut data: Vec<u8>,
        budget: crate::budget::Reservation,
    ) -> Result<(), String> {
        if self.dead.borrow().is_some() {
            return Err("request decider unavailable".into());
        }
        let length = (data.len() as u32).to_be_bytes();
        data.splice(..0, length);
        let queued = self.queued.fetch_add(data.len(), Ordering::SeqCst) + data.len();
        let frame = QueuedFrame {
            data,
            _budget: budget,
            queued: Arc::clone(&self.queued),
        };
        if queued > MAX_QUEUED {
            self.die(format!("not reading: {queued} bytes queued"));
            return Err("request decider unavailable".into());
        }
        self.output
            .send(frame)
            .map_err(|_| "request decider unavailable".into())
    }
    pub(crate) fn reserve(&self, size: usize) -> Result<Reservation, String> {
        let budget = self.budget.reserve(size)?;
        self.held
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                n.checked_add(size).filter(|n| *n <= 2 * MAX_BODY)
            })
            .map_err(|_| "too many request bodies held for inspection".to_owned())?;
        Ok(Reservation {
            held: Arc::clone(&self.held),
            size,
            _budget: budget,
        })
    }
    pub(crate) fn request(self: &Arc<Self>, fields: Value) -> Result<Request, String> {
        let mut state = self.state.lock().expect("decider 状态锁");
        state.last += 1;
        let id = state.last;
        if id > MAX_ID {
            self.die("request ids exhausted");
            return Err("request decider unavailable".into());
        }
        state.pending.retain(|old, p| {
            !matches!(p.stage, Stage::LateFirst | Stage::LateShown) || id - *old < 4096
        });
        let (tx, rx) = mpsc::unbounded_channel();
        state.pending.insert(
            id,
            Pending {
                stage: Stage::First,
                tx,
            },
        );
        let mut msg = Map::new();
        msg.insert("t".into(), "req".into());
        msg.insert("id".into(), id.into());
        msg.extend(fields.as_object().expect("请求字段对象").clone());
        self.send(serde_json::to_vec(&msg).expect("可编码 JSON"))?;
        Ok(Request {
            id,
            rx,
            decider: Arc::clone(self),
        })
    }
    pub fn start<R, W>(
        mut input: R,
        mut output: W,
    ) -> (Arc<Self>, oneshot::Receiver<Result<Value, String>>)
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (tx, mut rx) = mpsc::unbounded_channel::<QueuedFrame>();
        let (dead, _) = watch::channel(None);
        let this = Arc::new(Self {
            state: Mutex::new(State {
                last: 0,
                pending: HashMap::new(),
            }),
            output: tx,
            queued: Arc::new(AtomicUsize::new(0)),
            held: Arc::new(AtomicUsize::new(0)),
            budget: crate::budget::Budget::default(),
            dead,
        });
        let writer = Arc::clone(&this);
        tokio::spawn(async move {
            let mut dead = writer.subscribe();
            loop {
                let frame = tokio::select! {
                    frame = rx.recv() => match frame { Some(frame) => frame, None => break },
                    _ = dead.changed() => break,
                };
                let result = tokio::select! {
                    result = output.write_all(&frame.data) => result,
                    _ = dead.changed() => break,
                };
                if let Err(e) = result {
                    writer.die(if e.kind() == io::ErrorKind::BrokenPipe {
                        "write error: EPIPE: broken pipe, write".into()
                    } else {
                        format!("write error: {e}")
                    });
                    break;
                }
            }
        });
        let reader = Arc::clone(&this);
        let (hello_tx, hello_rx) = oneshot::channel();
        tokio::spawn(async move {
            let mut hello = Some(hello_tx);
            let result: Result<(), String> = async {
                loop {
                    let n = input.read_u32().await.map_err(read_error)? as usize;
                    if n > MAX_FRAME {
                        return Err("oversized frame".into());
                    }
                    let mut frame = vec![0; n];
                    input.read_exact(&mut frame).await.map_err(read_error)?;
                    let mut v = parse_strict(&frame).map_err(str::to_owned)?;
                    if hello.is_some() {
                        if !valid_hello(&v) {
                            return Err("bad hello".into());
                        }
                        let _ = hello.take().expect("启动 hello 通道").send(Ok(v));
                        continue;
                    }
                    if !valid_verdict(&v) {
                        return Err("bad verdict frame".into());
                    }
                    for name in ["id", "max", "status"] {
                        if let Some(n) = integer(&v[name], 1, MAX_ID) {
                            v[name] = n.into();
                        }
                    }
                    let id = v["id"].as_u64().expect("已校验 id");
                    let mut state = reader.state.lock().expect("decider 状态锁");
                    let last = state.last;
                    let Some(p) = state.pending.get_mut(&id) else {
                        if id < last && last - id >= 4096 {
                            continue;
                        }
                        return Err(format!("verdict for id {id}, which nothing waits on"));
                    };
                    let need = v["action"] == "need_body";
                    match p.stage {
                        Stage::LateFirst | Stage::LateShown => {
                            if need && matches!(p.stage, Stage::LateShown) {
                                return Err("need_body where none may come".into());
                            }
                            if !need {
                                state.pending.remove(&id);
                            }
                        }
                        Stage::Reading if v["action"] != "deny" => {
                            return Err("a verdict other than deny while the body was read".into());
                        }
                        Stage::Shown if need => return Err("a second need_body".into()),
                        _ => {
                            if need {
                                p.stage = Stage::Reading;
                            }
                            let _ = p.tx.send(v);
                            if !need {
                                state.pending.remove(&id);
                            }
                        }
                    }
                }
            }
            .await;
            if let Err(why) = result {
                reader.die(why.clone());
                if let Some(tx) = hello {
                    let _ = tx.send(Err(format!("decider unavailable: {why}")));
                }
            }
        });
        let _ = this.send(b"{\"t\":\"hello\",\"proto\":1}".to_vec());
        (this, hello_rx)
    }
}
fn read_error(e: io::Error) -> String {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        "decider closed the stream".into()
    } else {
        format!("read error: {e}")
    }
}

pub(crate) fn request_fields(
    method: &str,
    host: &str,
    port: u16,
    sni: Option<&str>,
    target: &str,
    headers: &crate::http::Headers,
) -> Result<Value, &'static str> {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut fields = Map::new();
    fields.insert("method".into(), method.into());
    fields.insert("host".into(), host.into());
    fields.insert("port".into(), port.into());
    let mut values = Map::new();
    for (name, value) in headers {
        let value = value.iter().map(|b| char::from(*b)).collect::<String>();
        if !token(name) || controls(&value) {
            return Err("request header the decider cannot be asked about");
        }
        if name == "host" {
            if fields.insert("hostHeader".into(), value.into()).is_some() {
                return Err("more than one Host header");
            }
        } else {
            values
                .entry(name.clone())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .expect("头数组")
                .push(value.into());
        }
    }
    if !values.is_empty() && !header_map(&Value::Object(values.clone())) {
        return Err("request headers too large");
    }
    if let Some(sni) = sni.filter(|s| !s.is_empty()) {
        fields.insert("sni".into(), sni.into());
    }
    fields.insert("path".into(), path.into());
    if [
        host,
        fields["hostHeader"].as_str().unwrap_or(""),
        sni.unwrap_or(""),
        path,
    ]
    .iter()
    .any(|s| s.len() > 8192)
    {
        return Err("request target too large");
    }
    if path.is_empty() || host.is_empty() || port == 0 {
        return Err("request the decider cannot be asked about");
    }
    if !query.is_empty() {
        fields.insert("query".into(), query.into());
    }
    if !values.is_empty() {
        fields.insert("headers".into(), values.into());
    }
    let mut largest = Map::new();
    largest.insert("t".into(), "req".into());
    largest.insert("id".into(), MAX_ID.into());
    largest.extend(fields.clone());
    if serde_json::to_vec(&largest).expect("可编码字段").len() > MAX_FRAME {
        return Err("request too large for the decider");
    }
    Ok(fields.into())
}

pub(crate) fn apply(v: &Value, host: &str, headers: &mut crate::http::Headers) {
    let mut remove = v["removeHeaders"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(fold)
        .collect::<HashSet<_>>();
    if let Some(sets) = v["setHeaders"].as_object() {
        remove.extend(sets.keys().map(|k| fold(k)));
    }
    if v.get("cred").is_some() {
        remove.extend(CREDENTIAL.iter().map(|s| (*s).to_owned()));
    }
    headers.retain(|(k, _)| !remove.contains(&fold(k)));
    if let Some(sets) = v["setHeaders"].as_object() {
        for (name, values) in sets {
            for value in values.as_array().expect("已校验头数组") {
                headers.push((
                    name.clone(),
                    value
                        .as_str()
                        .expect("头值")
                        .chars()
                        .map(|c| c as u8)
                        .collect(),
                ));
            }
        }
    }
    if let Some(value) = v["credential"].as_str() {
        let auth = if v["cred"] == "github" && host == "github.com" {
            format!(
                "Basic {}",
                STANDARD.encode(format!("x-access-token:{value}"))
            )
        } else {
            format!("Bearer {value}")
        };
        headers.push(("authorization".into(), auth.into_bytes()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_json() {
        for bad in [
            b"[]".as_slice(),
            b"{}{}",
            b"{\"a\":null}",
            b"{\"a\":1,\"\\u0061\":2}",
            b"{\"s\":\"\\ud800\"}",
            b"{\"s\":\"\xff\"}",
        ] {
            assert!(parse_strict(bad).is_err());
        }
        assert!(parse_strict(br#"{"a":[{"b":"ok"}],"b":1}"#).is_ok());
    }
    #[tokio::test]
    async fn hello_fragmentation_and_unsolicited_verdict_fail_closed() {
        let (proxy, mut peer) = tokio::io::duplex(4096);
        let (r, w) = tokio::io::split(proxy);
        let (decider, hello) = Decider::start(r, w);
        let n = peer.read_u32().await.unwrap();
        let mut frame = vec![0; n as usize];
        peer.read_exact(&mut frame).await.unwrap();
        assert_eq!(frame, br#"{"t":"hello","proto":1}"#);
        let message =
            br#"{"t":"hello","proto":1,"allowedDomains":["localhost"],"deniedDomains":[]}"#;
        for b in (message.len() as u32).to_be_bytes().iter().chain(message) {
            peer.write_all(&[*b]).await.unwrap();
        }
        assert!(hello.await.unwrap().is_ok());
        let message = br#"{"t":"verdict","id":1,"action":"allow"}"#;
        peer.write_u32(message.len() as u32).await.unwrap();
        peer.write_all(message).await.unwrap();
        let mut dead = decider.subscribe();
        tokio::time::timeout(Duration::from_secs(1), dead.wait_for(Option::is_some))
            .await
            .unwrap()
            .unwrap();
        assert!(
            dead.borrow()
                .as_deref()
                .unwrap()
                .contains("nothing waits on")
        );
    }
    #[test]
    fn body_reservations_are_bounded_and_released() {
        let held = Arc::new(AtomicUsize::new(MAX_BODY));
        let r = Reservation {
            held: Arc::clone(&held),
            size: MAX_BODY,
            _budget: crate::budget::Budget::default().reserve(MAX_BODY).unwrap(),
        };
        drop(r);
        assert_eq!(held.load(Ordering::SeqCst), 0);
        assert!(is_egress_entry("*.example.org:443"));
        for invalid in [
            "*",
            "*.org",
            "EXAMPLE.org",
            "127.1",
            "example.org:0",
            "a..org",
            "example.org:01",
        ] {
            assert!(!is_egress_entry(invalid));
        }
    }
    #[tokio::test]
    async fn global_budget_includes_body_reservations_and_blocked_queue() {
        let (proxy, mut peer) = tokio::io::duplex(128);
        let (r, w) = tokio::io::split(proxy);
        let (decider, _) = Decider::start(r, w);
        let n = peer.read_u32().await.unwrap();
        let mut hello = vec![0; n as usize];
        peer.read_exact(&mut hello).await.unwrap();
        let mut reservations = Vec::new();
        for _ in 0..5 {
            reservations.push(decider.budget.reserve(MAX_BODY).unwrap());
        }
        let body = decider.reserve(MAX_BODY).unwrap();
        assert!(decider.reserve(MAX_BODY).is_ok());
        let data = vec![0; MAX_BODY];
        decider.send(data).unwrap();
        assert_eq!(
            decider.reserve(MAX_BODY).err().unwrap_or_default(),
            crate::budget::EXHAUSTED
        );
        decider.die("closed");
        tokio::task::yield_now().await;
        drop((reservations, body, peer));
        for _ in 0..20 {
            if decider.budget.reserve(crate::budget::MAX_BUFFERED).is_ok() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("队列关闭后预算未归还");
    }
    #[test]
    fn verdict_limits() {
        for bad in [
            serde_json::json!({"t":"verdict","id":1,"action":"allow","setHeaders":{"Authorization":["a"]}}),
            serde_json::json!({"t":"verdict","id":1,"action":"allow","setHeaders":{"content_length":["3"]}}),
            serde_json::json!({"t":"verdict","id":1,"action":"deny","status":399}),
            serde_json::json!({"t":"verdict","id":1,"action":"need_body","max":MAX_BODY+1}),
        ] {
            assert!(!valid_verdict(&bad));
        }
        assert!(valid_verdict(
            &serde_json::json!({"t":"verdict","id":1,"action":"allow"})
        ));
    }
}
