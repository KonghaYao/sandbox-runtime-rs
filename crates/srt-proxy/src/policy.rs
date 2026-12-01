use serde_json::Value;
use srt_core::{
    address::{embedded_ipv4, is_loopback_address, is_loopback_name, parse_range},
    attribution::sanitize_violation_text,
    domain,
};
use std::{
    collections::VecDeque,
    io,
    net::IpAddr,
    sync::{Mutex, RwLock},
    time::Duration,
};
use tokio::net::TcpStream;

tokio::task_local! {
    pub(crate) static COMMAND: std::cell::RefCell<Option<String>>;
}
#[derive(Clone)]
pub struct Violation {
    pub line: String,
    pub encoded_command: Option<String>,
    pub command: Option<String>,
}
pub(crate) fn command_user(user: &str) -> Option<String> {
    user.strip_prefix("srt.")
        .filter(|s| !s.is_empty() && s.len() <= 251)
        .map(str::to_owned)
}
pub struct PolicyState {
    pub(crate) credentials: std::sync::Arc<crate::credential::Credentials>,
    pub(crate) source: std::sync::Arc<crate::source::SourcePolicy>,
    pub(crate) ca: Option<std::sync::Arc<crate::mitm::MitmCa>>,
    pub(crate) external: Option<std::sync::Arc<crate::decider::Decider>>,
    pub(crate) strip_response_headers: Vec<String>,
    pub(crate) plaintext_header_set: bool,
    config: RwLock<Value>,
    violations: Mutex<VecDeque<Violation>>,
    commands: Mutex<std::collections::HashMap<String, String>>,
}
pub enum DialError {
    Denied(String),
    Io(io::Error),
}
impl From<io::Error> for DialError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
pub fn canonical_host(host: &str) -> Option<String> {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if bare.is_empty()
        || bare.len() > 255
        || bare.contains('%')
        || bare
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || "/\\@?#".contains(c))
    {
        return None;
    }
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Some(match ip {
            IpAddr::V6(v) => v
                .to_ipv4_mapped()
                .map_or_else(|| v.to_string(), |v| v.to_string()),
            _ => ip.to_string(),
        });
    }
    let url = url::Url::parse(&format!("http://{bare}/")).ok()?;
    if url.port().is_some() {
        return None;
    }
    let host = url.host_str()?;
    Some(host.strip_suffix('.').unwrap_or(host).to_lowercase())
}
fn strings<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a str> {
    v[key]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}
impl PolicyState {
    pub fn new(config: Value) -> Self {
        Self {
            credentials: std::sync::Arc::new(crate::credential::Credentials::default()),
            source: std::sync::Arc::new(crate::source::SourcePolicy::default()),
            ca: None,
            external: None,
            strip_response_headers: Vec::new(),
            plaintext_header_set: false,
            config: RwLock::new(config),
            violations: Mutex::new(VecDeque::new()),
            commands: Mutex::new(std::collections::HashMap::new()),
        }
    }
    pub fn accepts_tls_update(&self, config: &Value) -> bool {
        let current = self.config.read().expect("策略锁");
        [
            "/network/tlsTerminate",
            "/credentials/source",
            "/credentials/entries",
            "/credentials/hosts",
        ]
        .iter()
        .all(|p| current.pointer(p) == config.pointer(p))
    }
    pub fn update(&self, config: Value) {
        *self.config.write().expect("策略锁") = config;
    }
    pub fn flag(&self, key: &str) -> bool {
        self.config.read().expect("策略锁")["network"][key] == true
    }
    pub fn refuses_opaque_tunnels(&self) -> bool {
        !self.source.is_empty() || self.flag("refuseOpaqueTunnels")
    }
    pub fn register_command(&self, command: &str, command_id: Option<&str>) -> String {
        use base64::Engine;
        let key =
            base64::engine::general_purpose::STANDARD.encode(srt_core::attribution::cut_utf16(
                &self.source.redact(command_id.unwrap_or(command)),
                100,
            ));
        self.commands.lock().expect("命令锁").insert(
            key.clone(),
            self.source.redact(&self.credentials.redact(command)),
        );
        key
    }
    pub fn credential_restrictions(&self) -> &crate::credential::Credentials {
        &self.credentials
    }
    pub(crate) fn plaintext_inject(&self) -> bool {
        self.credentials.plaintext
    }
    pub(crate) fn sigv4_config(&self) -> Value {
        self.config.read().expect("策略锁")["credentials"]["sigv4"].clone()
    }
    pub fn violation_events(&self) -> Vec<Violation> {
        self.violations
            .lock()
            .expect("违规锁")
            .iter()
            .cloned()
            .collect()
    }
    pub fn annotate(&self, command: &str, stderr: &str) -> String {
        use base64::Engine;
        let key = base64::engine::general_purpose::STANDARD
            .encode(srt_core::attribution::cut_utf16(command, 100));
        let lines = self
            .violation_events()
            .into_iter()
            .filter(|v| v.encoded_command.as_deref() == Some(&key))
            .map(|v| v.line)
            .collect::<Vec<_>>();
        if lines.is_empty() {
            stderr.into()
        } else {
            format!(
                "{stderr}\n<sandbox_violations>\n{}\n</sandbox_violations>",
                lines.join("\n")
            )
        }
    }
    pub fn violations(&self) -> Vec<String> {
        self.violation_events()
            .into_iter()
            .map(|v| v.line)
            .collect()
    }
    pub fn record(&self, line: String) {
        use base64::Engine;
        let encoded_command = COMMAND.try_with(|c| c.borrow().clone()).ok().flatten();
        let command = encoded_command.as_ref().and_then(|key| {
            self.commands
                .lock()
                .expect("命令锁")
                .get(key)
                .cloned()
                .or_else(|| {
                    base64::engine::general_purpose::STANDARD
                        .decode(key)
                        .ok()
                        .map(|s| {
                            srt_core::attribution::sanitize_unregistered_command_key(
                                &String::from_utf8_lossy(&s),
                            )
                        })
                })
        });
        let command = command.map(|text| self.source.redact(&self.credentials.redact(&text)));
        let line = self.source.redact(&self.credentials.redact(&line));
        let config = self.config.read().expect("策略锁");
        if config["ignoreViolations"].as_object().is_some_and(|rules| {
            rules.iter().any(|(key, patterns)| {
                (key == "*" || command.as_ref().is_some_and(|c| c.contains(key)))
                    && patterns.as_array().is_some_and(|a| {
                        a.iter().filter_map(Value::as_str).any(|p| line.contains(p))
                    })
            })
        }) {
            return;
        }
        let mut store = self.violations.lock().expect("违规锁");
        store.push_back(Violation {
            line: sanitize_violation_text(&line),
            encoded_command,
            command,
        });
        if store.len() > 100 {
            store.pop_front();
        }
    }
    pub fn outbound_deny(&self, host: &str, port: u16, reason: &str) {
        self.record(format!("deny network-outbound {host}:{port} ({reason})"));
    }
    pub fn probe_denied(&self, host: &str, port: u16) -> Option<String> {
        let h = canonical_host(host)?;
        let reason = {
            let config = self.config.read().expect("策略锁");
            let network = &config["network"];
            strings(network, "deniedDomains")
                .find(|p| domain::matches_port(&h, port, p))
                .map(|entry| {
                    network["deniedDomainReasons"][entry]
                        .as_str()
                        .unwrap_or("host is on the deny list")
                        .to_owned()
                })
        };
        if let Some(reason) = &reason {
            self.outbound_deny(host, port, reason);
        }
        reason
    }
    pub fn check(&self, host: &str, port: u16) -> Result<String, String> {
        let canonical = canonical_host(host);
        let reason = {
            let config = self.config.read().expect("策略锁");
            let network = &config["network"];
            match canonical.as_deref() {
                None => Some("malformed host".to_owned()),
                Some(h) => {
                    if let Some(entry) =
                        strings(network, "deniedDomains").find(|p| domain::matches_port(h, port, p))
                    {
                        Some(
                            network["deniedDomainReasons"][entry]
                                .as_str()
                                .unwrap_or("host is on the deny list")
                                .to_owned(),
                        )
                    } else if strings(network, "allowedDomains")
                        .any(|p| domain::matches_port(h, port, p))
                    {
                        None
                    } else {
                        Some("host is not on the allow list".to_owned())
                    }
                }
            }
        };
        if let Some(reason) = reason {
            self.outbound_deny(host, port, &reason);
            Err(reason)
        } else {
            Ok(canonical.expect("已检查 host"))
        }
    }
    pub fn resolved_denial(
        &self,
        host: &str,
        address: &str,
        port: u16,
        local: &[String],
    ) -> Option<&'static str> {
        if host.parse::<IpAddr>().is_ok() {
            return None;
        }
        let config = self.config.read().expect("策略锁");
        let network = &config["network"];
        let embedded = embedded_ipv4(address).map(|v| v.to_string());
        let contains = |range: &str| {
            parse_range(range).is_some_and(|r| {
                r.contains(address) || embedded.as_deref().is_some_and(|v| r.contains(v))
            })
        };
        let literal_match = |key: &str, embedded: bool| {
            strings(network, key).any(|p| {
                let (h, p) = domain::split_port(p);
                p.is_none_or(|p| p == port)
                    && h.parse::<IpAddr>().is_ok()
                    && parse_range(&h)
                        .is_some_and(|r| r.contains(address) || (embedded && contains(&h)))
            })
        };
        if literal_match("deniedDomains", true) {
            return Some("a deny-listed address");
        }
        if literal_match("allowedDomains", false) {
            return None;
        }
        if is_loopback_name(host) {
            return if is_loopback_address(address) {
                None
            } else {
                Some("a non-loopback address")
            };
        }
        for (why, ranges) in DENIED_CLASSES {
            if ranges.iter().any(|r| contains(r)) {
                return Some(why);
            }
        }
        if strings(network, "deniedResolvedAddresses").any(contains) {
            return Some("a listed address");
        }
        if local.iter().any(|a| contains(a)) {
            return Some("one of this host's addresses");
        }
        None
    }
    pub async fn dial(&self, host: &str, port: u16) -> Result<TcpStream, DialError> {
        // 系统解析一次；后续只能拨过滤后的 SocketAddr，绝不再次解析名称。
        let addresses = tokio::time::timeout(
            Duration::from_secs(30),
            tokio::net::lookup_host((host, port)),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS timeout"))??
        .collect::<Vec<_>>();
        let local = nix::ifaddrs::getifaddrs()
            .map(|a| {
                a.filter_map(|a| a.address)
                    .filter_map(|a| {
                        a.as_sockaddr_in()
                            .map(|a| {
                                // nix 0.26 的 ip() 已将 s_addr 从网络序转为主机序。
                                std::net::Ipv4Addr::from(a.ip()).to_string()
                            })
                            .or_else(|| a.as_sockaddr_in6().map(|a| a.ip().to_string()))
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let mut reasons = Vec::new();
        let mut allowed = Vec::new();
        for addr in addresses {
            if let Some(reason) = self.resolved_denial(host, &addr.ip().to_string(), port, &local) {
                if !reasons.contains(&reason) {
                    reasons.push(reason);
                }
            } else {
                allowed.push(addr);
            }
        }
        if allowed.is_empty() && !reasons.is_empty() {
            reasons.sort_by_key(|r| REASON_ORDER.iter().position(|v| v == r).unwrap_or(99));
            let reason = format!("resolved to {}", reasons.join(" / "));
            self.outbound_deny(host, port, &reason);
            return Err(DialError::Denied(format!(
                "Connection to {host} blocked: {reason}"
            )));
        }
        let mut error = io::Error::new(io::ErrorKind::NotFound, "ENOTFOUND");
        for addr in allowed {
            match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(e)) => error = e,
                Err(_) => error = io::Error::new(io::ErrorKind::TimedOut, "connect timeout"),
            }
        }
        Err(DialError::Io(error))
    }
}
const DENIED_CLASSES: &[(&str, &[&str])] = &[
    ("a loopback address", &["127.0.0.0/8", "::1"]),
    ("an unspecified address", &["0.0.0.0/8", "::"]),
    ("a link-local address", &["169.254.0.0/16", "fe80::/10"]),
    ("a multicast address", &["224.0.0.0/4", "ff00::/8"]),
    ("the broadcast address", &["255.255.255.255"]),
    (
        "a cloud metadata address",
        &[
            "100.100.100.200",
            "168.63.129.16",
            "192.0.0.192",
            "fd00:ec2::/32",
            "fd20:ce::254",
            "fd00:c1::a9fe:a9fe",
            "fd00:42::42",
            "fd00:a9fe:a9fe::1",
            "fd00:100::100:200",
        ],
    ),
];
const REASON_ORDER: &[&str] = &[
    "a deny-listed address",
    "a loopback address",
    "an unspecified address",
    "a link-local address",
    "a multicast address",
    "the broadcast address",
    "a cloud metadata address",
    "a listed address",
    "one of this host's addresses",
    "a non-loopback address",
];

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn guard_and_carveouts() {
        let p = PolicyState::new(
            json!({"network":{"allowedDomains":["example.com"],"deniedDomains":[],"deniedResolvedAddresses":["10.0.0.0/8"]}}),
        );
        for (ip, reason) in [
            ("127.0.0.1", "a loopback address"),
            ("169.254.169.254", "a link-local address"),
            ("100.100.100.200", "a cloud metadata address"),
            ("10.0.0.1", "a listed address"),
            ("64:ff9b::7f00:1", "a loopback address"),
        ] {
            assert_eq!(p.resolved_denial("example.com", ip, 80, &[]), Some(reason));
        }
        assert_eq!(p.resolved_denial("localhost", "127.0.0.1", 80, &[]), None);
        assert_eq!(p.resolved_denial("127.0.0.1", "127.0.0.1", 80, &[]), None);
        assert_eq!(
            p.resolved_denial("example.com", "192.168.1.3", 80, &["192.168.1.3".into()]),
            Some("one of this host's addresses")
        );
        p.update(json!({"network":{"allowedDomains":["127.0.0.1:80"],"deniedDomains":[]}}));
        assert_eq!(p.resolved_denial("example.com", "127.0.0.1", 80, &[]), None);
        assert_eq!(
            p.resolved_denial("example.com", "127.0.0.1", 81, &[]),
            Some("a loopback address")
        );
    }
    #[test]
    fn matching_updates_and_store() {
        let p = PolicyState::new(
            json!({"network":{"allowedDomains":["*.example.com:443"],"deniedDomains":["bad.example.com"],"deniedDomainReasons":{"bad.example.com":"use other"}}}),
        );
        assert!(p.check("OK.Example.COM.", 443).is_ok());
        assert_eq!(p.check("bad.example.com", 443), Err("use other".into()));
        assert!(p.check("ok.example.com", 80).is_err());
        assert!(p.check("bad\0.example.com", 443).is_err());
        assert_eq!(
            p.violations()[0],
            "deny network-outbound bad.example.com:443 (use other)"
        );
        for _ in 0..110 {
            p.record("deny <x>\n".into());
        }
        assert_eq!(p.violations().len(), 100);
        assert_eq!(p.violations()[0], "deny x");
    }
}
