mod rules;
mod spawn;

use rules::quoted;
pub use rules::{Entry, both_spellings, entries, mandatory};
pub use spawn::execute;

pub struct Policy {
    pub http_port: u16,
    pub socks_port: u16,
    pub disabled: bool,
    pub read_denies: Vec<Entry>,
    pub read_allows: Vec<Entry>,
    pub own_read: Vec<Entry>,
    pub protected_read: Vec<Entry>,
    pub protected_write: Vec<Entry>,
    pub write_roots: Vec<Entry>,
    pub write_denies: Vec<Entry>,
    pub unix_sockets: Vec<String>,
    pub all_unix_sockets: bool,
    pub local_binding: bool,
    pub mach_lookup: Vec<String>,
    pub pty: bool,
    pub apple_events: bool,
    pub weaker_network: bool,
}
impl Policy {
    pub fn profile(&self) -> String {
        let mut profile = include_str!("base.sbpl").to_owned();
        if self.weaker_network {
            profile.push_str("(allow mach-lookup (global-name \"com.apple.trustd.agent\"))\n");
        }
        if self.apple_events {
            profile.push_str("(allow appleevent-send)\n(allow lsopen)\n(allow mach-lookup (global-name \"com.apple.coreservices.appleevents\") (global-name \"com.apple.CoreServices.coreservicesd\") (global-name \"com.apple.coreservices.quarantine-resolver\"))\n");
        }
        for name in &self.mach_lookup {
            let (filter, name) = name
                .strip_suffix('*')
                .map_or(("global-name", name.as_str()), |n| {
                    ("global-name-prefix", n)
                });
            profile.push_str(&format!(
                "(allow mach-lookup ({filter} {}))\n",
                quoted(name)
            ));
        }
        // Phase 2 的出站只允许显式代理端口；不使用 local 地址过滤出站。
        if self.local_binding {
            profile.push_str("(allow network-bind (local ip \"*:*\"))\n(allow network-inbound (local ip \"*:*\"))\n");
        }
        if self.all_unix_sockets || !self.unix_sockets.is_empty() {
            profile.push_str("(allow system-socket (socket-domain AF_UNIX))\n");
        }
        if self.all_unix_sockets {
            profile.push_str("(allow network-bind (local unix-socket (path-regex #\"^/\")))\n(allow network-outbound (remote unix-socket (path-regex #\"^/\")))\n");
        } else {
            for socket in &self.unix_sockets {
                profile.push_str(&format!("(allow network-bind (local unix-socket (subpath {})))\n(allow network-outbound (remote unix-socket (subpath {})))\n", quoted(socket), quoted(socket)));
            }
        }
        let ports = if self.http_port == self.socks_port {
            vec![self.http_port]
        } else {
            vec![self.http_port, self.socks_port]
        };
        for port in ports {
            profile.push_str(&format!("(allow network-bind (local ip \"localhost:{port}\"))\n(allow network-inbound (local ip \"localhost:{port}\"))\n(allow network-outbound (remote ip \"localhost:{port}\"))\n"));
        }
        if self.disabled {
            profile.push_str("(allow file-read*)\n(allow file-write*)\n");
        } else {
            rules::filesystem(
                &mut profile,
                &self.read_denies,
                &self.read_allows,
                &self.write_roots,
                &self.write_denies,
                &self.own_read,
            );
        }
        // CA 原始文件可能含私钥；强制拒绝，不能被 allowRead 或 disabled 绕过。
        rules::rule(
            &mut profile,
            "deny",
            "file-read*",
            self.protected_read.iter().map(|entry| entry.filter(true)),
        );
        if self.pty {
            profile.push_str("(allow pseudo-tty)\n(allow file-ioctl (literal \"/dev/ptmx\") (regex #\"^/dev/ttys\"))\n(allow file-read* file-write* (literal \"/dev/ptmx\") (regex #\"^/dev/ttys\"))\n");
        }
        rules::rule(
            &mut profile,
            "deny",
            "file-write*",
            self.protected_write.iter().map(|entry| entry.filter(true)),
        );
        profile
    }
}
