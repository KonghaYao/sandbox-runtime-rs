use std::collections::BTreeMap;

pub const CA_TRUST_VARS: &[&str] = &[
    "NODE_EXTRA_CA_CERTS",
    "SSL_CERT_FILE",
    "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    "PIP_CERT",
    "GIT_SSL_CAINFO",
    "AWS_CA_BUNDLE",
    "CARGO_HTTP_CAINFO",
    "DENO_CERT",
    "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE",
    "NIX_SSL_CERT_FILE",
];
pub const NO_PROXY: &str =
    "localhost,127.0.0.1,::1,169.254.0.0/16,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";
#[derive(Default)]
pub struct ProxyEnv<'a> {
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub ca_cert_path: Option<&'a str>,
    pub auth_token: Option<&'a str>,
    pub skip_tmpdir: bool,
    pub encoded_command: Option<&'a str>,
    pub platform: &'a str,
}
// 不为 ProxyEnv 派生 Debug，防止认证材料进入诊断。
pub fn proxy_username(encoded: Option<&str>) -> String {
    match encoded.filter(|s| !s.is_empty() && s.len() + 4 <= 255) {
        Some(s) => format!("srt.{s}"),
        None => "srt".into(),
    }
}
fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for shift in [18, 12] {
            out.push(char::from(ALPHABET[((n >> shift) & 63) as usize]));
        }
        out.push(if chunk.len() > 1 {
            char::from(ALPHABET[((n >> 6) & 63) as usize])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(ALPHABET[(n & 63) as usize])
        } else {
            '='
        });
    }
    out
}
pub fn generate_proxy_env(
    options: &ProxyEnv<'_>,
    inherited: &BTreeMap<String, String>,
) -> Vec<String> {
    let http = options.http_port.filter(|p| *p != 0);
    let socks = options.socks_port.filter(|p| *p != 0);
    let user = proxy_username(options.encoded_command);
    let token = options.auth_token.filter(|t| !t.is_empty());
    let auth = token
        .map(|t| format!("{}:{t}@", percent_encode(&user)))
        .unwrap_or_default();
    let mut out = vec!["SANDBOX_RUNTIME=1".into()];
    if !options.skip_tmpdir {
        let tmp = ["CLAUDE_CODE_TMPDIR", "CLAUDE_TMPDIR"]
            .iter()
            .find_map(|k| inherited.get(*k).filter(|s| !s.is_empty()))
            .map_or("/tmp/claude", String::as_str);
        out.push(format!("TMPDIR={tmp}"));
    }
    if let Some(ca) = options.ca_cert_path.filter(|s| !s.is_empty()) {
        for key in CA_TRUST_VARS {
            out.push(format!("{key}={ca}"));
        }
    }
    if http.is_none() && socks.is_none() {
        return out;
    }
    out.extend([
        format!("NO_PROXY={NO_PROXY}"),
        format!("no_proxy={NO_PROXY}"),
    ]);
    if let Some(http) = http {
        for key in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            out.push(format!("{key}=http://{auth}localhost:{http}"));
        }
        if token.is_some() {
            out.push("GIT_CONFIG_PARAMETERS='http.proxyAuthMethod=basic'".into());
        }
    }
    let url = match http {
        Some(p) => format!("http://{auth}localhost:{p}"),
        None => format!("socks5h://{auth}localhost:{}", socks.unwrap()),
    };
    for key in ["ALL_PROXY", "all_proxy", "GRPC_PROXY", "grpc_proxy"] {
        out.push(format!("{key}={url}"));
    }
    if let Some(socks) = socks {
        let mux = "-o ControlMaster=no -o ControlPath=none";
        if let Some(token) = token.filter(|_| options.platform == "macos" && http == Some(socks)) {
            let basic = base64(format!("{user}:{token}").as_bytes());
            out.push(format!(
                "SRT_SSH_PROXY_COMMAND={}",
                ssh_connect_script(socks, &basic)
            ));
            out.push(format!("GIT_SSH_COMMAND=ssh {mux} -o ProxyCommand=\"/bin/sh -c 'eval \\\"\\${{SRT_SSH_PROXY_COMMAND:?unset, but GIT_SSH_COMMAND needs it}}\\\"' sh '%h' %p\""));
        } else if options.platform == "macos" {
            out.push(format!(
                "GIT_SSH_COMMAND=ssh {mux} -o ProxyCommand='nc -X 5 -x localhost:{socks} %h %p'"
            ));
        } else if options.platform == "linux" {
            if let Some(http) = http {
                let auth = token
                    .map(|t| format!(",proxyauth={user}:{t}"))
                    .unwrap_or_default();
                out.push(format!("GIT_SSH_COMMAND=ssh {mux} -o ProxyCommand='socat - PROXY:localhost:%h:%p,proxyport={http}{auth}'"));
            }
        }
        for key in ["FTP_PROXY", "ftp_proxy"] {
            out.push(format!("{key}=socks5h://{auth}localhost:{socks}"));
        }
        out.push(format!("RSYNC_PROXY=localhost:{socks}"));
        for key in ["DOCKER_HTTP_PROXY", "DOCKER_HTTPS_PROXY"] {
            out.push(format!(
                "{key}=http://{auth}localhost:{}",
                http.unwrap_or(socks)
            ));
        }
        if let Some(http) = http {
            out.extend([
                "CLOUDSDK_PROXY_TYPE=http".into(),
                "CLOUDSDK_PROXY_ADDRESS=localhost".into(),
                format!("CLOUDSDK_PROXY_PORT={http}"),
            ]);
            if let Some(token) = token {
                out.extend([
                    format!("CLOUDSDK_PROXY_USERNAME={user}"),
                    format!("CLOUDSDK_PROXY_PASSWORD={token}"),
                ]);
            }
        }
    }
    out
}
fn ssh_connect_script(port: u16, basic: &str) -> String {
    format!(
        "LC_ALL=C; no() {{ printf \"sandbox proxy: %s\\n\" \"$*\" >&2; exit 1; }}; case $1 in \"\"|*[!A-Za-z0-9._:-]*) no bad host;; *:*) set -- \"[$1]\" \"$2\";; esac; case $2 in \"\"|*[!0-9]*) no bad port;; esac; exec 3<&0; {{ printf \"CONNECT %s HTTP/1.1\\r\\nHost: %s\\r\\nProxy-Authorization: Basic {basic}\\r\\n\\r\\n\" \"$1:$2\" \"$1:$2\"; exec /bin/cat <&3; }} | /usr/bin/nc 127.0.0.1 {port} | {{ read -r v why; while read -r v; do case $v in \"\"|?) break;; esac; done; case $why in \"200 \"*) exec /bin/cat;; esac; why=${{why%?}}; no \"$1:$2: ${{why:-no answer}}\"; }} & exec >&-; wait $!"
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn minimal_env() {
        assert_eq!(
            generate_proxy_env(&ProxyEnv::default(), &BTreeMap::new()),
            ["SANDBOX_RUNTIME=1", "TMPDIR=/tmp/claude"]
        );
        let inherited = BTreeMap::from([
            ("CLAUDE_CODE_TMPDIR".into(), "/code".into()),
            ("CLAUDE_TMPDIR".into(), "/old".into()),
        ]);
        assert_eq!(
            generate_proxy_env(&ProxyEnv::default(), &inherited)[1],
            "TMPDIR=/code"
        );
    }
    #[test]
    fn proxy_env_vectors() {
        let env = generate_proxy_env(
            &ProxyEnv {
                http_port: Some(3128),
                socks_port: Some(1080),
                ca_cert_path: Some("/ca"),
                platform: "macos",
                ..ProxyEnv::default()
            },
            &BTreeMap::new(),
        );
        assert!(env.contains(&format!("NO_PROXY={NO_PROXY}")));
        assert!(env.contains(&"ALL_PROXY=http://localhost:3128".into()));
        assert!(env.contains(&"GIT_SSH_COMMAND=ssh -o ControlMaster=no -o ControlPath=none -o ProxyCommand='nc -X 5 -x localhost:1080 %h %p'".into()));
        assert_eq!(
            CA_TRUST_VARS
                .iter()
                .filter(|key| env.contains(&format!("{key}=/ca")))
                .count(),
            11
        );
    }
}
