use super::{Issue, issues::child};
use crate::domain;
use serde_json::{Value, json};
use std::collections::HashSet;

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}
fn entries(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or(&[])
}
fn issue(issues: &mut Vec<Issue>, path: &[Value], msg: impl Into<String>) {
    issues.push(Issue::new(path, "custom", msg));
}
fn slashed(s: &str, path: &[Value], issues: &mut Vec<Issue>) {
    let is_separator = |c| c == '/' || (cfg!(windows) && c == '\\');
    let glob = s.contains(['*', '?']) || (!cfg!(windows) && s.contains(['[', ']']));
    let rooted = s.starts_with('/')
        || s.starts_with('~')
        || (cfg!(windows) && (s.starts_with('\\') || s.as_bytes().get(1) == Some(&b':')));
    if s.ends_with(is_separator) && glob && rooted {
        let stripped = s.trim_end_matches(is_separator);
        issue(
            issues,
            path,
            format!(
                "Deny glob \"{s}\" ends in a separator, so as a pattern it can match no path. Write \"{stripped}\", which is also read as the path of that name where it exists, or add a \"**\" segment to match at any depth."
            ),
        );
    }
}
fn masked(
    entry: &Value,
    path: &[Value],
    allowed: &[String],
    exclude: &[String],
    issues: &mut Vec<Issue>,
) -> bool {
    let hosts = entry.get("injectHosts").map(strings);
    if let Some(hosts) = &hosts {
        for (i, host) in hosts.iter().enumerate() {
            if !domain::covered(host, allowed) {
                issue(
                    issues,
                    &child(&child(path, "injectHosts"), i),
                    format!(
                        "injectHosts entry \"{host}\" is not reachable via network.allowedDomains — add \"{host}\" (or a covering wildcard) to allowedDomains, or remove it from injectHosts."
                    ),
                );
            }
        }
    }
    if entry["mode"] != "mask" {
        return false;
    }
    if !exclude.is_empty() {
        if let Some(hosts) = &hosts {
            for (i, host) in hosts.iter().enumerate() {
                if domain::covered(host, exclude) {
                    issue(
                        issues,
                        &child(&child(path, "injectHosts"), i),
                        format!(
                            "injectHosts entry \"{host}\" is entirely covered by network.tlsTerminate.excludeDomains. Credential injection only runs on TLS-terminated connections, so this host would receive the placeholder instead of the credential. Remove it from one of the two lists."
                        ),
                    );
                }
            }
        } else if !allowed.is_empty() && allowed.iter().all(|p| domain::covered(p, exclude)) {
            issue(
                issues,
                path,
                "This masked credential has no injectHosts, so it defaults to network.allowedDomains — but network.tlsTerminate.excludeDomains covers every allowed domain, so it could never be injected anywhere. Credential injection only runs on TLS-terminated connections.",
            );
        }
    }
    if hosts.is_some_and(|h| h.is_empty()) {
        issue(
            issues,
            path,
            "injectHosts is explicitly empty — the credential would be masked but never injected. Omit injectHosts to default to network.allowedDomains, or list the intended hosts.",
        );
    }
    true
}
fn source_rules(cfg: &Value, issues: &mut Vec<Issue>) {
    let tls = &cfg["network"]["tlsTerminate"];
    if let Some(dir) = tls["caKeyDir"].as_str() {
        let path = std::path::Path::new(dir);
        let forbidden = [
            std::env::temp_dir(),
            "/tmp".into(),
            "/var/tmp".into(),
            "/dev/shm".into(),
        ];
        let unsafe_path = !path.is_absolute()
            || path == std::path::Path::new("/")
            || path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
            || forbidden
                .iter()
                .any(|p| path.starts_with(p) || p.starts_with(path));
        if unsafe_path {
            issue(
                issues,
                &[json!("network"), json!("tlsTerminate"), json!("caKeyDir")],
                "caKeyDir must be an absolute private directory outside temporary roots",
            );
        }
        if tls.get("caCertPath").is_some() || tls.get("caKeyPath").is_some() {
            issue(
                issues,
                &[json!("network"), json!("tlsTerminate")],
                "caKeyDir cannot be combined with caCertPath/caKeyPath",
            );
        }
        if cfg["filesystem"]["disabled"] == true {
            issue(
                issues,
                &[json!("filesystem"), json!("disabled")],
                "caKeyDir requires filesystem isolation",
            );
        }
    }
    let creds = &cfg["credentials"];
    let present = ["source", "entries", "hosts"].map(|k| creds.get(k).is_some());
    if !present.iter().any(|v| *v) {
        return;
    }
    let root = [json!("credentials")];
    if !present.iter().all(|v| *v) {
        issue(
            issues,
            &root,
            "credentials.source, entries and hosts must be supplied together",
        );
    }
    if !tls.is_object() {
        issue(
            issues,
            &root,
            "credentials.source requires network.tlsTerminate; allowPlaintextInject is not an exemption",
        );
    }
    if tls.get("caKeyDir").is_none()
        && !(tls["caCertPath"].is_string() && tls["caKeyPath"].is_string())
    {
        issue(
            issues,
            &root,
            "credentials.source requires caKeyDir or explicit caCertPath and caKeyPath",
        );
    }
    if cfg["filesystem"]["disabled"] == true {
        issue(
            issues,
            &root,
            "credentials.source requires filesystem isolation",
        );
    }
    if cfg["network"]["refuseOpaqueTunnels"] == false {
        issue(
            issues,
            &root,
            "credentials.source requires refuseOpaqueTunnels",
        );
    }
    for key in ["httpProxyPort", "socksProxyPort"] {
        if cfg["network"].get(key).is_some() {
            issue(
                issues,
                &root,
                "credentials.source requires the local proxy, not external proxy ports",
            );
        }
    }
    for key in ["fd", "timeoutMs"] {
        if creds["source"]
            .get(key)
            .is_some_and(|v| v.as_u64().is_none())
        {
            issue(
                issues,
                &child(&child(&root, "source"), key),
                "credentials.source requires integer fd and timeoutMs",
            );
        }
    }
    let implicit_aws = ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"]
        .iter()
        .all(|name| {
            entries(&creds["envVars"])
                .iter()
                .any(|e| e["name"] == *name && e["mode"] == "mask")
        });
    if !entries(&creds["awsPairs"]).is_empty() || creds.get("sigv4").is_some() || implicit_aws {
        issue(
            issues,
            &root,
            "credentials.source cannot be combined with AWS pairs or sigv4",
        );
    }
    let mut ids = std::collections::HashMap::new();
    let mut envs: HashSet<&str> = entries(&creds["envVars"])
        .iter()
        .filter_map(|e| e["name"].as_str())
        .collect();
    if entries(&creds["entries"]).len() > 64 {
        issue(
            issues,
            &child(&root, "entries"),
            "credentials.entries supports at most 64 entries",
        );
    }
    for (i, e) in entries(&creds["entries"]).iter().enumerate() {
        let p = child(&child(&root, "entries"), i);
        let id = e["id"].as_str().unwrap_or("");
        if id.is_empty()
            || id.len() > 64
            || !id.as_bytes()[0].is_ascii_alphabetic()
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            issue(
                issues,
                &child(&p, "id"),
                "credentials entry id must match ^[A-Za-z][A-Za-z0-9._-]{0,63}$",
            );
        }
        if ids.insert(id, e).is_some() {
            issue(issues, &child(&p, "id"), "duplicate credentials entry id");
        }
        match (e["mode"].as_str(), e["envVar"].as_str()) {
            (Some("mask"), None) => issue(issues, &p, "mask requires envVar"),
            (Some("inject"), Some(_)) => issue(issues, &p, "inject forbids envVar"),
            (_, Some(name)) if !envs.insert(name) => {
                issue(issues, &p, "envVar conflicts with another credential")
            }
            _ => (),
        }
        for key in [
            "extract",
            "onExtractNoMatch",
            "decode",
            "maskClaims",
            "maskDuplicates",
        ] {
            if e.get(key).is_some() {
                issue(
                    issues,
                    &child(&p, key),
                    "static credential fields are forbidden for source entries",
                );
            }
        }
        let h = e["sendAs"]["header"]
            .as_str()
            .unwrap_or("")
            .to_ascii_lowercase();
        if h.is_empty()
            || !h
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || h.starts_with("proxy-")
            || [
                "host",
                "content-length",
                "transfer-encoding",
                "connection",
                "keep-alive",
                "te",
                "trailer",
                "upgrade",
                "expect",
            ]
            .contains(&h.as_str())
        {
            issue(
                issues,
                &child(&p, "sendAs"),
                "source header must be a non-routing, non-hop HTTP token",
            );
        }
        let template = e["sendAs"]["template"].as_str().unwrap_or("{{value}}");
        if template.matches("{{value}}").count() != 1
            || template.replacen("{{value}}", "", 1).contains("{{")
            || !template.bytes().all(|b| (0x20..=0x7e).contains(&b))
            || template.len() > 8192
        {
            issue(
                issues,
                &child(&p, "sendAs"),
                "template must be visible ASCII with exactly one {{value}} and no other {{; rendered length is limited to 8192",
            );
        }
    }
    let allowed = strings(&cfg["network"]["allowedDomains"]);
    let exclude = strings(&tls["excludeDomains"]);
    let mut referenced = HashSet::new();
    if let Some(hosts) = creds["hosts"].as_object() {
        if hosts.is_empty() {
            issue(
                issues,
                &child(&root, "hosts"),
                "credentials.hosts must not be empty",
            );
        }
        for (host, rule) in hosts {
            let p = child(&child(&root, "hosts"), host.as_str());
            let exact = host.parse::<std::net::IpAddr>().is_ok()
                || (domain::valid_host(host)
                    && !host.contains(['*', ':', '[', ']', '%', ' '])
                    && host.is_ascii()
                    && host.split('.').all(|s| {
                        !s.is_empty()
                            && !s.starts_with('-')
                            && !s.ends_with('-')
                            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    }));
            let normalized = host
                .parse::<std::net::IpAddr>()
                .map(|ip| match ip {
                    std::net::IpAddr::V6(v) => v
                        .to_ipv4_mapped()
                        .map_or_else(|| v.to_string(), |v| v.to_string()),
                    ip => ip.to_string(),
                })
                .ok()
                .or_else(|| {
                    url::Url::parse(&format!("http://{host}/"))
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_owned))
                });
            if !exact || normalized.as_deref() != Some(host) || host != &host.to_ascii_lowercase() {
                issue(
                    issues,
                    &p,
                    "source host must be a normalized lowercase exact hostname or IP literal without a port",
                );
            }
            if !domain::covered(host, &allowed) || domain::covered(host, &exclude) {
                issue(
                    issues,
                    &p,
                    "source host must be covered by allowedDomains and not by excludeDomains",
                );
            }
            let mut headers = HashSet::new();
            for id in entries(&rule["entries"]).iter().filter_map(Value::as_str) {
                if let Some(e) = ids.get(id) {
                    referenced.insert(id);
                    let header = e["sendAs"]["header"]
                        .as_str()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if !headers.insert(header) {
                        issue(
                            issues,
                            &p,
                            "each source host/header may have exactly one entry",
                        );
                    }
                } else {
                    issue(
                        issues,
                        &p,
                        "host references an unknown credentials entry id",
                    );
                }
            }
        }
    }
    for id in ids.keys() {
        if !referenced.contains(id) {
            issue(
                issues,
                &child(&root, "entries"),
                "every credentials entry must be referenced by a host",
            );
        }
    }
}

pub fn validate(cfg: &Value, issues: &mut Vec<Issue>) {
    source_rules(cfg, issues);
    let fs_enforced = cfg["filesystem"]["disabled"] != true;
    if fs_enforced {
        for list in ["denyRead", "denyWrite"] {
            for (i, v) in entries(&cfg["filesystem"][list]).iter().enumerate() {
                if let Some(s) = v.as_str() {
                    slashed(s, &[json!("filesystem"), json!(list), json!(i)], issues);
                }
            }
        }
    }
    let Some(creds) = cfg.get("credentials") else {
        return;
    };
    let allowed = strings(&cfg["network"]["allowedDomains"])
        .iter()
        .map(|p| domain::split_port(p).0)
        .collect::<Vec<_>>();
    let exclude = strings(&cfg["network"]["tlsTerminate"]["excludeDomains"]);
    let mut has_masked = false;
    for list in ["envVars", "files"] {
        for (i, entry) in entries(&creds[list]).iter().enumerate() {
            let path = vec![json!("credentials"), json!(list), json!(i)];
            has_masked |= masked(entry, &path, &allowed, &exclude, issues);
            if let Some(claims) = entry.get("maskClaims") {
                let p = child(&path, "maskClaims");
                if entry.get("decode").is_none() {
                    let end = if list == "files" {
                        "the extracted value whole"
                    } else {
                        "the whole value"
                    };
                    issue(
                        issues,
                        &p,
                        format!(
                            "maskClaims requires decode — it names claims inside the decoded payload. Set decode (e.g. \"jwt\"), or remove maskClaims to mask {end}."
                        ),
                    );
                }
                if entries(claims).is_empty() {
                    issue(
                        issues,
                        &p,
                        "maskClaims is explicitly empty — no claim would ever be masked. Omit maskClaims to mask the whole token, or list the claims to protect.",
                    );
                }
            }
            if list == "files" {
                let s = entry["path"].as_str().unwrap_or("");
                if entry["mode"] == "mask" && s.ends_with('/') {
                    issue(
                        issues,
                        &child(&path, "path"),
                        format!(
                            "Credential mode \"mask\" applies to a single file, not a directory. Use mode \"deny\" for \"{s}\", or point at the credential file inside it."
                        ),
                    );
                }
                if fs_enforced && entry["mode"] == "deny" {
                    slashed(s, &child(&path, "path"), issues);
                }
            }
        }
    }
    let mut seen = HashSet::new();
    for (i, pair) in entries(&creds["awsPairs"]).iter().enumerate() {
        for field in ["accessKeyIdVar", "secretAccessKeyVar", "sessionTokenVar"] {
            let Some(name) = pair.get(field).and_then(Value::as_str) else {
                continue;
            };
            let path = [
                json!("credentials"),
                json!("awsPairs"),
                json!(i),
                json!(field),
            ];
            if !seen.insert(name) {
                issue(
                    issues,
                    &path,
                    format!(
                        "\"{name}\" appears in more than one awsPairs slot (within or across pairs) — each variable can fill exactly one slot."
                    ),
                );
                continue;
            }
            let entry = entries(&creds["envVars"])
                .iter()
                .find(|e| e["name"] == name);
            if entry.is_none_or(|e| e["mode"] != "mask") {
                issue(
                    issues,
                    &path,
                    format!(
                        "\"{name}\" does not reference a credentials.envVars entry with mode \"mask\" — an AWS pair links already-masked variables; add the entry (masking is the opt-in for SigV4 re-signing)."
                    ),
                );
            } else if entry.is_some_and(|e| e.get("extract").is_some() || e.get("decode").is_some())
            {
                issue(
                    issues,
                    &path,
                    format!(
                        "\"{name}\" uses extract/decode, but an AWS pair member must be masked whole-value: the SigV4 trigger is an exact match of the fake access key id, and the signer needs the entire real value."
                    ),
                );
            }
        }
    }
    if has_masked
        && cfg["network"].get("tlsTerminate").is_none()
        && creds["allowPlaintextInject"] != true
    {
        issue(
            issues,
            &[json!("credentials")],
            "Credential masking requires network.tlsTerminate so substitution runs only over a verified TLS connection. Enable tlsTerminate, or set credentials.allowPlaintextInject to opt out (not recommended).",
        );
    }
}
