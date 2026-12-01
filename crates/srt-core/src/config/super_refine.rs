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
pub fn validate(cfg: &Value, issues: &mut Vec<Issue>) {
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
