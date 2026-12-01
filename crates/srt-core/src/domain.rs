use crate::address::parse_address;

pub const DOMAIN_MESSAGE: &str = "Invalid domain pattern. Must be a valid domain (e.g., \"example.com\"), a wildcard (e.g., \"*.example.com\"), or a bracketed IPv6 literal (e.g., \"[::1]\", \"[2001:db8::1]:443\"). Overly broad patterns like \"*.com\" or \"*\" are not allowed for security reasons.";
pub fn allowed_message() -> String {
    format!(
        "{DOMAIN_MESSAGE} An optional \":port\" suffix (1-65535) restricts the entry to that port."
    )
}
pub fn denied_message() -> String {
    format!(
        "{DOMAIN_MESSAGE} In deniedDomains a bare \"*\" (deny-all) is also accepted, and an optional \":port\" suffix (1-65535) restricts the entry to that port."
    )
}
fn port(s: &str) -> Option<u16> {
    if s.is_empty() || s.starts_with('0') || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}
fn canonical(s: &str) -> String {
    let raw = s.split('%').next().unwrap_or(s);
    parse_address(raw).map_or_else(
        || {
            url::Url::parse(&format!("http://{raw}/"))
                .ok()
                .and_then(|url| {
                    url.host_str()
                        .map(|s| s.strip_suffix('.').unwrap_or(s).to_owned())
                })
                .unwrap_or_else(|| raw.into())
        },
        |ip| match ip {
            std::net::IpAddr::V6(v) => v
                .to_ipv4_mapped()
                .map_or_else(|| v.to_string(), |v| v.to_string()),
            v => v.to_string(),
        },
    )
}
pub fn split_port(s: &str) -> (String, Option<u16>) {
    if s.starts_with('[') {
        let Some(close) = s.find(']') else {
            return (s.into(), None);
        };
        let host = canonical(&s[1..close]);
        let rest = &s[close + 1..];
        if rest.is_empty() {
            return (host, None);
        }
        return match rest.strip_prefix(':').and_then(port) {
            Some(p) => (host, Some(p)),
            None => (s.into(), None),
        };
    }
    if s.matches(':').count() > 1 {
        return (canonical(s), None);
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if let Some(p) = port(p) {
            return (h.into(), Some(p));
        }
    }
    (s.into(), None)
}
pub fn valid_host(s: &str) -> bool {
    if parse_address(s).is_some_and(|ip| ip.is_ipv6()) {
        return true;
    }
    if s.contains("://") || s.contains('/') || s.contains(':') {
        return false;
    }
    if s == "localhost" {
        return true;
    }
    if let Some(base) = s.strip_prefix("*.") {
        return base.contains('.') && base.split('.').all(|p| !p.is_empty());
    }
    !s.contains('*') && s.contains('.') && !s.starts_with('.') && !s.ends_with('.')
}
pub fn valid_entry(s: &str, deny: bool) -> bool {
    if s.matches(':').count() > 1 && !s.starts_with('[') {
        return false;
    }
    let (host, _) = split_port(s);
    (deny && host == "*") || valid_host(&host)
}
pub fn matches(host: &str, pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let h = host.to_lowercase();
    if let Some(base) = pattern.strip_prefix("*.") {
        if parse_address(h.trim_start_matches('[').trim_end_matches(']')).is_some() {
            return false;
        }
        return h.ends_with(&format!(".{}", base.to_lowercase()));
    }
    h == pattern.to_lowercase()
}
pub fn matches_port(host: &str, port: u16, pattern: &str) -> bool {
    let (h, p) = split_port(pattern);
    p.is_none_or(|p| p == port) && matches(host, &h)
}
pub fn covered(inject: &str, allowed: &[String]) -> bool {
    allowed.iter().any(|p| {
        let (p, _) = split_port(p);
        if let Some(base) = inject.strip_prefix("*.") {
            let Some(a) = p.strip_prefix("*.") else {
                return false;
            };
            let base = base.to_lowercase();
            let a = a.to_lowercase();
            base == a || base.ends_with(&format!(".{a}"))
        } else {
            matches(inject, &p)
        }
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn domain_vectors() {
        for s in [
            "example.com:443",
            "*.example.com",
            "[::1]:443",
            "localhost",
            "*:22",
        ] {
            assert!(valid_entry(s, true), "{s}");
        }
        for s in [
            "*.com",
            "*",
            "https://x.com",
            "::1",
            "x.com:0",
            "x.com:0443",
        ] {
            assert!(!valid_entry(s, false), "{s}");
        }
        assert!(!matches("example.com", "*.example.com"));
        assert!(matches_port("api.example.com", 443, "*.example.com:443"));
        assert!(!matches_port("api.example.com", 80, "*.example.com:443"));
        assert!(covered("*.api.example.com", &["*.example.com:443".into()]));
    }
}
