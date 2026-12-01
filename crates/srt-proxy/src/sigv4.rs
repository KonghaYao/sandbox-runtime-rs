use crate::http::{Headers, get};
use ring::{digest, hmac};
use serde_json::Value;

pub(crate) struct Pair {
    pub fake: String,
    pub access: String,
    pub secret: String,
    pub session: Option<String>,
    pub hosts: Vec<String>,
}
pub(crate) struct Plan<'a> {
    pair: &'a Pair,
    date: String,
    region: String,
    service: String,
    names: Vec<String>,
    timestamp: String,
    unsigned: bool,
}
fn field<'a>(auth: &'a str, key: &str) -> Option<&'a str> {
    auth.split_once(key)
        .map(|(_, s)| {
            s.split([',', ' ', '\t', '\r', '\n'])
                .next()
                .unwrap_or_default()
        })
        .filter(|s| !s.is_empty())
}
pub(crate) fn plan<'a>(
    pairs: &'a [Pair],
    config: &Value,
    headers: &Headers,
    target: &str,
    host: &str,
) -> Result<Option<Plan<'a>>, String> {
    let auth = get(headers, "authorization").unwrap_or_default();
    let mut detection = None;
    if auth.starts_with("AWS4-HMAC-SHA256") || auth.starts_with("AWS4-ECDSA-P256-SHA256") {
        if let Some(key) = field(auth, "Credential=").and_then(|s| s.split_once('/').map(|p| p.0)) {
            detection = Some((
                if auth.starts_with("AWS4-ECDSA") {
                    "sigv4a"
                } else if get(headers, "x-amz-content-sha256")
                    .is_some_and(|s| s.starts_with("STREAMING-"))
                {
                    "streaming"
                } else {
                    "header-sigv4"
                },
                key.to_owned(),
            ));
        }
    }
    if detection.is_none() {
        let query = target.split_once('?').map_or("", |p| p.1);
        let params = url::form_urlencoded::parse(query.as_bytes()).collect::<Vec<_>>();
        let param = |key| {
            params
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.as_ref())
        };
        if param("X-Amz-Algorithm") == Some("AWS4-HMAC-SHA256")
            && param("X-Amz-Signature").is_some()
        {
            detection = param("X-Amz-Credential")
                .and_then(|s| s.split('/').next())
                .filter(|s| !s.is_empty())
                .map(|s| ("presigned", s.into()));
        }
    }
    let Some((kind, key)) = detection else {
        return Ok(None);
    };
    let Some(pair) = pairs.iter().find(|p| {
        p.fake == key
            && p.hosts
                .iter()
                .any(|pattern| srt_core::domain::matches(host, pattern))
    }) else {
        return Ok(None);
    };
    if kind != "header-sigv4" {
        return if config[kind] == "passthrough" {
            Ok(None)
        } else {
            Err(format!(
                "AWS SigV4 {kind} request uses a masked credential but cannot be re-signed by the sandbox proxy; denied by policy. Set credentials.sigv4.{kind} to \"passthrough\" to forward it unmodified (it will fail upstream: the signature covers the masked placeholder)."
            ))
        };
    }
    let malformed = || {
        "AWS SigV4 request uses a masked credential but its Authorization header is malformed; the proxy cannot re-sign it.".to_owned()
    };
    let scope = field(auth, "Credential=")
        .ok_or_else(malformed)?
        .split('/')
        .collect::<Vec<_>>();
    let signature = field(auth, "Signature=").ok_or_else(malformed)?;
    if scope.len() != 5
        || scope[4] != "aws4_request"
        || scope[..4].iter().any(|s| s.is_empty())
        || !signature.as_bytes()[0].is_ascii_hexdigit()
    {
        return Err(malformed());
    }
    let mut names = field(auth, "SignedHeaders=")
        .ok_or_else(malformed)?
        .split(';')
        .map(str::to_lowercase)
        .collect::<Vec<_>>();
    let timestamp = get(headers, "x-amz-date").ok_or("AWS SigV4 request uses a masked credential but carries no x-amz-date header; the proxy cannot re-sign it.")?.to_owned();
    for name in &names {
        if name != "host"
            && !(name == "x-amz-security-token" && pair.session.is_some())
            && get(headers, name).is_none()
        {
            // 不回显请求提供的 header 名，避免把凭证带入错误文本。
            return Err("AWS SigV4 request uses a masked credential but a signed header is missing; the proxy cannot re-sign it.".into());
        }
    }
    if pair.session.is_some() && !names.iter().any(|s| s == "x-amz-security-token") {
        names.push("x-amz-security-token".into());
    }
    Ok(Some(Plan {
        pair,
        date: scope[1].into(),
        region: scope[2].into(),
        service: scope[3].into(),
        names,
        timestamp,
        unsigned: get(headers, "x-amz-content-sha256") == Some("UNSIGNED-PAYLOAD"),
    }))
}
pub(crate) fn set(headers: &mut Headers, name: &str, value: String) {
    headers.retain(|(k, _)| k != name);
    headers.push((name.into(), value.into_bytes()));
}
pub(crate) fn hash(bytes: &[u8]) -> String {
    digest::digest(&digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn mac(key: &[u8], text: &str) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), text.as_bytes())
        .as_ref()
        .to_vec()
}
pub fn uri_encode(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
fn decode(text: &str) -> String {
    let mut bytes = Vec::new();
    let mut i = 0;
    while i < text.len() {
        if text.as_bytes()[i] == b'%' {
            let Some(hex) = text
                .get(i + 1..i + 3)
                .and_then(|s| u8::from_str_radix(s, 16).ok())
            else {
                return text.into();
            };
            bytes.push(hex);
            i += 3;
        } else {
            bytes.push(text.as_bytes()[i]);
            i += 1;
        }
    }
    String::from_utf8(bytes).unwrap_or_else(|_| text.into())
}
pub fn canonical_query(query: &str) -> String {
    let mut pairs = query
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|s| {
            let (k, v) = s.split_once('=').unwrap_or((s, ""));
            (uri_encode(&decode(k)), uri_encode(&decode(v)))
        })
        .collect::<Vec<_>>();
    pairs.sort();
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}
pub fn canonical_uri(path: &str, service: &str) -> String {
    if path.is_empty() {
        return "/".into();
    }
    if service == "s3" {
        return path.into();
    }
    let mut segments = Vec::new();
    for s in path.split('/') {
        match s {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            _ => segments.push(s),
        }
    }
    let trailing = if !segments.is_empty() && path.ends_with('/') {
        "/"
    } else {
        ""
    };
    uri_encode(&format!("/{}{trailing}", segments.join("/"))).replace("%2F", "/")
}
impl Plan<'_> {
    pub(crate) fn buffers(&self) -> bool {
        !self.unsigned
    }
    pub(crate) fn apply(
        &self,
        headers: &mut Headers,
        method: &str,
        target: &str,
        body: &[u8],
    ) -> Result<(), String> {
        if let Some(session) = &self.pair.session {
            set(headers, "x-amz-security-token", session.clone());
        }
        let payload = if self.unsigned {
            "UNSIGNED-PAYLOAD".into()
        } else {
            hash(body)
        };
        if !self.unsigned && get(headers, "x-amz-content-sha256").is_some() {
            set(headers, "x-amz-content-sha256", payload.clone());
        }
        let mut names = self.names.clone();
        names.sort();
        let mut lines = Vec::new();
        for name in &names {
            let value = get(headers, name).ok_or(
                "AWS SigV4 signed header removed during forwarding; cannot re-sign request.",
            )?;
            let trimmed = value
                .trim()
                .split([' ', '\t'])
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            lines.push(format!("{name}:{trimmed}"));
        }
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let canonical = format!(
            "{}\n{}\n{}\n{}\n\n{}\n{payload}",
            method.to_uppercase(),
            canonical_uri(path, &self.service),
            canonical_query(query),
            lines.join("\n"),
            names.join(";")
        );
        let scope = format!(
            "{}/{}/{}/aws4_request",
            self.date, self.region, self.service
        );
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
            self.timestamp,
            hash(canonical.as_bytes())
        );
        let key = mac(format!("AWS4{}", self.pair.secret).as_bytes(), &self.date);
        let key = mac(&key, &self.region);
        let key = mac(&key, &self.service);
        let key = mac(&key, "aws4_request");
        let signature: String = mac(&key, &to_sign)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        set(
            headers,
            "authorization",
            format!(
                "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={}, Signature={signature}",
                self.pair.access,
                names.join(";")
            ),
        );
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encoding_is_not_form_encoding() {
        assert_eq!(uri_encode("!'()* +/"), "%21%27%28%29%2A%20%2B%2F");
        assert_eq!(
            canonical_query("z=+&a=%20&a=!&bad=%ZZ"),
            "a=%20&a=%21&bad=%25ZZ&z=%2B"
        );
        assert_eq!(canonical_uri("/a//b/../%2f/", "iam"), "/a/%252f/");
        assert_eq!(canonical_uri("/a//b/../%2f/", "s3"), "/a//b/../%2f/");
    }
}
