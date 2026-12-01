use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use serde_json::Value;
use std::collections::BTreeMap;

pub(crate) struct Entry {
    pub name: String,
    pub fake: String,
    pub real: String,
    pub hosts: Vec<String>,
}
#[derive(Default)]
pub struct Credentials {
    entries: Vec<Entry>,
    pub set_env: BTreeMap<String, String>,
    pub unset_env: Vec<String>,
    pub deny_files: Vec<String>,
    pub deny_file_patterns: Vec<String>,
    pub(crate) pairs: Vec<crate::sigv4::Pair>,
    pub(crate) plaintext: bool,
    sensitive: Vec<String>,
}
pub(crate) fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}
fn uuid() -> String {
    let mut bytes = [0; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
    let h: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}
pub(crate) fn fake_value(len: usize) -> String {
    let mut fake = format!("fake_value_{}", uuid());
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_-";
    while fake.len() < len {
        fake.push(ALPHABET[(rand::random::<u8>() as usize) % ALPHABET.len()] as char);
    }
    fake
}
impl Credentials {
    pub fn install_source_fakes(&mut self, source: &crate::source::SourcePolicy) {
        self.set_env.extend(source.mask_env());
    }
    pub fn reals_for_host(&self, host: &str) -> Vec<&[u8]> {
        self.for_host(host)
            .into_iter()
            .map(|(_, real)| real)
            .collect()
    }
    pub fn build(config: &Value, env: &BTreeMap<String, String>) -> Result<Self, String> {
        let mut out = Self {
            plaintext: config["credentials"]["allowPlaintextInject"] == true,
            ..Self::default()
        };
        out.sensitive.extend(
            config["credentials"]["envVars"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v["name"].as_str().and_then(|name| env.get(name)))
                .cloned(),
        );
        let defaults: Vec<String> = strings(&config["network"]["allowedDomains"])
            .iter()
            .map(|s| srt_core::domain::split_port(s).0)
            .collect();
        for v in config["credentials"]["envVars"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let name = v["name"].as_str().unwrap_or_default();
            if v["mode"] == "deny" {
                out.unset_env.push(name.into());
                continue;
            }
            let Some(real) = env.get(name) else { continue };
            out.sensitive.push(real.clone());
            let hosts = v
                .get("injectHosts")
                .map(strings)
                .unwrap_or_else(|| defaults.clone());
            let key = if v.get("extract").is_some() || v.get("decode").is_some() {
                format!("env:{name}")
            } else {
                name.into()
            };
            if let Some(fake) = out.mask(v, real, &key, &hosts, false)? {
                out.set_env.insert(name.into(), fake);
            } else {
                let mut warning = v.clone();
                if v["decode"] == "jwt" {
                    warning["onExtractNoMatch"] = Value::String("warn".into());
                }
                out.no_match(&warning, name, false, Some(real))?;
            }
        }
        for v in config["credentials"]["files"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let path = v["path"].as_str().unwrap_or_default();
            if v["mode"] == "deny" {
                out.deny_file_patterns.push(path.into());
                continue;
            }
            let home = std::env::var("HOME").unwrap_or_default();
            let cwd =
                std::env::current_dir().map_err(|_| "credential working directory unavailable")?;
            let resolved = srt_core::path::normalize(path, true, &home, &cwd);
            let Ok(real) = std::fs::read_to_string(&resolved) else {
                eprintln!(
                    "[sandbox-runtime] WARNING: credentials.files entry is missing, unreadable, a directory, or non-UTF-8; skipped."
                );
                continue;
            };
            out.sensitive.push(real.clone());
            let hosts = v
                .get("injectHosts")
                .map(strings)
                .unwrap_or_else(|| defaults.clone());
            if out
                .mask(v, &real, &format!("file:{resolved}"), &hosts, true)?
                .is_none()
            {
                out.no_match(v, path, true, None)?;
            } else {
                out.deny_files.push(resolved);
            }
        }
        out.register_pairs(config, env, &defaults);
        Ok(out)
    }
    fn register(
        &mut self,
        name: &str,
        real: &str,
        hosts: &[String],
        shaped: Option<String>,
    ) -> String {
        if let Some(e) = self.entries.iter().find(|e| e.name == name) {
            return e.fake.clone();
        }
        let fake = shaped.unwrap_or_else(|| fake_value(real.len()));
        self.entries.push(Entry {
            name: name.into(),
            fake: fake.clone(),
            real: real.into(),
            hosts: hosts.into(),
        });
        fake
    }
    fn mask(
        &mut self,
        v: &Value,
        real: &str,
        key: &str,
        hosts: &[String],
        file: bool,
    ) -> Result<Option<String>, String> {
        let jwt = v["decode"] == "jwt";
        let pattern = v["extract"].as_str().or(if jwt && file {
            Some("(eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+)")
        } else {
            None
        });
        if let Some(pattern) = pattern {
            let mut count = 0;
            let result = extract_and_substitute(
                real,
                pattern,
                file && v["maskDuplicates"] == true,
                |cap, i| {
                    let name = format!("{key}#{i}");
                    let fake = if jwt {
                        self.mask_jwt(v, cap, &name, hosts)
                    } else {
                        Some(self.register(&name, cap, hosts, None))
                    };
                    if fake.is_some() {
                        count += 1;
                    }
                    fake.unwrap_or_else(|| cap.into())
                },
            )?;
            return Ok(result.filter(|_| count > 0));
        }
        Ok(if jwt {
            self.mask_jwt(v, real, key, hosts)
        } else {
            Some(self.register(key, real, hosts, None))
        })
    }
    fn mask_jwt(&mut self, v: &Value, real: &str, key: &str, hosts: &[String]) -> Option<String> {
        let parts = real.split('.').collect::<Vec<_>>();
        let mut payload = verify_jwt(real)?;
        let claims = strings(&v["maskClaims"]);
        let fake = if claims.is_empty() {
            format!("{}.{}.c3J0LWZha2U", URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#), URL_SAFE_NO_PAD.encode(serde_json::to_vec(&serde_json::json!({"sub":format!("fake_value_{}",uuid()),"exp":9999999999_u64})).ok()?))
        } else {
            let object = payload.as_object_mut()?;
            let matched: Vec<_> = claims
                .iter()
                .filter_map(|claim| {
                    object
                        .get(claim)
                        .and_then(Value::as_str)
                        .map(|s| (claim.clone(), s.to_owned()))
                })
                .collect();
            if matched.is_empty() {
                return None;
            }
            for (claim, real) in matched {
                let sentinel = self.register(&format!("{key}#{claim}"), &real, hosts, None);
                object.insert(claim, Value::String(sentinel));
            }
            format!(
                "{}.{}.c3J0LWZha2U",
                parts[0],
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).ok()?)
            )
        };
        Some(self.register(key, real, hosts, Some(fake)))
    }
    fn no_match(
        &mut self,
        v: &Value,
        name: &str,
        file: bool,
        real: Option<&str>,
    ) -> Result<(), String> {
        let kind = if file { "files" } else { "envVars" };
        let label = format!("credentials.{kind} entry \"{name}\"");
        let pattern = v["extract"]
            .as_str()
            .unwrap_or("(eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+)");
        let cause = if v["decode"] == "jwt" {
            let claims = if strings(&v["maskClaims"]).is_empty() {
                String::new()
            } else {
                format!(" with maskable claims (maskClaims: {})", v["maskClaims"])
            };
            format!(
                "decode \"jwt\" with pattern \"{pattern}\" that matched no verified JWT{claims}"
            )
        } else {
            format!("extract pattern \"{pattern}\" that matched nothing")
        };
        match v["onExtractNoMatch"].as_str().unwrap_or("warn") {
            "error" => Err(self.redact(&format!(
                "{label}: {} (onExtractNoMatch: \"error\"). {}",
                if file {
                    cause.clone()
                } else {
                    cause.replace(" that matched nothing", " matched nothing")
                },
                if file {
                    "Fix the config, change to \"warn\"/\"deny\", or remove the entry."
                } else {
                    "Fix the regex, change to \"warn\"/\"deny\", or remove the entry."
                }
            ))),
            "deny" => {
                if file {
                    self.deny_files.push(name.into());
                } else {
                    self.unset_env.push(name.into());
                }
                Ok(())
            }
            _ => {
                let message = if !file && v["decode"] == "jwt" {
                    let claims = strings(&v["maskClaims"]);
                    let detail = if claims.is_empty() || real.and_then(verify_jwt).is_none() {
                        "has decode \"jwt\" but its value did not verify as a JWT.".to_owned()
                    } else {
                        format!(
                            "has maskClaims {} but none is present as a string claim in its JWT value.",
                            v["maskClaims"]
                        )
                    };
                    format!(
                        "[sandbox-runtime] WARNING: {label} {detail} The variable is left UNPROTECTED (real value visible as-is inside the sandbox). Fix the config or remove the entry."
                    )
                } else if file {
                    format!(
                        "[sandbox-runtime] WARNING: {label} has {cause} in the file. The file is left UNPROTECTED (readable as-is inside the sandbox). Fix the config, set onExtractNoMatch to \"deny\" or \"error\", or remove the entry."
                    )
                } else {
                    format!(
                        "[sandbox-runtime] WARNING: {label} has extract pattern \"{pattern}\" that matched nothing in the variable's value. The variable is left UNPROTECTED (visible as-is inside the sandbox). Fix the regex, set onExtractNoMatch to \"deny\" or \"error\", or remove the entry."
                    )
                };
                eprintln!("{}", self.redact(&message));
                Ok(())
            }
        }
    }
    pub(crate) fn for_host(&self, host: &str) -> Vec<(&[u8], &[u8])> {
        self.entries
            .iter()
            .filter(|e| e.hosts.iter().any(|p| srt_core::domain::matches(host, p)))
            .map(|e| (e.fake.as_bytes(), e.real.as_bytes()))
            .collect()
    }
    pub fn redact(&self, text: &str) -> String {
        let mut out = text.to_owned();
        for real in self
            .sensitive
            .iter()
            .map(String::as_str)
            .chain(self.entries.iter().map(|e| e.real.as_str()))
        {
            if !real.is_empty() {
                out = out.replace(real, "[REDACTED]");
            }
        }
        out
    }
    fn register_pairs(
        &mut self,
        config: &Value,
        env: &BTreeMap<String, String>,
        defaults: &[String],
    ) {
        let vars = config["credentials"]["envVars"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let mut specs = config["credentials"]["awsPairs"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let conventional = [
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
        ];
        if !specs.iter().any(|s| {
            ["accessKeyIdVar", "secretAccessKeyVar", "sessionTokenVar"]
                .iter()
                .any(|k| s[*k].as_str().is_some_and(|n| conventional.contains(&n)))
        }) {
            specs.push(serde_json::json!({"accessKeyIdVar":conventional[0],"secretAccessKeyVar":conventional[1],"sessionTokenVar":conventional[2]}));
        }
        let whole = |name: &str| {
            vars.iter().find(|v| {
                v["name"] == name
                    && v["mode"] == "mask"
                    && v.get("extract").is_none()
                    && v.get("decode").is_none()
            })
        };
        for spec in specs {
            let ak = spec["accessKeyIdVar"].as_str().unwrap_or_default();
            let sk = spec["secretAccessKeyVar"].as_str().unwrap_or_default();
            let secret = whole(sk).and_then(|_| self.set_env.get(sk));
            let access = whole(ak).and_then(|_| self.set_env.get(ak));
            let (Some(fake), Some(_), Some(real), Some(secret)) =
                (access, secret, env.get(ak), env.get(sk))
            else {
                if secret.is_some() && access.is_none() {
                    eprintln!(
                        "[sandbox-runtime] WARNING: masked AWS secret has no masked access key id; no AWS credential pair was registered. Mask both variables (whole-value) to enable re-signing."
                    );
                }
                continue;
            };
            let session = spec["sessionTokenVar"]
                .as_str()
                .filter(|n| whole(n).is_some() && self.set_env.contains_key(*n))
                .and_then(|n| env.get(n))
                .cloned();
            let hosts = whole(ak)
                .and_then(|v| v.get("injectHosts"))
                .map(strings)
                .unwrap_or_else(|| defaults.into());
            self.pairs.push(crate::sigv4::Pair {
                fake: fake.clone(),
                access: real.clone(),
                secret: secret.clone(),
                session,
                hosts,
            });
        }
    }
}

fn verify_jwt(real: &str) -> Option<Value> {
    let parts = real.split('.').collect::<Vec<_>>();
    if parts.len() != 3 {
        return None;
    }
    let decode = |s: &str| {
        let normalized = s.replace('-', "+").replace('_', "/");
        base64::engine::general_purpose::STANDARD
            .decode(format!(
                "{}{}",
                normalized.trim_end_matches('='),
                "=".repeat((4 - normalized.trim_end_matches('=').len() % 4) % 4)
            ))
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
    };
    let header = decode(parts[0])?;
    if !header.is_object() || header.get("alg").is_none() {
        return None;
    }
    decode(parts[1])
}

pub(crate) fn substitute(input: &[u8], pairs: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if let Some((fake, real)) = pairs.iter().find(|(fake, _)| input[i..].starts_with(fake)) {
            out.extend_from_slice(real);
            i += fake.len();
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    out
}
pub fn extract_and_substitute(
    mut_content: &str,
    pattern: &str,
    duplicates: bool,
    mut register: impl FnMut(&str, usize) -> String,
) -> Result<Option<String>, String> {
    let content = mut_content;
    let regex = regress::Regex::new(pattern).map_err(|_| "invalid credential extract pattern")?;
    let mut captures: Vec<(String, String)> = Vec::new();
    let mut spans = Vec::new();
    for m in regex.find_iter(content) {
        let range = m.captures.first().and_then(Clone::clone).ok_or_else(|| {
            let offset = content[..m.range.start].encode_utf16().count();
            format!("extract pattern /{pattern}/ matched at offset {offset} but capture group 1 is undefined — group 1 must capture the credential value on every match.")
        })?;
        if range.is_empty() {
            continue;
        }
        let cap = &content[range.clone()];
        let i = captures
            .iter()
            .position(|(c, _)| c == cap)
            .unwrap_or(captures.len());
        let fake = register(cap, i);
        if i == captures.len() {
            captures.push((cap.into(), fake.clone()));
        }
        spans.push((range, fake));
    }
    if captures.is_empty() {
        return Ok(None);
    }
    if duplicates {
        captures.sort_by_key(|(c, _)| std::cmp::Reverse(c.len()));
        for (cap, fake) in captures {
            if cap == fake {
                continue;
            }
            for (start, _) in content.match_indices(&cap) {
                let range = start..start + cap.len();
                if !spans
                    .iter()
                    .any(|(r, _)| range.start < r.end && r.start < range.end)
                {
                    spans.push((range, fake.clone()));
                }
            }
        }
    }
    spans.sort_by_key(|(r, _)| r.start);
    let mut out = String::new();
    let mut pos = 0;
    for (r, fake) in spans {
        if pos < r.start {
            out.push_str(&content[pos..r.start]);
        }
        out.push_str(&fake);
        pos = r.end;
    }
    out.push_str(&content[pos..]);
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn jwt_no_match_diagnostics_distinguish_invalid_tokens_and_missing_claims() {
        let invalid = "eyJhbGciOiJIUzI1NiJ9.!!!.sig";
        assert!(verify_jwt(invalid).is_none());
        let valid = format!(
            "{}.{}.sig",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256"}"#),
            URL_SAFE_NO_PAD.encode(r#"{"public":"visible"}"#)
        );
        assert!(verify_jwt(&valid).is_some());
        let mut c = Credentials::default();
        let entry =
            serde_json::json!({"decode":"jwt","maskClaims":["secret"],"onExtractNoMatch":"error"});
        let error = c.no_match(&entry, "fixture.jwt", true, None).unwrap_err();
        assert_eq!(
            error,
            "credentials.files entry \"fixture.jwt\": decode \"jwt\" with pattern \"(eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+)\" that matched no verified JWT with maskable claims (maskClaims: [\"secret\"]) (onExtractNoMatch: \"error\"). Fix the config, change to \"warn\"/\"deny\", or remove the entry."
        );
    }

    #[test]
    fn duplicates_and_host_gate() {
        let fake = extract_and_substitute(
            "key=abc key=abcdef duplicate=abcdef duplicate=abc",
            "key=(\\w+)",
            true,
            |_, i| format!("fake_{i}"),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            fake,
            "key=fake_0 key=fake_1 duplicate=fake_1 duplicate=fake_0"
        );
        let mut c = Credentials::default();
        let a = c.register("a", "fixture", &["localhost".into()], None);
        let b = c.register("b", "fixture", &["example.com".into()], None);
        assert_ne!(a, b);
        let input = format!("{a} {b}");
        assert_eq!(
            substitute(input.as_bytes(), &c.for_host("localhost")),
            format!("fixture {b}").as_bytes()
        );
        assert_eq!(
            substitute(input.as_bytes(), &c.for_host("other.example")),
            input.as_bytes()
        );
        assert_eq!(
            substitute(
                b"fake_0 fake_1",
                &[(b"fake_0", b"fake_1"), (b"fake_1", b"real")]
            ),
            b"fake_1 real"
        );
    }
}
