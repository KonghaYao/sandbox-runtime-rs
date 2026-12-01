use super::{Issue, issues::child};
use crate::{address, domain};
use serde_json::{Map, Value, json};

#[derive(Clone)]
enum Schema {
    String(Vec<Check>),
    Bool,
    Number(Option<f64>, Option<f64>),
    Enum(Vec<&'static str>),
    LiteralTrue,
    Array(Box<Schema>, usize),
    Tuple(Vec<Schema>),
    Record(Box<Schema>),
    Object(Vec<(&'static str, Schema)>, bool),
    Optional(Box<Schema>),
    DefaultArray(Box<Schema>),
    PathEntry,
    Function,
}
#[derive(Clone)]
enum Check {
    Min(usize, &'static str),
    Max(usize, &'static str),
    Domain,
    AllowDomain,
    DenyDomain,
    Address,
    Binary,
    EnvName,
    Extract,
    Mach,
    Url,
    Uuid,
}
fn string() -> Schema {
    Schema::String(vec![])
}
fn checked(c: Check) -> Schema {
    Schema::String(vec![c])
}
fn min_string() -> Schema {
    checked(Check::Min(1, ""))
}
fn path() -> Schema {
    checked(Check::Min(1, "Path cannot be empty"))
}
fn array(s: Schema) -> Schema {
    Schema::Array(Box::new(s), 0)
}
fn optional(s: Schema) -> Schema {
    Schema::Optional(Box::new(s))
}
fn object(fields: Vec<(&'static str, Schema)>) -> Schema {
    Schema::Object(fields, false)
}
fn enumeration(v: &[&'static str]) -> Schema {
    Schema::Enum(v.to_vec())
}
fn port() -> Schema {
    Schema::Number(Some(1.), Some(65535.))
}
fn credential(file: bool) -> Schema {
    let mut fields = vec![
        (
            if file { "path" } else { "name" },
            if file {
                path()
            } else {
                checked(Check::EnvName)
            },
        ),
        ("mode", enumeration(&["deny", "mask"])),
        ("extract", optional(checked(Check::Extract))),
        (
            "onExtractNoMatch",
            optional(enumeration(&["warn", "deny", "error"])),
        ),
        ("decode", optional(enumeration(&["jwt"]))),
        ("maskClaims", optional(array(min_string()))),
    ];
    if file {
        fields.push(("maskDuplicates", optional(Schema::Bool)));
    }
    fields.push(("injectHosts", optional(array(checked(Check::Domain)))));
    object(fields)
}
fn source_entry() -> Schema {
    Schema::Object(
        vec![
            ("id", min_string()),
            ("mode", enumeration(&["inject", "mask"])),
            ("envVar", optional(checked(Check::EnvName))),
            (
                "sendAs",
                Schema::Object(
                    vec![
                        ("header", min_string()),
                        ("template", optional(min_string())),
                    ],
                    true,
                ),
            ),
        ],
        true,
    )
}
fn host_rule() -> Schema {
    Schema::Object(
        vec![
            ("entries", Schema::Array(Box::new(min_string()), 1)),
            (
                "responseGuard",
                optional(enumeration(&["buffer-or-502", "stream"])),
            ),
        ],
        true,
    )
}
fn root() -> Schema {
    let tls = object(vec![
        ("caCertPath", optional(min_string())),
        ("caKeyPath", optional(min_string())),
        ("caKeyDir", optional(path())),
        ("excludeDomains", optional(array(checked(Check::Domain)))),
        ("extraCaCertPaths", optional(array(min_string()))),
        (
            "maxTunnels",
            optional(Schema::Number(Some(1.), Some(65536.))),
        ),
        (
            "handshakeTimeoutMs",
            optional(Schema::Number(Some(100.), Some(600000.))),
        ),
    ]);
    let network = object(vec![
        ("allowedDomains", array(checked(Check::AllowDomain))),
        ("deniedDomains", array(checked(Check::DenyDomain))),
        (
            "deniedDomainReasons",
            optional(Schema::Record(Box::new(min_string()))),
        ),
        ("strictAllowlist", optional(Schema::Bool)),
        (
            "deniedResolvedAddresses",
            optional(array(checked(Check::Address))),
        ),
        ("allowUnixSockets", optional(array(string()))),
        ("allowAllUnixSockets", optional(Schema::Bool)),
        ("allowLocalBinding", optional(Schema::Bool)),
        ("allowMachLookup", optional(array(checked(Check::Mach)))),
        ("httpProxyPort", optional(port())),
        ("socksProxyPort", optional(port())),
        (
            "mitmProxy",
            optional(object(vec![
                ("socketPath", min_string()),
                (
                    "domains",
                    Schema::Array(Box::new(checked(Check::Domain)), 1),
                ),
            ])),
        ),
        ("filterRequest", optional(Schema::Function)),
        ("allowPlaintextHeaderSet", optional(Schema::Bool)),
        ("stripResponseHeaders", optional(array(min_string()))),
        ("refuseOpaqueTunnels", optional(Schema::Bool)),
        ("requireHostMatch", optional(Schema::Bool)),
        (
            "ambiguousRequestTarget",
            optional(enumeration(&["refuse", "asSpelled", "normalize"])),
        ),
        ("tlsTerminate", optional(tls)),
        (
            "parentProxy",
            optional(object(vec![
                ("http", optional(checked(Check::Url))),
                ("https", optional(checked(Check::Url))),
                ("noProxy", optional(string())),
            ])),
        ),
    ]);
    let filesystem = object(vec![
        ("disabled", optional(Schema::Bool)),
        ("denyRead", array(Schema::PathEntry)),
        ("allowRead", optional(array(Schema::PathEntry))),
        ("allowWrite", array(Schema::PathEntry)),
        ("denyWrite", array(Schema::PathEntry)),
        ("allowGitConfig", optional(Schema::Bool)),
    ]);
    let credentials = Schema::Object(
        vec![
            ("files", optional(array(credential(true)))),
            (
                "source",
                optional(Schema::Object(
                    vec![
                        ("fd", Schema::Number(Some(3.), Some(i32::MAX as f64))),
                        (
                            "timeoutMs",
                            optional(Schema::Number(Some(1.), Some(600000.))),
                        ),
                    ],
                    true,
                )),
            ),
            (
                "entries",
                optional(Schema::Array(Box::new(source_entry()), 1)),
            ),
            ("hosts", optional(Schema::Record(Box::new(host_rule())))),
            ("envVars", optional(array(credential(false)))),
            ("allowPlaintextInject", optional(Schema::Bool)),
            (
                "awsPairs",
                optional(array(Schema::Object(
                    vec![
                        ("accessKeyIdVar", checked(Check::EnvName)),
                        ("secretAccessKeyVar", checked(Check::EnvName)),
                        ("sessionTokenVar", optional(checked(Check::EnvName))),
                    ],
                    true,
                ))),
            ),
            (
                "sigv4",
                optional(Schema::Object(
                    vec![
                        ("streaming", optional(enumeration(&["deny", "passthrough"]))),
                        ("presigned", optional(enumeration(&["deny", "passthrough"]))),
                        ("sigv4a", optional(enumeration(&["deny", "passthrough"]))),
                    ],
                    true,
                )),
            ),
        ],
        true,
    );
    let windows = object(vec![
        ("backend", optional(enumeration(&["mxc", "srt-win"]))),
        (
            "sandboxUser",
            optional(Schema::String(vec![
                Check::Min(1, ""),
                Check::Max(20, "Windows local usernames are limited to 20 characters"),
            ])),
        ),
        ("sublayerGuid", optional(checked(Check::Uuid))),
        ("wfpSublayerGuid", optional(checked(Check::Uuid))),
        (
            "proxyPortRange",
            optional(Schema::Tuple(vec![
                Schema::Number(Some(1.), None),
                Schema::Number(None, Some(65535.)),
            ])),
        ),
        ("srtWin", optional(object(vec![("path", min_string())]))),
    ]);
    object(vec![
        ("network", network),
        ("filesystem", filesystem),
        ("credentials", optional(credentials)),
        (
            "ignoreViolations",
            optional(Schema::Record(Box::new(array(string())))),
        ),
        ("enableWeakerNestedSandbox", optional(Schema::Bool)),
        ("allowNestedUserNamespaces", optional(Schema::Bool)),
        ("enableWeakerNetworkIsolation", optional(Schema::Bool)),
        ("allowAppleEvents", optional(Schema::Bool)),
        (
            "ripgrep",
            optional(object(vec![
                ("command", string()),
                ("args", optional(array(string()))),
                ("argv0", optional(string())),
            ])),
        ),
        (
            "mandatoryDenySearchDepth",
            optional(Schema::Number(Some(1.), Some(10.))),
        ),
        ("allowPty", optional(Schema::Bool)),
        (
            "seccomp",
            optional(object(vec![
                ("applyPath", optional(string())),
                ("argv0", optional(string())),
            ])),
        ),
        (
            "bwrapPath",
            optional(Schema::String(vec![
                Check::Min(1, "Path cannot be empty"),
                Check::Binary,
            ])),
        ),
        (
            "socatPath",
            optional(Schema::String(vec![
                Check::Min(1, "Path cannot be empty"),
                Check::Binary,
            ])),
        ),
        (
            "javaAgentJarPath",
            optional(Schema::String(vec![
                Check::Min(1, "Path cannot be empty"),
                Check::Binary,
            ])),
        ),
        ("windows", optional(windows)),
        (
            "git",
            optional(object(vec![(
                "safeDirectories",
                Schema::DefaultArray(Box::new(array(string()))),
            )])),
        ),
    ])
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Status {
    Valid,
    Dirty,
    Aborted,
}
fn received(v: Option<&Value>) -> &'static str {
    match v {
        None => "undefined",
        Some(Value::Null) => "null",
        Some(Value::Bool(_)) => "boolean",
        Some(Value::Number(_)) => "number",
        Some(Value::String(_)) => "string",
        Some(Value::Array(_)) => "array",
        Some(Value::Object(_)) => "object",
    }
}
fn type_error(
    v: Option<&Value>,
    expected: &str,
    path: &[Value],
    issues: &mut Vec<Issue>,
) -> Status {
    issues.push(Issue::new(
        path,
        "invalid_type",
        if v.is_none() {
            "Required".into()
        } else {
            format!("Expected {expected}, received {}", received(v))
        },
    ));
    Status::Aborted
}
fn push(issues: &mut Vec<Issue>, path: &[Value], code: &str, message: impl Into<String>) {
    issues.push(Issue::new(path, code, message));
}
fn regex_matches(pattern: &str, s: &str) -> bool {
    regress::Regex::new(pattern).is_ok_and(|r| r.find(s).is_some())
}
fn string_check(c: &Check, s: &str) -> Option<(&'static str, String)> {
    let len = s.encode_utf16().count();
    let error = match c {
        Check::Min(n,m) if len < *n => ("too_small", if m.is_empty() { format!("String must contain at least {n} character(s)") } else { (*m).into() }),
        Check::Max(n,m) if len > *n => ("too_big", (*m).into()),
        Check::Domain if !domain::valid_host(s) => ("custom",domain::DOMAIN_MESSAGE.into()),
        Check::AllowDomain if !domain::valid_entry(s,false) => ("custom",domain::allowed_message()),
        Check::DenyDomain if !domain::valid_entry(s,true) => ("custom",domain::denied_message()),
        Check::Address if address::parse_range(s).is_none() => ("custom","Invalid IP address or CIDR range. Use an IPv4/IPv6 literal or CIDR, e.g. \"10.0.0.0/8\", \"192.168.1.10\", \"fc00::/7\" (IPv6 unbracketed).".into()),
        Check::Binary if !std::path::Path::new(s).is_absolute() => ("custom","Binary path must be absolute".into()),
        Check::EnvName if !regex_matches("^[A-Za-z_][A-Za-z0-9_]*$",s) => ("invalid_string","Environment variable name must start with a letter or underscore and contain only letters, digits, and underscores".into()),
        Check::Mach if s.strip_suffix('*').unwrap_or(s).contains('*') => ("custom","Wildcards are only allowed as a single trailing \"*\" (e.g., \"com.example.*\" or \"*\" for all services).".into()),
        Check::Uuid if !regex_matches("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",s) => ("invalid_string","Invalid uuid".into()),
        Check::Url if !valid_url(s) => ("invalid_string","Invalid url".into()),
        Check::Extract => return extract_check(s),
        _ => return None,
    };
    Some(error)
}
fn valid_url(s: &str) -> bool {
    url::Url::parse(s).is_ok()
}
fn extract_check(s: &str) -> Option<(&'static str, String)> {
    if regress::Regex::new(s).is_err() {
        // 保留现有诊断；V8 与 regress 的措辞差异列入 Phase 1 显式归一化。
        let diagnostic =
            if s.ends_with('\\') && s.chars().rev().take_while(|c| *c == '\\').count() % 2 == 1 {
                "\\ at end of pattern"
            } else if s.matches('[').count() > s.matches(']').count() {
                "missing terminating ] for character class"
            } else if s.matches('(').count() > s.matches(')').count() {
                "missing )"
            } else {
                "invalid pattern"
            };
        return Some((
            "custom",
            format!(
                "extract is not a valid regular expression: Invalid regular expression: {diagnostic}"
            ),
        ));
    }
    let counted = format!("{s}|");
    let regex = regress::Regex::from_unicode(
        counted.encode_utf16().map(u32::from),
        regress::Flags::default(),
    );
    let group_count = match regex {
        Ok(regex) => match regex.find("") {
            Some(m) => m.captures.len(),
            None => {
                return Some((
                    "custom",
                    "extract group count could not be determined".into(),
                ));
            }
        },
        Err(_) => {
            return Some((
                "custom",
                "extract is not a valid regular expression: unsupported pattern".into(),
            ));
        }
    };
    (group_count == 0).then(|| ("custom","extract must contain at least one capturing group — group 1 is the credential value to mask (e.g. \"token:\\s*(\\S+)\").".into()))
}

fn parse(
    schema: &Schema,
    value: Option<&Value>,
    path: &[Value],
    issues: &mut Vec<Issue>,
) -> (Status, Value) {
    let start = issues.len();
    let mut status = Status::Valid;
    let out = match schema {
        Schema::Optional(inner) => {
            return if value.is_none() {
                (Status::Valid, Value::Null)
            } else {
                parse(inner, value, path, issues)
            };
        }
        Schema::DefaultArray(inner) => {
            return parse(inner, Some(value.unwrap_or(&json!([]))), path, issues);
        }
        Schema::String(checks) => {
            let Some(Value::String(s)) = value else {
                return (type_error(value, "string", path, issues), Value::Null);
            };
            for c in checks {
                if let Some((code, msg)) = string_check(c, s) {
                    push(issues, path, code, msg);
                }
            }
            Value::String(s.clone())
        }
        Schema::Bool => {
            let Some(Value::Bool(b)) = value else {
                return (type_error(value, "boolean", path, issues), Value::Null);
            };
            Value::Bool(*b)
        }
        Schema::Number(min, max) => {
            let Some(Value::Number(n)) = value else {
                return (type_error(value, "number", path, issues), Value::Null);
            };
            let n = n.as_f64().unwrap_or(f64::INFINITY);
            if n.fract() != 0. {
                push(
                    issues,
                    path,
                    "invalid_type",
                    "Expected integer, received float",
                );
            }
            if let Some(min) = min {
                if n < *min {
                    push(
                        issues,
                        path,
                        "too_small",
                        format!("Number must be greater than or equal to {min}"),
                    );
                }
            }
            if let Some(max) = max {
                if n > *max {
                    push(
                        issues,
                        path,
                        "too_big",
                        format!("Number must be less than or equal to {max}"),
                    );
                }
            }
            value.unwrap().clone()
        }
        Schema::Enum(options) => {
            let expected = options
                .iter()
                .map(|s| format!("'{s}'"))
                .collect::<Vec<_>>()
                .join(" | ");
            let Some(Value::String(s)) = value else {
                return (type_error(value, &expected, path, issues), Value::Null);
            };
            if !options.contains(&s.as_str()) {
                push(
                    issues,
                    path,
                    "invalid_enum_value",
                    format!("Invalid enum value. Expected {expected}, received '{s}'"),
                );
                status = Status::Aborted;
            }
            value.unwrap().clone()
        }
        Schema::LiteralTrue => {
            if value != Some(&Value::Bool(true)) {
                push(
                    issues,
                    path,
                    "invalid_literal",
                    "Invalid literal value, expected true",
                );
                status = Status::Aborted;
            }
            Value::Bool(true)
        }
        Schema::Array(inner, min) => {
            let Some(Value::Array(a)) = value else {
                return (type_error(value, "array", path, issues), Value::Null);
            };
            if a.len() < *min {
                push(
                    issues,
                    path,
                    "too_small",
                    format!("Array must contain at least {min} element(s)"),
                );
            }
            Value::Array(
                a.iter()
                    .enumerate()
                    .map(|(i, v)| {
                        let (s, v) = parse(inner, Some(v), &child(path, i), issues);
                        status = status.max(s);
                        v
                    })
                    .collect(),
            )
        }
        Schema::Tuple(items) => {
            let Some(Value::Array(a)) = value else {
                return (type_error(value, "array", path, issues), Value::Null);
            };
            if a.len() < items.len() {
                push(
                    issues,
                    path,
                    "too_small",
                    format!("Array must contain at least {} element(s)", items.len()),
                );
                return (Status::Aborted, Value::Null);
            }
            if a.len() > items.len() {
                push(
                    issues,
                    path,
                    "too_big",
                    format!("Array must contain at most {} element(s)", items.len()),
                );
            }
            let out = Value::Array(
                items
                    .iter()
                    .zip(a)
                    .enumerate()
                    .map(|(i, (s, v))| {
                        let (s, v) = parse(s, Some(v), &child(path, i), issues);
                        status = status.max(s);
                        v
                    })
                    .collect(),
            );
            if status != Status::Aborted {
                if let (Some(lo), Some(hi)) = (out[0].as_f64(), out[1].as_f64()) {
                    if lo > hi || hi - lo > 64. {
                        push(
                            issues,
                            path,
                            "custom",
                            "low must be ≤ high and range width ≤ 64",
                        );
                    }
                }
            }
            out
        }
        Schema::Object(fields, strict) => {
            let Some(Value::Object(o)) = value else {
                return (type_error(value, "object", path, issues), Value::Null);
            };
            let mut out = Map::new();
            for (key, s) in fields {
                let (st, v) = parse(s, o.get(*key), &child(path, *key), issues);
                status = status.max(st);
                if o.contains_key(*key) || matches!(s, Schema::DefaultArray(_)) {
                    out.insert((*key).into(), v);
                }
            }
            let extra = o
                .keys()
                .filter(|key| !fields.iter().any(|(k, _)| *k == key.as_str()))
                .map(|k| format!("'{k}'"))
                .collect::<Vec<_>>();
            if *strict && !extra.is_empty() {
                push(
                    issues,
                    path,
                    "unrecognized_keys",
                    format!("Unrecognized key(s) in object: {}", extra.join(", ")),
                );
            }
            if path == [json!("network"), json!("tlsTerminate")] && status != Status::Aborted {
                let truth = |k| {
                    out.get(k)
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty())
                };
                if truth("caCertPath") != truth("caKeyPath") {
                    push(
                        issues,
                        path,
                        "custom",
                        "caCertPath and caKeyPath must be provided together",
                    );
                }
            }
            Value::Object(out)
        }
        Schema::Record(inner) => {
            let Some(Value::Object(o)) = value else {
                return (type_error(value, "object", path, issues), Value::Null);
            };
            let mut out = Map::new();
            for (k, v) in o {
                let (s, v) = parse(inner, Some(v), &child(path, k.clone()), issues);
                status = status.max(s);
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Schema::PathEntry => {
            let mut first = vec![];
            let mut second = vec![];
            let a = parse(&path_schema(), value, path, &mut first);
            if a.0 == Status::Valid {
                return a;
            }
            let b = parse(
                &Schema::Object(
                    vec![("path", path_schema()), ("literal", Schema::LiteralTrue)],
                    true,
                ),
                value,
                path,
                &mut second,
            );
            if b.0 == Status::Valid {
                return b;
            }
            if a.0 == Status::Dirty {
                issues.extend(first);
                return a;
            }
            if b.0 == Status::Dirty {
                issues.extend(second);
                return b;
            }
            push(
                issues,
                path,
                "invalid_union",
                "Expected a path, or { \"path\": \"<path>\", \"literal\": true }",
            );
            status = Status::Aborted;
            Value::Null
        }
        Schema::Function => {
            push(issues, path, "custom", "filterRequest must be a function");
            status = Status::Aborted;
            Value::Null
        }
    };
    if issues.len() > start {
        status = status.max(Status::Dirty);
    }
    (status, out)
}
fn path_schema() -> Schema {
    path()
}

pub fn validate(input: &Value) -> Result<Value, Vec<Issue>> {
    let mut issues = vec![];
    let (status, out) = parse(&root(), Some(input), &[], &mut issues);
    if status != Status::Aborted {
        super::super_refine::validate(&out, &mut issues);
    }
    if issues.is_empty() {
        Ok(out)
    } else {
        Err(issues)
    }
}
