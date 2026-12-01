use super::{Output, help};
use std::collections::HashMap;

pub fn run(args: &[String]) -> Output {
    if args.iter().any(|s| s == "--version") {
        return Output::stdout(format!("srt-proxy {}\n", crate::version::VERSION));
    }
    let mut values = HashMap::new();
    let mut flags = Vec::new();
    let mut strip = Vec::new();
    let mut i = 0;
    let mut operands = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            operands += args.len() - i - 1;
            break;
        }
        if arg == "--help" || arg == "-h" {
            return Output::stdout(help::PROXY);
        }
        if matches!(
            arg.as_str(),
            "--listen-any-interface" | "--plaintext-header-set" | "-d" | "--debug"
        ) {
            flags.push(arg.as_str());
            i += 1;
            continue;
        }
        let (name, attached) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(a, b)| (a, Some(b.to_owned())));
        let placeholder = match name {
            "--listen" => "host:port",
            "--strip-response-header" => "name...",
            "--listen-fd" | "--decider-fd" | "--decider-in" | "--decider-out" | "--lifeline-fd"
            | "--ca-fd" => "fd",
            _ => {
                if arg.starts_with('-') && arg != "-" {
                    return Output::error(
                        2,
                        format!(
                            "error: unknown option '{arg}'{}\n",
                            super::suggest::suggestion(arg)
                        ),
                    );
                }
                operands += 1;
                i += 1;
                continue;
            }
        };
        let value = if let Some(v) = attached {
            v
        } else {
            i += 1;
            let Some(v) = args.get(i) else {
                return Output::error(
                    2,
                    format!("error: option '{name} <{placeholder}>' argument missing\n"),
                );
            };
            v.clone()
        };
        if name == "--strip-response-header" {
            strip.push(value.clone());
        }
        values.insert(name.to_string(), value);
        if name == "--strip-response-header" {
            while args.get(i + 1).is_some_and(|a| !a.starts_with('-')) {
                i += 1;
                strip.push(args[i].clone());
            }
        }
        i += 1;
    }
    // commander v12 的非严格 positional 参数留在 program.args，不拒绝。
    let _ = operands;
    let fail = |s: String| Output::error(2, format!("srt proxy: {s}\n"));
    if !values.contains_key("--decider-fd")
        && !(values.contains_key("--decider-in") && values.contains_key("--decider-out"))
    {
        return fail(
            "a decider is required (--decider-fd, or --decider-in and --decider-out)".into(),
        );
    }
    let fd_valid = values
        .get("--listen-fd")
        .is_some_and(|s| parse_int(s).is_some_and(|n| (0..=i32::MAX as i64).contains(&n)));
    if !fd_valid {
        if let Some(listen) = values.get("--listen") {
            let (host, port) = listen.rsplit_once(':').unwrap_or(("", ""));
            if port.is_empty()
                || !port.bytes().all(|b| b.is_ascii_digit())
                || !port.parse::<u32>().is_ok_and(|p| p <= 65535)
            {
                return fail(format!(
                    "--listen needs <host:port> with a port from 0 to 65535 (got {})",
                    json_string(listen)
                ));
            }
            let host = host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(host);
            let loopback = host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<std::net::Ipv4Addr>()
                    .is_ok_and(|ip| ip.octets()[0] == 127)
                || host
                    .parse::<std::net::Ipv6Addr>()
                    .is_ok_and(|ip| ip == std::net::Ipv6Addr::LOCALHOST);
            if !loopback && !flags.contains(&"--listen-any-interface") {
                return fail(format!(
                    "--listen {} is not a loopback address (127.0.0.0/8, [::1] or localhost); pass --listen-any-interface to bind it anyway",
                    json_string(listen)
                ));
            }
        } else {
            return fail("--listen-fd (or --listen for development) is required".into());
        }
    }
    let fd = |name: &str| {
        values
            .get(name)
            .and_then(|s| parse_int(s))
            .and_then(|n| i32::try_from(n).ok())
            .filter(|n| *n >= 0)
    };
    for name in [
        "--decider-fd",
        "--decider-in",
        "--decider-out",
        "--lifeline-fd",
        "--ca-fd",
    ] {
        if values.contains_key(name) && fd(name).is_none() {
            return fail(format!(
                "{name} needs a non-negative integer file descriptor"
            ));
        }
    }
    #[cfg(not(unix))]
    return fail(
        "backend_unsupported: inherited-fd proxy mode is not supported on Windows in this build"
            .into(),
    );
    #[cfg(unix)]
    {
        let listen = if let Some(fd) = fd("--listen-fd") {
            srt_proxy::only::Listen::Fd(fd)
        } else {
            let address = &values["--listen"];
            let (raw_host, port) = address.rsplit_once(':').expect("已校验地址");
            let host = raw_host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(raw_host);
            let loopback = host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            if !loopback {
                eprintln!(
                    "srt proxy: warning: --listen-any-interface: the listener on {address} is reachable from other hosts and is unauthenticated"
                );
            }
            srt_proxy::only::Listen::Address(host.into(), port.parse().expect("已校验端口"))
        };
        let code = srt_proxy::only::run(srt_proxy::only::Options {
            listen,
            decider_in: fd("--decider-fd")
                .or_else(|| fd("--decider-in"))
                .expect("已校验 decider"),
            decider_out: fd("--decider-fd")
                .or_else(|| fd("--decider-out"))
                .expect("已校验 decider"),
            lifeline: fd("--lifeline-fd"),
            ca: fd("--ca-fd"),
            strip_response_headers: strip.into_iter().map(|s| s.to_ascii_lowercase()).collect(),
            plaintext_header_set: flags.contains(&"--plaintext-header-set"),
            debug: flags.contains(&"--debug") || flags.contains(&"-d"),
        });
        Output {
            code,
            ..Output::default()
        }
    }
}
fn parse_int(s: &str) -> Option<i64> {
    let s = s.trim_start();
    let end = s
        .char_indices()
        .find(|(i, c)| !c.is_ascii_digit() && !(*i == 0 && matches!(c, '+' | '-')))
        .map_or(s.len(), |(i, _)| i);
    s[..end].parse().ok()
}
fn json_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '\"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
