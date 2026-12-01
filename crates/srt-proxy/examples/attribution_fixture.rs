use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use srt_proxy::Proxy;
use std::{
    io::{Read, Write},
    net::TcpStream,
};

fn main() {
    let proxy = Proxy::start(json!({"network":{"allowedDomains":[],"deniedDomains":["bad.example.com"],"deniedDomainReasons":{"bad.example.com":"fixture denial"}},"ignoreViolations":{"* one":["unused"],"*": ["global"],"ignored-command":["bad.example.com"]}})).unwrap();
    let command = "first-command";
    let id = "fixture-command-id";
    let key = proxy.state.register_command(command, Some(id));
    for user in [
        format!("srt.{key}"),
        format!("srt.{}", STANDARD.encode("ignored-command")),
        format!("srt.{}", STANDARD.encode("other-command")),
        "srt".into(),
    ] {
        let auth = STANDARD.encode(format!("{user}:{}", proxy.token));
        let mut stream = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        write!(stream, "CONNECT bad.example.com:443 HTTP/1.1\r\nHost: bad.example.com:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n").unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).unwrap();
        assert!(bytes.starts_with(b"HTTP/1.1 403"));
    }
    proxy
        .state
        .update(json!({"network":{},"ignoreViolations":{"*":["fixture"]}}));
    proxy.state.record("deny fixture global".into());
    println!(
        "{}",
        json!({"events":proxy.state.violation_events().iter().map(|v| json!({"line":v.line,"encodedCommand":v.encoded_command,"command":v.command})).collect::<Vec<_>>(),"annotation":proxy.state.annotate(id,"stderr"),"otherAnnotation":proxy.state.annotate("absent","stderr")})
    );
}
