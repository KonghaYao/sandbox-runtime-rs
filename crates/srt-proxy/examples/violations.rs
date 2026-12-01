use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use srt_proxy::Proxy;
use std::{
    io::{Read, Write},
    net::TcpStream,
};

fn main() {
    let proxy = Proxy::start(json!({"network":{"allowedDomains":["127.0.0.1"],"deniedDomains":["bad.example.com"],"deniedDomainReasons":{"bad.example.com":"Use the approved service instead"},"requireHostMatch":true,"refuseOpaqueTunnels":true}})).unwrap();
    let auth = STANDARD.encode(format!("srt:{}", proxy.token));
    for (method, target, host) in [
        (
            "GET",
            "http://bad.example.com:12345/path",
            "bad.example.com:12345",
        ),
        (
            "GET",
            "http://other.example.com:12345/path",
            "other.example.com:12345",
        ),
        (
            "GET",
            "http://127.0.0.1:12345/path?hidden=value",
            "other.example.com:12345",
        ),
        ("CONNECT", "127.0.0.1:12345", "127.0.0.1:12345"),
    ] {
        let mut stream = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        write!(stream, "{method} {target} HTTP/1.1\r\nHost: {host}\r\nProxy-Authorization: Basic {auth}\r\nConnection: close\r\n\r\n").unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).unwrap();
    }
    println!(
        "{}",
        serde_json::to_string(&proxy.state.violations()).unwrap()
    );
}
