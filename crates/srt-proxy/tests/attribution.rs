use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use srt_proxy::Proxy;
use std::{
    io::{Read, Write},
    net::TcpStream,
    sync::Arc,
};

#[test]
fn command_key_replaces_a_truncated_utf16_surrogate() {
    let state = srt_proxy::PolicyState::new(json!({}));
    let command = format!("echo {}😀b; printenv HTTP_PROXY", "a".repeat(94));
    let key = state.register_command(&command, None);
    let decoded = String::from_utf8(STANDARD.decode(key).unwrap()).unwrap();
    assert_eq!(decoded, format!("echo {}\u{fffd}", "a".repeat(94)));
    assert_eq!(decoded.encode_utf16().count(), 100);
    assert_eq!(
        state.register_command("other", Some(&command)),
        state.register_command(&command, None)
    );
}

#[test]
fn concurrent_commands_and_socks_keep_attribution_separate() {
    let proxy = Arc::new(Proxy::start(json!({"network":{"allowedDomains":[]},"ignoreViolations":{"ignored":["network-outbound"]}})).unwrap());
    let mut tasks = Vec::new();
    for command in ["first", "second", "ignored"] {
        let p = Arc::clone(&proxy);
        tasks.push(std::thread::spawn(move || {
            let key = p.state.register_command(command, None);
            let auth = STANDARD.encode(format!("srt.{key}:{}", p.token));
            let mut stream = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
            write!(stream, "CONNECT denied.example.com:443 HTTP/1.1\r\nHost: denied.example.com:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n").unwrap();
            let mut wire = Vec::new(); stream.read_to_end(&mut wire).unwrap();
            assert!(wire.starts_with(b"HTTP/1.1 403"));
        }));
    }
    for task in tasks {
        task.join().unwrap();
    }
    let key = proxy
        .state
        .register_command("socks-command", Some("stable-id"));
    let user = format!("srt.{key}");
    let mut stream = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
    stream.write_all(&[5, 1, 2]).unwrap();
    let mut two = [0; 2];
    stream.read_exact(&mut two).unwrap();
    assert_eq!(two, [5, 2]);
    let mut auth = vec![1, user.len() as u8];
    auth.extend_from_slice(user.as_bytes());
    auth.push(proxy.token.len() as u8);
    auth.extend_from_slice(proxy.token.as_bytes());
    stream.write_all(&auth).unwrap();
    stream.read_exact(&mut two).unwrap();
    assert_eq!(two, [1, 0]);
    let host = b"denied.example.com";
    let mut request = vec![5, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host);
    request.extend_from_slice(&443_u16.to_be_bytes());
    stream.write_all(&request).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    assert_eq!(response[1], 2);
    let mut commands = proxy
        .state
        .violation_events()
        .into_iter()
        .map(|v| v.command.unwrap())
        .collect::<Vec<_>>();
    commands.sort();
    assert_eq!(commands, ["first", "second", "socks-command"]);
    assert!(
        proxy
            .state
            .annotate("first", "stderr")
            .contains("<sandbox_violations>")
    );
    assert_eq!(proxy.state.annotate("ignored", "stderr"), "stderr");
    assert!(
        proxy
            .state
            .annotate("stable-id", "stderr")
            .contains("deny network-outbound")
    );
}
