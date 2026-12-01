use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use srt_proxy::Proxy;
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream, ToSocketAddrs},
    time::Duration,
};

fn client(proxy: &Proxy) -> TcpStream {
    let stream = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
}

fn http(version: &str, extra: &str, upstream: &[u8], require_match: bool) -> Vec<u8> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let upstream = upstream.to_vec();
    let worker = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            socket.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        socket.write_all(&upstream).unwrap();
    });
    let proxy = Proxy::start(json!({"network": {
        "allowedDomains": ["127.0.0.1"], "requireHostMatch": require_match
    }}))
    .unwrap();
    let auth = STANDARD.encode(format!("srt:{}", proxy.token));
    let mut socket = client(&proxy);
    let host = if version == "1.1" {
        format!("Host: 127.0.0.1:{port}\r\n")
    } else {
        String::new()
    };
    write!(socket, "GET http://127.0.0.1:{port}/ HTTP/{version}\r\n{host}Proxy-Authorization: Basic {auth}\r\n{extra}\r\n").unwrap();
    let mut response = Vec::new();
    socket.read_to_end(&mut response).unwrap();
    worker.join().unwrap();
    response
}

#[test]
fn connection_close_tokens_and_proxy_connection() {
    for extra in [
        "Connection: X-Remove, close\r\nX-Remove: gone\r\n",
        "Connection: keep-alive, ClOsE\r\n",
        "Proxy-Connection: close\r\n",
    ] {
        let wire = http(
            "1.1",
            extra,
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\necho",
            false,
        );
        assert!(wire.ends_with(b"Connection: close\r\n\r\necho"));
        assert!(!wire.windows(11).any(|w| w == b"Keep-Alive:"));
    }
}

#[test]
fn upstream_information_is_not_forwarded() {
    for information in [
        "HTTP/1.1 100 Continue\r\n\r\n",
        "HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n",
        "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\n\r\n",
    ] {
        let upstream =
            format!("{information}HTTP/1.1 200 Original\r\nContent-Length: 4\r\n\r\necho");
        let wire = http("1.0", "", upstream.as_bytes(), false);
        assert!(wire.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert_eq!(wire.windows(8).filter(|w| *w == b"HTTP/1.1").count(), 1);
        assert!(!wire.windows(5).any(|w| w == b"Link:"));
    }
}

#[test]
fn invalid_status_never_reaches_client() {
    for status in ["000", "099", "09x"] {
        let upstream = format!("HTTP/1.1 {status} Weird\r\nContent-Length: 4\r\n\r\necho");
        let wire = http("1.0", "", upstream.as_bytes(), false);
        assert!(wire.starts_with(b"HTTP/1.1 502 Bad Gateway\r\n"));
        assert_eq!(wire.windows(8).filter(|w| *w == b"HTTP/1.1").count(), 1);
    }
}

#[test]
fn http10_decodes_chunks_and_allows_missing_host() {
    for require_match in [false, true] {
        let wire = http("1.0", "", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;ext=x\r\nda\r\n2\r\nta\r\n0\r\nX-T: secret\r\n\r\n", require_match);
        assert!(wire.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(wire.ends_with(b"Connection: close\r\n\r\ndata"));
        assert!(
            !wire
                .windows(17)
                .any(|w| w.eq_ignore_ascii_case(b"transfer-encoding"))
        );
    }
}

#[test]
fn require_host_match_still_rejects_http11_without_host() {
    let proxy = Proxy::start(json!({"network": {
        "allowedDomains": ["127.0.0.1"], "requireHostMatch": true
    }}))
    .unwrap();
    let auth = STANDARD.encode(format!("srt:{}", proxy.token));
    let mut socket = client(&proxy);
    write!(
        socket,
        "GET http://127.0.0.1/ HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
    )
    .unwrap();
    let mut wire = String::new();
    socket.read_to_string(&mut wire).unwrap();
    assert!(wire.starts_with("HTTP/1.1 400 Bad Request\r\n"));
}

#[test]
fn connect_loopback_guard_uses_denial_phrase() {
    let host = "127-0-0-1.nip.io";
    let proxy = Proxy::start(json!({"network":{"allowedDomains":[host]}})).unwrap();
    let auth = STANDARD.encode(format!("srt:{}", proxy.token));
    let mut socket = client(&proxy);
    write!(
        socket,
        "CONNECT {host}:80 HTTP/1.1\r\nHost: {host}:80\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
    )
    .unwrap();
    let mut wire = String::new();
    socket.read_to_string(&mut wire).unwrap();
    assert!(wire.starts_with("HTTP/1.1 403 resolved to a loopback address\r\n"));
    assert!(wire.ends_with(&format!(
        "Connection to {host} blocked: resolved to a loopback address"
    )));
}

#[test]
fn real_ifaddrs_local_address_denied_on_http_connect_and_socks() {
    // 同时用 nix 的标准地址转换交叉核对，避免复制生产中的整数转字符串错误。
    let local = nix::ifaddrs::getifaddrs()
        .unwrap()
        .filter_map(|interface| {
            let address = interface.address?;
            let address = address.as_sockaddr_in()?;
            let standard = SocketAddrV4::from(*address);
            assert_eq!(Ipv4Addr::from(address.ip()), *standard.ip());
            (!standard.ip().is_loopback()
                && !standard.ip().is_unspecified()
                && !standard.ip().is_link_local())
            .then_some(*standard.ip())
        })
        .next()
        .expect("真实接口回归需要非 loopback IPv4 接口");
    let host = format!("{}.nip.io", local.to_string().replace('.', "-"));
    let upstream = TcpListener::bind("0.0.0.0:0").unwrap();
    upstream.set_nonblocking(true).unwrap();
    let port = upstream.local_addr().unwrap().port();
    assert!(
        (host.as_str(), port)
            .to_socket_addrs()
            .unwrap()
            .any(|a| a.ip() == local)
    );
    let proxy = Proxy::start(json!({"network":{"allowedDomains":[host]}})).unwrap();
    let auth = STANDARD.encode(format!("srt:{}", proxy.token));
    for method in ["GET", "CONNECT"] {
        let mut socket = client(&proxy);
        let target = if method == "CONNECT" {
            format!("{host}:{port}")
        } else {
            format!("http://{host}:{port}/")
        };
        write!(socket, "{method} {target} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Authorization: Basic {auth}\r\nConnection: close\r\n\r\n").unwrap();
        let mut wire = String::new();
        socket.read_to_string(&mut wire).unwrap();
        let phrase = if method == "CONNECT" {
            "resolved to one of this host's addresses"
        } else {
            "Forbidden"
        };
        assert!(
            wire.starts_with(&format!("HTTP/1.1 403 {phrase}\r\n")),
            "{wire}"
        );
        assert!(wire.contains("resolved to one of this host's addresses"));
    }
    let mut socket = client(&proxy);
    socket.write_all(&[5, 1, 2]).unwrap();
    let mut selected = [0; 2];
    socket.read_exact(&mut selected).unwrap();
    assert_eq!(selected, [5, 2]);
    let mut authentication = vec![1, 3, b's', b'r', b't', proxy.token.len() as u8];
    authentication.extend_from_slice(proxy.token.as_bytes());
    socket.write_all(&authentication).unwrap();
    socket.read_exact(&mut selected).unwrap();
    assert_eq!(selected, [1, 0]);
    let mut request = vec![5, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    socket.write_all(&request).unwrap();
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).unwrap();
    assert_eq!(reply, [5, 2, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert!(upstream.accept().is_err(), "拒绝必须发生在拨号之前");
    let violations = proxy.state.violations();
    assert_eq!(violations.len(), 3);
    assert!(
        violations
            .iter()
            .all(|line| line.contains("resolved to one of this host's addresses"))
    );
}
