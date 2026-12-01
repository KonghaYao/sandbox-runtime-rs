use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use srt_proxy::Proxy;
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    time::Duration,
};

fn config() -> serde_json::Value {
    json!({"network":{"allowedDomains":["127.0.0.1"],"deniedDomains":[]}})
}
fn request(proxy: &Proxy, port: u16, path: &str) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let auth = STANDARD.encode(format!("srt:{}", proxy.token));
    write!(stream, "GET http://127.0.0.1:{port}/{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Authorization: Basic {auth}\r\nConnection: close\r\n\r\n").unwrap();
    stream
}
// TCP 的一次 read 不保证返回完整请求；读完头部后再响应并关闭，避免未读数据触发 RST。
fn read_request_head(read: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        read.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
    Ok(head)
}

#[test]
fn request_head_handles_short_reads_and_leaves_body() {
    let mut input = &b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\nbody"[..];
    assert_eq!(
        read_request_head(&mut input).unwrap(),
        b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
    );
    assert_eq!(input, b"body");
    assert_eq!(
        read_request_head(&mut &b"GET / HTTP/1.1\r\nHost: localhost\r\n"[..])
            .unwrap_err()
            .kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[test]
fn mux_backend_failure_and_cleanup() {
    let proxy = Proxy::start(config()).unwrap();
    let port = proxy.port;
    let directory = proxy.socket_directory().to_owned();
    std::fs::remove_file(directory.join("http.sock")).unwrap();
    let mut stream = request(&proxy, 9, "");
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert_eq!(
        response,
        "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\nmux backend dial failed (ENOENT)\n"
    );
    drop(proxy);
    assert!(!directory.exists());
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
}
#[test]
fn http_trailer_and_raw_byte_order() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let worker = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        read_request_head(&mut socket).unwrap();
        socket.write_all(b"HTTP/1.1 200 Original\r\nX-Z: \xff\r\nX-A: two\r\nTransfer-Encoding: chunked\r\nTrailer: X-Secret\r\nConnection: X-Hop\r\nX-Hop: drop\r\n\r\n4\r\ndata\r\n0\r\nX-Secret: private\r\n\r\n").unwrap();
    });
    let proxy = Proxy::start(config()).unwrap();
    let mut socket = request(&proxy, port, "echo");
    let mut bytes = Vec::new();
    socket.read_to_end(&mut bytes).unwrap();
    assert!(bytes.starts_with(b"HTTP/1.1 200 OK\r\nx-z: \xff\r\nx-a: two\r\nDate: "));
    assert!(bytes.ends_with(
        b"Connection: close\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndata\r\n0\r\n\r\n"
    ));
    assert!(!bytes.windows(7).any(|s| s == b"private"));
    worker.join().unwrap();
}
#[test]
fn upstream_failure_is_502_and_update_is_immediate() {
    // 端口 0 不会成为 TCP 监听端口，避免先绑定再释放导致并行用例复用端口。
    let port = 0;
    let proxy = Proxy::start(config()).unwrap();
    let mut socket = request(&proxy, port, "");
    let mut bytes = String::new();
    socket.read_to_string(&mut bytes).unwrap();
    assert!(bytes.starts_with("HTTP/1.1 502 Bad Gateway"));
    proxy
        .state
        .update(json!({"network":{"allowedDomains":[],"deniedDomains":[]}}));
    let mut socket = request(&proxy, port, "");
    bytes.clear();
    socket.read_to_string(&mut bytes).unwrap();
    assert!(bytes.starts_with("HTTP/1.1 403 Forbidden"));
    assert_eq!(
        proxy.state.violations(),
        [format!(
            "deny network-outbound 127.0.0.1:{port} (host is not on the allow list)"
        )]
    );
}
#[test]
fn malformed_upstream_is_502() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let worker = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        read_request_head(&mut socket).unwrap();
        socket.write_all(b"not http\r\n\r\n").unwrap();
    });
    let proxy = Proxy::start(config()).unwrap();
    let mut socket = request(&proxy, port, "");
    let mut result = String::new();
    socket.read_to_string(&mut result).unwrap();
    assert!(result.starts_with("HTTP/1.1 502 Bad Gateway"));
    worker.join().unwrap();
}
