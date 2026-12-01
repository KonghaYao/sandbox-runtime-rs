use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use srt_proxy::Proxy;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::Arc,
    time::Duration,
};

fn head(socket: &mut impl Read) -> Vec<u8> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        if socket.read(&mut byte).unwrap() == 0 {
            break;
        }
        bytes.push(byte[0]);
    }
    bytes
}
fn connect(proxy: &Proxy, port: u16) -> (TcpStream, Vec<u8>) {
    let mut socket = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let auth = STANDARD.encode(format!("srt:{}", proxy.token));
    write!(socket, "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Authorization: Basic {auth}\r\n\r\n").unwrap();
    let response = head(&mut socket);
    (socket, response)
}
#[test]
fn crl_limit_timeout_and_proxy_cleanup() {
    let proxy = Proxy::start(json!({"network":{"allowedDomains":["127.0.0.1"],"tlsTerminate":{"maxTunnels":1,"handshakeTimeoutMs":150}}})).unwrap();
    for target in ["/srt.crl", "http://example.invalid/srt.crl?query"] {
        let mut socket = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        write!(
            socket,
            "GET {target} HTTP/1.1\r\nHost: example.invalid\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let bytes = head(&mut socket);
        assert!(bytes.starts_with(b"HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\n"));
        let mut body = Vec::new();
        socket.read_to_end(&mut body).unwrap();
        assert_eq!(body, proxy.ca().unwrap().crl_der);
    }
    let (mut first, response) = connect(&proxy, 9);
    assert_eq!(response, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    let (mut second, response) = connect(&proxy, 9);
    assert!(response.starts_with(b"HTTP/1.1 503 Service Unavailable\r\n"));
    assert!(
        String::from_utf8(response)
            .unwrap()
            .contains("X-Proxy-Error: too-many-tunnels\r\n")
    );
    let mut body = String::new();
    second.read_to_string(&mut body).unwrap();
    assert_eq!(body, "too many TLS-terminated tunnels at once");
    assert_eq!(first.read(&mut [0]).unwrap(), 0);
    let directory = proxy
        .ca()
        .unwrap()
        .trust_bundle_path
        .parent()
        .unwrap()
        .to_owned();
    let port = proxy.port;
    drop(proxy);
    assert!(!directory.exists());
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
}
#[test]
fn verified_tls_keepalive_and_half_close() {
    // 环境变量只在隔离的测试子进程内设置，避免并发测试改变上游信任。
    if std::env::var_os("SRT_TLS_TEST_CHILD").is_none() {
        let dir = tempfile::tempdir().unwrap();
        let extra = dir.path().join("root.crt");
        for trusted in [false, true] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child
                .args([
                    "--exact",
                    "verified_tls_keepalive_and_half_close",
                    "--nocapture",
                ])
                .env("SRT_TLS_TEST_CHILD", &extra)
                .env_remove("NODE_EXTRA_CA_CERTS");
            if trusted {
                child.env("NODE_EXTRA_CA_CERTS", &extra);
            }
            assert!(child.status().unwrap().success());
        }
        return;
    }
    let extra = std::path::PathBuf::from(std::env::var_os("SRT_TLS_TEST_CHILD").unwrap());
    let trusted = std::env::var_os("NODE_EXTRA_CA_CERTS").is_some();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = params.self_signed(&key).unwrap();
    std::fs::write(&extra, ca.pem()).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .signed_by(&leaf_key, &ca, &key)
        .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
        )
        .unwrap();
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let worker = std::thread::spawn(move || {
        let config = Arc::new(server);
        for _ in 0..if trusted { 2 } else { 1 } {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut tls = rustls::StreamOwned::new(
                rustls::ServerConnection::new(Arc::clone(&config)).unwrap(),
                socket,
            );
            if !trusted {
                assert!(tls.conn.complete_io(&mut tls.sock).is_err());
                continue;
            }
            let request = head(&mut tls);
            assert!(request.starts_with(b"GET /echo HTTP/1.1\r\n"));
            assert_eq!(tls.conn.alpn_protocol(), None);
            tls.write_all(b"HTTP/1.1 200 OK\r\nX-Z: one\r\nX-A: two\r\nContent-Length: 4\r\nConnection: close\r\n\r\necho").unwrap();
            tls.flush().unwrap();
            tls.conn.send_close_notify();
            tls.flush().unwrap();
        }
    });
    let proxy = Proxy::start(json!({"network":{"allowedDomains":["127.0.0.1"],"tlsTerminate":{"extraCaCertPaths":[extra]}}})).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(proxy.ca().unwrap().cert_der.clone()).unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let (socket, response) = connect(&proxy, port);
    assert_eq!(response, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    let name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
    let mut tls = rustls::StreamOwned::new(
        rustls::ClientConnection::new(Arc::new(client), name).unwrap(),
        socket,
    );
    for index in 0..if trusted { 2 } else { 1 } {
        write!(tls, "GET /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").unwrap();
        tls.flush().unwrap();
        if index == 1 {
            tls.conn.send_close_notify();
            tls.flush().unwrap();
        }
        let response = head(&mut tls);
        if !trusted {
            assert!(response.starts_with(b"HTTP/1.1 502 Bad Gateway\r\n"));
            break;
        }
        assert!(
            response
                .starts_with(b"HTTP/1.1 200 OK\r\nx-z: one\r\nx-a: two\r\ncontent-length: 4\r\n")
        );
        let mut body = [0; 4];
        tls.read_exact(&mut body).unwrap();
        assert_eq!(body, *b"echo");
        assert_eq!(tls.conn.alpn_protocol(), Some(b"http/1.1".as_slice()));
    }
    worker.join().unwrap();
}
