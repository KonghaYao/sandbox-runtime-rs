use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use srt_proxy::{Proxy, source::parse_frame};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::Arc,
    time::Duration,
};

fn head(socket: &mut impl Read) -> Vec<u8> {
    let mut out = Vec::new();
    while !out.ends_with(b"\r\n\r\n") {
        let mut b = [0];
        if socket.read(&mut b).unwrap() == 0 {
            break;
        }
        out.push(b[0]);
    }
    out
}
#[test]
fn tls_injection_and_echo_guard() {
    if std::env::var_os("SRT_SOURCE_TEST_CA").is_none() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("upstream.crt");
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tls_injection_and_echo_guard", "--nocapture"])
            .env("SRT_SOURCE_TEST_CA", &path)
            .env("NODE_EXTRA_CA_CERTS", &path)
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let private = tempfile::Builder::new()
        .prefix("srt-source-proxy-")
        .tempdir_in(std::env::current_dir().unwrap())
        .unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = params.self_signed(&key).unwrap();
    let extra = std::path::PathBuf::from(std::env::var_os("SRT_SOURCE_TEST_CA").unwrap());
    std::fs::write(&extra, ca.pem()).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .signed_by(&leaf_key, &ca, &key)
        .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
        )
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    const CASES: &[(&str, &str, &[u8], bool)] = &[
        ("/ok", "", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", false),
        ("/echo", "", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nfixture\r\n6\r\n-token\r\n0\r\n\r\n", true),
        ("/ok", "bytes=0-9", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", false),
        ("/range", "bytes=0-9", b"HTTP/1.1 200 OK\r\nContent-Length: 21\r\n\r\npre-fixture-token-post", true),
        ("/range", "bytes=10-", b"HTTP/1.1 200 OK\r\nContent-Length: 21\r\n\r\npre-fixture-token-post", true),
        ("/partial", "bytes=0-9", b"HTTP/1.1 206 Partial Content\r\nContent-Length: 10\r\n\r\npre-fixtur", true),
        ("/partial", "bytes=10-", b"HTTP/1.1 206 Partial Content\r\nContent-Length: 11\r\n\r\ne-token-post", true),
        ("/content-range", "", b"HTTP/1.1 200 OK\r\nContent-Range: bytes 0-9/21\r\nContent-Length: 10\r\n\r\npre-fixtur", true),
    ];
    let worker = std::thread::spawn(move || {
        let config = Arc::new(server);
        for &(_, _, response, _) in CASES {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(15)))
                .unwrap();
            let mut tls = rustls::StreamOwned::new(
                rustls::ServerConnection::new(Arc::clone(&config)).unwrap(),
                socket,
            );
            let request = String::from_utf8(head(&mut tls)).unwrap();
            assert_eq!(request.matches("authorization:").count(), 1);
            assert!(request.contains("authorization: Bearer fixture-token\r\n"));
            assert!(!request.contains("accept-encoding:") && !request.contains("client-secret"));
            assert!(!request.contains("range:"));
            assert!(request.contains("x-other: retained\r\n"));
            tls.write_all(response).unwrap();
            tls.flush().unwrap();
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });
    let config = json!({"network":{"allowedDomains":["127.0.0.1"],"deniedDomains":[],"tlsTerminate":{"caKeyDir":private.path().join("keys"),"extraCaCertPaths":[extra]}},
        "filesystem":{"denyRead":[],"allowWrite":[],"denyWrite":[]},
        "credentials":{"source":{"fd":4},"entries":[{"id":"token","mode":"inject","sendAs":{"header":"Authorization","template":"Bearer {{value}}"}},
            {"id":"second","mode":"inject","sendAs":{"header":"X-Second"}}],
            "hosts":{"127.0.0.1":{"entries":["token","second"]}}}});
    let source = parse_frame(
        include_bytes!("../../../testdata/secret-source/frame-v1.bin"),
        &config,
    )
    .unwrap();
    let proxy = Proxy::start_with(config.clone(), Some(source)).unwrap();
    assert!(proxy.state.accepts_tls_update(&config));
    for pointer in ["source", "entries", "hosts"] {
        let mut changed = config.clone();
        changed["credentials"]
            .as_object_mut()
            .unwrap()
            .remove(pointer);
        assert!(!proxy.state.accepts_tls_update(&changed));
    }
    let command = proxy.state.register_command("echo fixture-token", None);
    assert!(
        !String::from_utf8(STANDARD.decode(command).unwrap())
            .unwrap()
            .contains("fixture-token")
    );
    proxy.state.record("deny fixture-token".into());
    assert!(
        proxy
            .state
            .violations()
            .iter()
            .all(|v| !v.contains("fixture-token"))
    );
    let auth = STANDARD.encode(format!("srt:{}", proxy.token));
    let mut plain = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
    write!(plain, "GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Authorization: Basic {auth}\r\n\r\n").unwrap();
    assert!(
        String::from_utf8(head(&mut plain))
            .unwrap()
            .contains("credential_requires_tls")
    );
    let mut roots = rustls::RootCertStore::empty();
    roots.add(proxy.ca().unwrap().cert_der.clone()).unwrap();
    let client = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let mut joined = Vec::new();
    for &(path, range, _, blocked) in CASES {
        let mut socket = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        write!(socket, "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Authorization: Basic {auth}\r\n\r\n").unwrap();
        assert!(head(&mut socket).starts_with(b"HTTP/1.1 200 "));
        let mut tls = rustls::StreamOwned::new(
            rustls::ClientConnection::new(Arc::clone(&client), "127.0.0.1".try_into().unwrap())
                .unwrap(),
            socket,
        );
        write!(tls, "GET {path} HTTP/1.1\r\nHost: ignored.example.com\r\nAuthorization: client-secret\r\nAccept-Encoding: gzip\r\nIf-Range: \"version\"\r\nX-Other: retained\r\n").unwrap();
        if !range.is_empty() {
            write!(tls, "rAnGe: {range}\r\n").unwrap();
        }
        tls.write_all(b"Connection: close\r\n\r\n").unwrap();
        tls.flush().unwrap();
        let response = String::from_utf8(head(&mut tls)).unwrap();
        if blocked {
            assert!(
                response.starts_with("HTTP/1.1 502 ")
                    && response.contains("X-Proxy-Error: response_guard_blocked")
            );
            let mut body = [0; 22];
            tls.read_exact(&mut body).unwrap();
            assert_eq!(&body, b"response_guard_blocked");
            joined.extend_from_slice(&body);
        } else {
            assert!(response.starts_with("HTTP/1.1 200 "));
            let mut body = [0; 2];
            tls.read_exact(&mut body).unwrap();
            assert_eq!(&body, b"ok");
        }
        assert!(!response.contains("fixture-token"));
    }
    worker.join().unwrap();
    assert!(
        !joined
            .windows(b"fixture-token".len())
            .any(|w| w == b"fixture-token")
    );
    assert_eq!(
        proxy
            .state
            .violations()
            .iter()
            .filter(|s| s.contains("deny response-guard"))
            .count(),
        CASES.iter().filter(|case| case.3).count()
    );
}
