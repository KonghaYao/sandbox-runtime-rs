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
    let worker = std::thread::spawn(move || {
        let config = Arc::new(server);
        for echo in [false, true] {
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
            if echo {
                tls.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nfixture\r\n6\r\n-token\r\n0\r\n\r\n").unwrap();
            } else {
                tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .unwrap();
            }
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
    for echo in [false, true] {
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
        write!(tls, "GET / HTTP/1.1\r\nHost: ignored.example.com\r\nAuthorization: client-secret\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n").unwrap();
        tls.flush().unwrap();
        let response = String::from_utf8(head(&mut tls)).unwrap();
        if echo {
            assert!(
                response.starts_with("HTTP/1.1 502 ")
                    && response.contains("X-Proxy-Error: response_guard_blocked")
            );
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
        proxy
            .state
            .violations()
            .iter()
            .any(|s| s.contains("deny response-guard"))
    );
}
