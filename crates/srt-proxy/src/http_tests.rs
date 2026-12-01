use super::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use tokio::net::TcpListener;

#[tokio::test]
async fn guarded_responses_are_bounded_identity_only_and_scan_decoded_chunks() {
    let cases: &[(&[u8], bool)] = &[
        (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nfixture-token", false),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nfixture\r\n6\r\n-token\r\n0\r\n\r\n", false),
        (b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n", false),
        (b"HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n", false),
        (b"HTTP/1.1 200 OK\r\nTrailer: x-end\r\nContent-Length: 0\r\n\r\n", false),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 16777217\r\n\r\n", false),
        (b"HTTP/1.1 101 Switching Protocols\r\n\r\n", false),
        (b"HTTP/1.1 206 Partial Content\r\nContent-Length: 7\r\n\r\nfixture", false),
        (b"HTTP/1.1 200 OK\r\ncOnTeNt-RaNgE: bytes 0-6/13\r\nContent-Length: 7\r\n\r\nfixture", false),
        (b"HTTP/1.1 204 No Content\r\nContent-Range: bytes */13\r\n\r\n", false),
        (b"HTTP/1.1 304 Not Modified\r\nContent-Range: bytes */13\r\n\r\n", false),
        (b"HTTP/1.1 103 Early Hints\r\nContent-Range: bytes */13\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", false),
        (b"HTTP/1.1 200 OK\r\nX-Echo: fixture-token\r\nContent-Length: 0\r\n\r\n", false),
        (b"HTTP/1.1 200 OK\r\n\r\nok", true),
        (b"HTTP/1.1 204 No Content\r\n\r\n", true),
        (b"HTTP/1.1 304 Not Modified\r\n\r\n", true),
    ];
    for (bytes, accepted) in cases {
        let mut read = BufReader::new(*bytes);
        let result =
            forward_response_guarded(&mut read, "GET", false, &[], &[b"fixture-token"]).await;
        assert_eq!(result.is_ok(), *accepted);
    }
    let mut read = BufReader::new(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n".as_slice());
    assert!(
        forward_response_guarded(&mut read, "HEAD", false, &[], &[b"fixture-token"])
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn replay_releases_storage_and_budget_before_next_request() {
    let budget = crate::budget::Budget::default();
    let _held = budget.reserve(crate::budget::MAX_BUFFERED - 3).unwrap();
    let mut replay = Replay {
        raw: Some(io::Cursor::new(b"abc".to_vec())),
        budget: Some(budget.reserve(3).unwrap()),
        next: Box::new(BufReader::new(tokio::io::empty())),
    };
    assert!(budget.reserve(1).is_err());
    let mut bytes = [0; 3];
    replay.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"abc");
    assert!(replay.raw.is_none());
    assert!(budget.reserve(3).is_ok());
}

#[tokio::test]
async fn inspection_budget_exhaustion_returns_503_without_body_read() {
    let (proxy, mut peer) = tokio::io::duplex(8192);
    let (r, w) = tokio::io::split(proxy);
    let (decider, _) = crate::decider::Decider::start(r, w);
    let n = peer.read_u32().await.unwrap();
    let mut hello = vec![0; n as usize];
    peer.read_exact(&mut hello).await.unwrap();
    let hello = br#"{"t":"hello","proto":1,"allowedDomains":[],"deniedDomains":[]}"#;
    peer.write_u32(hello.len() as u32).await.unwrap();
    peer.write_all(hello).await.unwrap();
    let held = decider
        .budget
        .reserve(crate::budget::MAX_BUFFERED - 8192)
        .unwrap();
    let verdicts = tokio::spawn(async move {
        for _ in 0..32 {
            let n = peer.read_u32().await.unwrap();
            let mut frame = vec![0; n as usize];
            peer.read_exact(&mut frame).await.unwrap();
            let req: Value = serde_json::from_slice(&frame).unwrap();
            let verdict = serde_json::to_vec(
                &json!({"t":"verdict","id":req["id"],"action":"need_body","max":32768}),
            )
            .unwrap();
            peer.write_u32(verdict.len() as u32).await.unwrap();
            peer.write_all(&verdict).await.unwrap();
        }
        peer
    });
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..32 {
        let decider = Arc::clone(&decider);
        tasks.spawn(async move {
            let mut read: Box<dyn AsyncBufRead + Unpin + Send> =
                Box::new(BufReader::new(tokio::io::empty()));
            let mut write = tokio::io::sink();
            let result = decide(
                &decider,
                json!({"method":"POST"}),
                "POST",
                Body::Length(32768),
                &mut read,
                &mut write,
            )
            .await;
            match result {
                Err((503, "decider_unavailable", why)) => {
                    assert!(why.contains(crate::budget::EXHAUSTED))
                }
                _ => panic!("预算超限未在读取正文前拒绝"),
            }
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    drop((verdicts.await.unwrap(), held));
}

async fn request(
    credentials: Value,
    env: BTreeMap<String, String>,
    tls: bool,
    make_headers: impl FnOnce(&crate::credential::Credentials) -> String,
) -> (String, Arc<PolicyState>, Vec<u8>) {
    let config = json!({"network":{"allowedDomains":["127.0.0.1"]},"credentials":credentials});
    let mut state = PolicyState::new(config.clone());
    state.credentials = Arc::new(crate::credential::Credentials::build(&config, &env).unwrap());
    let headers = make_headers(&state.credentials);
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = upstream.local_addr().unwrap().port();
    let mut client_config = None;
    if tls {
        let mut ca = crate::mitm::MitmCa::create(&json!({})).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.cert_der.clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        ca.upstream = Arc::new(client.clone());
        client_config = Some(client);
        state.ca = Some(Arc::new(ca));
    }
    let state = Arc::new(state);
    let server_ca = state.ca.clone();
    let upstream_task = tokio::spawn(async move {
        let (socket, _) = upstream.accept().await.unwrap();
        let mut socket: Stream = if let Some(ca) = server_ca {
            Box::new(
                tokio_rustls::TlsAcceptor::from(ca.server_config("127.0.0.1").unwrap())
                    .accept(socket)
                    .await
                    .unwrap(),
            )
        } else {
            Box::new(socket)
        };
        let mut received = Vec::new();
        let _ = socket.read_to_end(&mut received).await;
        received
    });
    let (server, client) = UnixStream::pair().unwrap();
    let server_state = Arc::clone(&state);
    let server_task =
        tokio::spawn(async move { serve(server, server_state, "fixture-token").await });
    let key = state.register_command("probe", None);
    let auth = STANDARD.encode(format!("srt.{key}:fixture-token"));
    let mut client: Stream = Box::new(client);
    if let Some(config) = client_config {
        write_connect(&mut client, port, &auth).await;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        client = Box::new(
            connector
                .connect(
                    rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap(),
                    client,
                )
                .await
                .unwrap(),
        );
    }
    let target = if tls {
        "/probe".to_owned()
    } else {
        format!("http://127.0.0.1:{port}/probe")
    };
    client.write_all(format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Authorization: Basic {auth}\r\nConnection: close\r\n{headers}\r\n").as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let _ = client.read_to_end(&mut response).await;
    server_task.await.unwrap().unwrap();
    let received = upstream_task.await.unwrap();
    (String::from_utf8(response).unwrap(), state, received)
}

async fn write_connect(client: &mut Stream, port: u16, auth: &str) {
    client.write_all(format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Authorization: Basic {auth}\r\n\r\n").as_bytes()).await.unwrap();
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\n") {
        response.push(client.read_u8().await.unwrap());
    }
    assert_eq!(response, b"HTTP/1.1 200 Connection Established\r\n\r\n");
}

#[tokio::test]
async fn injected_newline_returns_bad_gateway_without_forwarding() {
    for tls in [false, true] {
        let (response, state, received) = request(
            json!({"allowPlaintextInject":true,"envVars":[{"name":"TOKEN","mode":"mask"}]}),
            BTreeMap::from([("TOKEN".into(), "fixture\nvalue".into())]),
            tls,
            |c| format!("x-token: {}\r\n", c.set_env["TOKEN"]),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
        assert!(response.ends_with("\r\nb\r\nBad Gateway\r\n0\r\n\r\n"));
        assert!(!response.to_lowercase().contains("x-proxy-error"));
        assert!(received.is_empty());
        assert!(state.violation_events().is_empty());
    }
}

#[tokio::test]
async fn streaming_sigv4_denial_does_not_record_or_annotate_a_violation() {
    let (response, state, received) = request(
        json!({"envVars":[{"name":"AWS_ACCESS_KEY_ID","mode":"mask"},{"name":"AWS_SECRET_ACCESS_KEY","mode":"mask"}]}),
        BTreeMap::from([("AWS_ACCESS_KEY_ID".into(), "fixture-access".into()), ("AWS_SECRET_ACCESS_KEY".into(), "fixture-secret".into())]),
        true,
        |c| format!("authorization: AWS4-HMAC-SHA256 Credential={}/20261130/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=fixture\r\nx-amz-content-sha256: STREAMING-AWS4-HMAC-SHA256-PAYLOAD\r\nx-amz-date: 20261130T000000Z\r\n",c.set_env["AWS_ACCESS_KEY_ID"]),
    ).await;
    assert!(response.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert!(response.contains("streaming"));
    assert!(response.contains("X-Proxy-Error: blocked-by-sandbox-runtime"));
    assert!(received.is_empty());
    assert!(state.violation_events().is_empty());
    assert_eq!(state.annotate("probe", "stderr"), "stderr");
}
