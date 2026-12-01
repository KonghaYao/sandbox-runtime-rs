use serde_json::json;
use srt_proxy::mitm::MitmCa;
use std::{fs, os::unix::fs::PermissionsExt, process::Command, sync::Arc};

#[test]
fn private_key_directory_permissions_and_cleanup() {
    let root = tempfile::Builder::new()
        .prefix("srt-private-ca-test-")
        .tempdir_in(std::env::current_dir().unwrap())
        .unwrap();
    let key_dir = root.path().join("private/keys");
    let config =
        json!({"network":{"tlsTerminate":{"caKeyDir":key_dir}},"filesystem":{"allowWrite":[]}});
    let ca = MitmCa::create_checked(&config).unwrap();
    assert_eq!(ca.key_dir(), Some(key_dir.as_path()));
    assert_eq!(
        fs::metadata(&key_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(ca.key_path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&ca.key_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        !ca.key_path
            .starts_with(ca.trust_bundle_path.parent().unwrap())
    );
    let run = ca.key_path.parent().unwrap().to_owned();
    drop(ca);
    assert!(!run.exists());
    assert!(key_dir.exists());
    fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(MitmCa::create_checked(&config).is_err());
    fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let link = root.path().join("link");
    std::os::unix::fs::symlink(&key_dir, &link).unwrap();
    assert!(
        MitmCa::create_checked(&json!({"network":{"tlsTerminate":{"caKeyDir":link}}})).is_err()
    );
    for dir in ["/tmp/ca", "/var/tmp/ca", "/dev/shm/ca", "/", "relative"] {
        assert!(
            MitmCa::create_checked(&json!({"network":{"tlsTerminate":{"caKeyDir":dir}}})).is_err()
        );
    }
    let mut disabled = config.clone();
    disabled["filesystem"]["disabled"] = json!(true);
    assert!(MitmCa::create_checked(&disabled).is_err());
    let mut writable = config;
    writable["filesystem"]["allowWrite"] = json!([root.path()]);
    assert!(MitmCa::create_checked(&writable).is_err());
}

#[test]
fn ca_properties_bundle_crl_cache_and_cleanup() {
    let ca = MitmCa::create(&json!({})).unwrap();
    let dir = ca.trust_bundle_path.parent().unwrap().to_owned();
    assert_eq!(
        fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let temporary_root = std::env::var_os("TMPDIR").unwrap_or_else(|| "/tmp".into());
    assert_eq!(
        fs::canonicalize(dir.parent().unwrap()).unwrap(),
        fs::canonicalize(temporary_root).unwrap()
    );
    assert!(
        dir.file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("srt-ca-")
    );
    assert!(ca.upstream.alpn_protocols.is_empty());
    assert_eq!(
        fs::metadata(&ca.key_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&ca.trust_bundle_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    let bundle = fs::read_to_string(&ca.trust_bundle_path).unwrap();
    assert!(bundle.matches("BEGIN CERTIFICATE").count() > 100);
    assert!(!bundle.contains("PRIVATE KEY"));
    let roots = rustls_pemfile::certs(&mut std::io::Cursor::new(bundle.as_bytes()))
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let unique = roots.iter().collect::<std::collections::HashSet<_>>();
    assert_eq!(roots.len(), unique.len());
    assert_eq!(ca.thumbprint.len(), 40);
    assert!(
        ca.thumbprint
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
    );
    let text = Command::new("openssl")
        .args([
            "x509",
            "-in",
            ca.cert_path.to_str().unwrap(),
            "-noout",
            "-text",
        ])
        .output()
        .unwrap();
    assert!(text.status.success());
    let text = String::from_utf8(text.stdout).unwrap();
    for expected in [
        "sandbox-runtime ephemeral CA",
        "Public-Key: (2048 bit)",
        "CA:TRUE",
        "X509v3 Basic Constraints: critical",
        "X509v3 Key Usage: critical",
        "Certificate Sign",
        "CRL Sign",
        "Digital Signature",
        "Subject Key Identifier",
    ] {
        assert!(text.contains(expected), "{expected}");
    }
    let crl_path = dir.join("test.crl");
    fs::write(&crl_path, &ca.crl_der).unwrap();
    let crl = Command::new("openssl")
        .args([
            "crl",
            "-inform",
            "DER",
            "-in",
            crl_path.to_str().unwrap(),
            "-noout",
            "-verify",
            "-CAfile",
            ca.cert_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        crl.status.success(),
        "{}",
        String::from_utf8_lossy(&crl.stderr)
    );
    check_crl(&ca);
    let a = ca.server_config("localhost").unwrap();
    assert!(Arc::ptr_eq(&a, &ca.server_config("localhost").unwrap()));
    assert!(!Arc::ptr_eq(&a, &ca.server_config("127.0.0.1").unwrap()));
    assert_eq!(a.alpn_protocols, [b"http/1.1"]);
    let combined = dir.join("combined.pem");
    fs::write(
        &combined,
        format!(
            "{}{}",
            fs::read_to_string(&ca.cert_path).unwrap(),
            fs::read_to_string(&ca.key_path).unwrap()
        ),
    )
    .unwrap();
    let loaded = MitmCa::create(&json!({"caCertPath":ca.cert_path,"caKeyPath":ca.key_path,"extraCaCertPaths":[combined,"/tmp/srt-no-such-ca-file"]})).unwrap();
    assert!(
        !fs::read_to_string(&loaded.trust_bundle_path)
            .unwrap()
            .contains("PRIVATE KEY")
    );
    assert_eq!(loaded.thumbprint, ca.thumbprint);
    check_crl(&loaded);
    assert!(!Arc::ptr_eq(
        &a,
        &loaded.server_config("localhost").unwrap()
    ));
    let loaded_dir = loaded.trust_bundle_path.parent().unwrap().to_owned();
    drop(loaded);
    assert!(!loaded_dir.exists());
    assert!(ca.cert_path.exists());
    drop(ca);
    assert!(!dir.exists());
}

fn check_crl(ca: &MitmCa) {
    use x509_parser::extensions::ParsedExtension;
    let (_, cert) = x509_parser::parse_x509_certificate(&ca.cert_der).unwrap();
    let ski = cert
        .extensions()
        .iter()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(id) => Some(id.0),
            _ => None,
        })
        .unwrap();
    let (_, crl) = x509_parser::parse_x509_crl(&ca.crl_der).unwrap();
    let aki = crl
        .extensions()
        .iter()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::AuthorityKeyIdentifier(id) => {
                id.key_identifier.as_ref().map(|id| id.0)
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(aki, ski);
    let dir = ca.trust_bundle_path.parent().unwrap();
    let crl_path = dir.join("verify.crl");
    let leaf_path = dir.join("leaf.pem");
    // LibreSSL's `openssl verify -CRLfile` (macOS system openssl) only reads
    // PEM CRLs, while OpenSSL also accepts DER. Write PEM so both work.
    {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let encoded = STANDARD.encode(&ca.crl_der);
        let mut pem = String::from("-----BEGIN X509 CRL-----\n");
        for chunk in encoded.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END X509 CRL-----\n");
        fs::write(&crl_path, pem).unwrap();
    }
    let issuer = rcgen::CertificateParams::from_ca_cert_der(&ca.cert_der).unwrap();
    let key = rcgen::KeyPair::from_pem(&fs::read_to_string(&ca.key_path).unwrap()).unwrap();
    let issuer = issuer.self_signed(&key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .signed_by(&leaf_key, &issuer, &key)
        .unwrap();
    fs::write(&leaf_path, leaf.pem()).unwrap();
    let result = Command::new("openssl")
        .args(["verify", "-crl_check", "-CRLfile"])
        .arg(&crl_path)
        .arg("-CAfile")
        .arg(&ca.cert_path)
        .arg(&leaf_path)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains(": OK"));
}

#[test]
fn invalid_ca_pairs_fail_closed() {
    assert!(MitmCa::create(&json!({"caCertPath":"/tmp/no-ca"})).is_err());
    assert!(MitmCa::create(&json!({"caCertPath":"/tmp/no-ca","caKeyPath":"/tmp/no-key"})).is_err());
    let ca = MitmCa::create(&json!({})).unwrap();
    let other = MitmCa::create(&json!({})).unwrap();
    assert!(
        MitmCa::create(&json!({"caCertPath":ca.cert_path,"caKeyPath":other.key_path})).is_err()
    );
    let path = other.trust_bundle_path.parent().unwrap().join("ec.key");
    let ec = rcgen::KeyPair::generate().unwrap();
    fs::write(&path, ec.serialize_pem()).unwrap();
    assert!(MitmCa::create(&json!({"caCertPath":ca.cert_path,"caKeyPath":path})).is_err());
}
