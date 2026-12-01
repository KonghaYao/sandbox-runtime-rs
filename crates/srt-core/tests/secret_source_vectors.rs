use serde_json::{Value, json};
use srt_core::config::validate;

fn config() -> Value {
    json!({
        "network": {"allowedDomains": ["api.example.com"], "deniedDomains": [],
            "tlsTerminate": {"caKeyDir": "/run/srt-ca"}},
        "filesystem": {"denyRead": [], "allowWrite": [], "denyWrite": []},
        "credentials": {
            "source": {"fd": 4, "timeoutMs": 5000},
            "entries": [{"id": "broker-token", "mode": "mask", "envVar": "UPSTREAM_TOKEN",
                "sendAs": {"header": "Authorization", "template": "Bearer {{value}}"}}],
            "hosts": {"api.example.com": {"entries": ["broker-token"]}}
        }
    })
}

#[test]
fn source_hosts_reject_noncanonical_ip_spellings() {
    for host in ["127.1", "0x7f.0.0.1", "::ffff:127.0.0.1", "2001:0db8::1"] {
        let mut c = config();
        c["network"]["allowedDomains"] = json!([host]);
        c["credentials"]["hosts"] = json!({host: {"entries": ["broker-token"]}});
        assert!(validate(&c).is_err(), "accepted noncanonical host");
    }
}

#[test]
fn valid_source_and_static_coexistence() {
    let mut c = config();
    assert!(validate(&c).is_ok());
    c["credentials"]["envVars"] = json!([{"name": "STATIC_TOKEN", "mode": "mask"}]);
    c["credentials"]["files"] = json!([{"path": "/private/token", "mode": "deny"}]);
    assert!(validate(&c).is_ok());
    c["credentials"]["hosts"]["api.example.com"]["responseGuard"] = json!("stream");
    c["credentials"]["entries"][0]["mode"] = json!("inject");
    c["credentials"]["entries"][0]
        .as_object_mut()
        .unwrap()
        .remove("envVar");
    assert!(validate(&c).is_ok());
    c["network"]["tlsTerminate"] =
        json!({"caCertPath": "/private/ca/ca.crt", "caKeyPath": "/private/ca/ca.key"});
    assert!(validate(&c).is_ok());
}

#[test]
fn rejected_source_combinations() {
    let cases = [
        ("/credentials/source/fd", json!(2)),
        ("/credentials/source/fd", json!(3.5)),
        ("/credentials/source/timeoutMs", json!(0)),
        ("/credentials/source/timeoutMs", json!(1.5)),
        ("/credentials/source", json!({"fd": 4, "extra": true})),
        ("/credentials/entries", json!([])),
        ("/credentials/entries/0/id", json!("1invalid")),
        ("/credentials/entries/0/mode", json!("deny")),
        ("/credentials/entries/0/mode", json!("inject")),
        (
            "/credentials/entries/0/sendAs",
            json!({"header": "Authorization", "extra": true}),
        ),
        (
            "/credentials/entries/0/sendAs/template",
            json!("{{value}}{{value}}"),
        ),
        (
            "/credentials/entries/0/sendAs/template",
            json!("{{other}} {{value}}"),
        ),
        (
            "/credentials/entries/0/sendAs/template",
            json!("\r{{value}}"),
        ),
        ("/credentials/hosts", json!({})),
        (
            "/credentials/hosts",
            json!({"API.example.com": {"entries": ["broker-token"]}}),
        ),
        (
            "/credentials/hosts",
            json!({"*.example.com": {"entries": ["broker-token"]}}),
        ),
        (
            "/credentials/hosts",
            json!({"api.example.com:443": {"entries": ["broker-token"]}}),
        ),
        (
            "/credentials/hosts",
            json!({"other.example.com": {"entries": ["broker-token"]}}),
        ),
        ("/credentials/hosts/api.example.com/entries", json!([])),
        (
            "/credentials/hosts/api.example.com/entries",
            json!(["unknown"]),
        ),
        (
            "/credentials/hosts/api.example.com/entries",
            json!(["broker-token", "broker-token"]),
        ),
        (
            "/credentials/hosts/api.example.com/responseGuard",
            json!("ignore"),
        ),
        (
            "/network/tlsTerminate/excludeDomains",
            json!(["api.example.com"]),
        ),
        ("/network/tlsTerminate/caKeyDir", json!("/tmp/ca")),
        ("/network/tlsTerminate/caKeyDir", json!("/var/tmp/ca")),
        ("/network/tlsTerminate/caKeyDir", json!("/dev/shm/ca")),
        ("/network/tlsTerminate/caKeyDir", json!("/")),
        ("/network/tlsTerminate/caKeyDir", json!("relative")),
        ("/network/tlsTerminate/caKeyDir", json!("/run/../tmp/ca")),
        ("/network/tlsTerminate", json!({})),
        (
            "/network/tlsTerminate",
            json!({"caKeyDir": "/run/srt-ca", "caKeyPath": "/run/key"}),
        ),
        ("/network/httpProxyPort", json!(8080)),
        ("/network/socksProxyPort", json!(1080)),
        ("/network/refuseOpaqueTunnels", json!(false)),
        ("/filesystem/disabled", json!(true)),
        ("/credentials/sigv4", json!({})),
        (
            "/credentials/envVars",
            json!([{"name": "UPSTREAM_TOKEN", "mode": "mask"}]),
        ),
        (
            "/credentials/envVars",
            json!([
            {"name": "AWS_ACCESS_KEY_ID", "mode": "mask"},
            {"name": "AWS_SECRET_ACCESS_KEY", "mode": "mask"}]),
        ),
    ];
    for (pointer, value) in cases {
        let mut c = config();
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        c.pointer_mut(parent).unwrap()[key] = value;
        assert!(validate(&c).is_err(), "accepted {pointer}");
    }
}

#[test]
fn strict_entries_and_headers() {
    for key in [
        "extract",
        "onExtractNoMatch",
        "decode",
        "maskClaims",
        "maskDuplicates",
    ] {
        let mut c = config();
        c["credentials"]["entries"][0][key] = json!(true);
        assert!(validate(&c).is_err(), "accepted {key}");
    }
    for header in [
        "Host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "Proxy-Authorization",
        "te",
        "trailer",
        "upgrade",
        "expect",
        "bad header",
        "bad:header",
    ] {
        let mut c = config();
        c["credentials"]["entries"][0]["sendAs"]["header"] = json!(header);
        assert!(validate(&c).is_err(), "accepted {header}");
    }
    let mut c = config();
    let duplicate = c["credentials"]["entries"][0].clone();
    c["credentials"]["entries"]
        .as_array_mut()
        .unwrap()
        .push(duplicate);
    assert!(validate(&c).is_err());
}

#[test]
fn required_keys_and_plaintext_cannot_bypass_tls() {
    for key in ["source", "entries", "hosts"] {
        let mut c = config();
        c["credentials"].as_object_mut().unwrap().remove(key);
        assert!(validate(&c).is_err(), "accepted missing {key}");
    }
    for key in ["envVar", "sendAs", "id", "mode"] {
        let mut c = config();
        c["credentials"]["entries"][0]
            .as_object_mut()
            .unwrap()
            .remove(key);
        assert!(validate(&c).is_err(), "accepted missing {key}");
    }
    let mut c = config();
    c["network"].as_object_mut().unwrap().remove("tlsTerminate");
    c["credentials"]["allowPlaintextInject"] = json!(true);
    assert!(validate(&c).is_err());
}
