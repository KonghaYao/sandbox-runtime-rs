use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use srt_proxy::credential::Credentials;
use std::collections::BTreeMap;

fn build(entries: Value, env: &[(&str, &str)]) -> Result<Credentials, String> {
    Credentials::build(
        &json!({"network":{"allowedDomains":["localhost:443"]},"credentials":{"envVars":entries}}),
        &env.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    )
}
#[test]
fn mask_deny_missing_and_length_padding() {
    let c = build(json!([{"name":"A","mode":"mask"},{"name":"B","mode":"deny"},{"name":"MISSING","mode":"mask"}]), &[("A", &"长".repeat(40)),("B","fixture")]).unwrap();
    let fake = &c.set_env["A"];
    assert_eq!(fake.len(), 120);
    assert!(fake.starts_with("fake_value_"));
    assert_eq!(fake.as_bytes()[25], b'4');
    assert!(
        fake.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
    );
    assert_eq!(c.unset_env, ["B"]);
    assert!(!c.set_env.contains_key("MISSING"));
}
#[test]
fn structured_capture_reuses_sentinel_and_preserves_other_spans() {
    let c = build(
        json!([{"name":"A","mode":"mask","extract":"key=(\\w+)"}]),
        &[("A", "key=fixture outside=fixture key=fixture")],
    )
    .unwrap();
    let value = &c.set_env["A"];
    let parts: Vec<_> = value.split(' ').collect();
    assert_eq!(parts[0], parts[2]);
    assert_eq!(parts[1], "outside=fixture");
}
#[test]
fn extract_no_match_policies_and_optional_group() {
    for policy in ["warn", "deny", "error"] {
        let result = build(
            json!([{"name":"A","mode":"mask","extract":"key=(\\w+)","onExtractNoMatch":policy}]),
            &[("A", "not-matching")],
        );
        if policy == "error" {
            assert!(result.is_err());
        } else {
            let c = result.unwrap();
            assert!(c.set_env.is_empty());
            assert_eq!(c.unset_env.contains(&"A".to_owned()), policy == "deny");
        }
    }
    let err = build(
        json!([{"name":"A","mode":"mask","extract":"key=(\\w+)?"}]),
        &[("A", "😀key=")],
    )
    .err()
    .unwrap();
    assert_eq!(
        err,
        "extract pattern /key=(\\w+)?/ matched at offset 2 but capture group 1 is undefined — group 1 must capture the credential value on every match."
    );
}
#[test]
fn jwt_claims_keep_header_and_non_secret_claims_but_not_signature() {
    let token = format!(
        "{}.{}.signature",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","kid":"test"}"#),
        URL_SAFE_NO_PAD.encode(r#"{"secret":"fixture","public":"visible","n":1}"#)
    );
    let c = build(
        json!([{"name":"JWT","mode":"mask","decode":"jwt","maskClaims":["secret","n","absent"]}]),
        &[("JWT", &token)],
    )
    .unwrap();
    let parts: Vec<_> = c.set_env["JWT"].split('.').collect();
    assert_eq!(parts[0], token.split('.').next().unwrap());
    assert_eq!(parts[2], "c3J0LWZha2U");
    let payload: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    assert!(
        payload["secret"]
            .as_str()
            .unwrap()
            .starts_with("fake_value_")
    );
    assert_eq!(payload["public"], "visible");
    assert_eq!(payload["n"], 1);
    let c = build(
        json!([{"name":"JWT","mode":"mask","decode":"jwt"}]),
        &[("JWT", "not-a-jwt")],
    )
    .unwrap();
    assert!(c.set_env.is_empty());
}
#[test]
fn file_mask_denial_and_no_match_semantics() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let path = dir.path().join("token");
    std::fs::write(&path, "fixture").unwrap();
    for policy in ["warn", "deny", "error"] {
        let result = Credentials::build(
            &json!({"credentials":{"files":[{"path":path,"mode":"mask","extract":"key=(\\w+)","onExtractNoMatch":policy}]}}),
            &BTreeMap::new(),
        );
        if policy == "error" {
            assert!(result.is_err());
        } else {
            assert_eq!(!result.unwrap().deny_files.is_empty(), policy == "deny");
        }
    }
    let c = Credentials::build(
        &json!({"credentials":{"files":[{"path":path,"mode":"mask"}]}}),
        &BTreeMap::new(),
    )
    .unwrap();
    assert_eq!(
        c.deny_files,
        [path.canonicalize().unwrap().to_string_lossy()]
    );
}
