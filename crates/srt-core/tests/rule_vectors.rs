use serde_json::Value;
use srt_core::{defaults, domain, env, glob, path, path_entries::PathEntry, quote};
use std::collections::BTreeMap;

#[test]
fn rule_vectors() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../../../testdata/ts-golden/rules.json")).unwrap();
    for case in &cases {
        let s = |key: &str| case[key].as_str().unwrap();
        match s("kind") {
            "address" => {
                let range = srt_core::address::parse_range(s("range")).unwrap();
                for m in case["matches"].as_array().unwrap() {
                    assert_eq!(
                        range.contains(m["host"].as_str().unwrap()),
                        m["result"].as_bool().unwrap(),
                        "{case}"
                    );
                }
            }
            "glob" => {
                assert_eq!(glob::to_regex(s("pattern")), s("regex"));
                assert_eq!(glob::deny_regex(s("pattern")), s("denyRegex"));
                for m in case["matches"].as_array().unwrap() {
                    assert_eq!(
                        glob::matches(s("pattern"), m["name"].as_str().unwrap()).unwrap(),
                        m["result"].as_bool().unwrap(),
                        "{case}"
                    );
                }
            }
            "domain" => {
                let (host, port) = domain::split_port(s("pattern"));
                assert_eq!(host, case["split"]["hostPattern"]);
                assert_eq!(port.map(u64::from), case["split"]["port"].as_u64());
                for m in case["matches"].as_array().unwrap() {
                    assert_eq!(
                        domain::matches_port(
                            m["host"].as_str().unwrap(),
                            m["port"].as_u64().unwrap() as u16,
                            s("pattern")
                        ),
                        m["result"].as_bool().unwrap(),
                        "{case}"
                    );
                }
            }
            "env" => {
                let options = env::ProxyEnv {
                    http_port: case["http"].as_u64().map(|n| n as u16),
                    socks_port: case["socks"].as_u64().map(|n| n as u16),
                    ca_cert_path: case["ca"].as_str(),
                    skip_tmpdir: case["skip"].as_bool().unwrap(),
                    platform: s("platform"),
                    ..env::ProxyEnv::default()
                };
                assert_eq!(
                    serde_json::to_value(env::generate_proxy_env(&options, &BTreeMap::new()))
                        .unwrap(),
                    case["output"]
                );
            }
            "quote" => {
                let args = case["args"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap())
                    .collect::<Vec<_>>();
                assert_eq!(quote::quote(&args), s("output"));
            }
            "boundary" => assert_eq!(
                path::outside_boundary(s("original"), s("resolved")),
                case["output"].as_bool().unwrap()
            ),
            "defaults" => {
                let entries = |key: &str| {
                    case["rules"][key]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .map(|v| PathEntry::from_json(v).unwrap())
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default()
                };
                let output = defaults::default_write_paths(
                    s("home"),
                    &entries("denyRead"),
                    &entries("allowRead"),
                    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                        .parent()
                        .unwrap()
                        .parent()
                        .unwrap(),
                );
                assert_eq!(serde_json::to_value(output).unwrap(), case["output"]);
            }
            _ => panic!("未知规则向量：{case}"),
        }
    }
    eprintln!("rules: {} cases, 0 failures", cases.len());
}
