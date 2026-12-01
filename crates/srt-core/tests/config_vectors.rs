use serde_json::Value;
use srt_core::config::validate;

#[test]
fn invalid_extract_patterns_remain_rejected() {
    for pattern in ["*", "+", "(", "[", "\\", "{2,1}"] {
        let input = serde_json::json!({
            "network": {"allowedDomains": [], "deniedDomains": []},
            "filesystem": {"denyRead": [], "allowWrite": [], "denyWrite": []},
            "credentials": {"files": [{"path": "/x", "mode": "deny", "extract": pattern}]}
        });
        let issues = validate(&input).unwrap_err();
        assert!(
            issues.iter().any(|issue| issue.message.starts_with(
                "extract is not a valid regular expression: Invalid regular expression:"
            )),
            "{pattern}"
        );
    }
}

#[test]
fn config_vectors() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../../../testdata/ts-golden/config.json")).unwrap();
    let mut count = 0;
    let mut failures = Vec::new();
    for case in &cases {
        let result = validate(&case["input"]);
        let actual = match &result {
            Ok(_) => serde_json::json!([]),
            Err(i) => serde_json::to_value(i).unwrap(),
        };
        count += case["issues"].as_array().unwrap().len();
        if actual != case["issues"] {
            failures.push(format!(
                "{}\nTS: {}\nRS: {}",
                case["name"], case["issues"], actual
            ));
        } else if let Ok(output) = result {
            if output != case["output"] {
                failures.push(format!(
                    "{} output\nTS: {}\nRS: {}",
                    case["name"], case["output"], output
                ));
            }
        }
    }
    eprintln!(
        "config: {} cases, {count} issues, {} failures",
        cases.len(),
        failures.len()
    );
    assert!(count >= 300);
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures
            .iter()
            .take(20)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}
