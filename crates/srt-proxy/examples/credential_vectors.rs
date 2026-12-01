use serde_json::json;
use srt_proxy::{
    credential::extract_and_substitute,
    sigv4::{canonical_query, canonical_uri, uri_encode},
};
fn main() {
    let extraction = [
        (
            "key=abc key=abcdef duplicate=abcdef duplicate=abc",
            "key=(\\w+)",
            true,
        ),
        ("key=abc duplicate=abc", "key=(\\w+)", false),
        ("key=abc duplicate=abc", "key=(\\w+)", true),
        ("key=长字符串 duplicate=长字符串", "key=(\\S+)", true),
        ("key=abc key=abc", "key=(\\w+)", true),
    ]
    .iter()
    .map(|(text, pattern, duplicates)| {
        extract_and_substitute(text, pattern, *duplicates, |_, i| format!("fake_{i}")).unwrap()
    })
    .collect::<Vec<_>>();
    println!(
        "{}",
        json!({"extract":extraction,"encode":uri_encode("!'()* +/"),"query":canonical_query("z=+&a=%20&a=!&bad=%ZZ"),"uri":canonical_uri("/a//b/../%2f/","iam"),"s3":canonical_uri("/a//b/../%2f/","s3")})
    );
}
