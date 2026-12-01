use super::validate;
use serde_json::Value;
use std::{fs, io, path::Path};

#[derive(Debug, PartialEq)]
pub enum LoadResult {
    Ok(Value),
    Missing,
    Empty,
    Unreadable(String),
    Invalid(String),
}

pub fn errno_name(error: &io::Error) -> &'static str {
    match error.raw_os_error() {
        Some(libc::ENOENT) => "ENOENT",
        Some(libc::EACCES) => "EACCES",
        Some(libc::EPERM) => "EPERM",
        Some(libc::EISDIR) => "EISDIR",
        Some(libc::ENOTDIR) => "ENOTDIR",
        Some(libc::ELOOP) => "ELOOP",
        Some(libc::ENAMETOOLONG) => "ENAMETOOLONG",
        Some(libc::EIO) => "EIO",
        Some(libc::EMFILE) => "EMFILE",
        Some(libc::ENFILE) => "ENFILE",
        Some(libc::EINVAL) => "EINVAL",
        Some(libc::EBADF) => "EBADF",
        Some(libc::ENOMEM) => "ENOMEM",
        Some(libc::EINTR) => "EINTR",
        Some(libc::EILSEQ) => "EILSEQ",
        Some(libc::ENOSPC) => "ENOSPC",
        Some(libc::EAGAIN) => "EAGAIN",
        Some(libc::ENXIO) => "ENXIO",
        _ => "UNKNOWN",
    }
}
pub fn load_from_string(content: &str) -> Option<Value> {
    if content.trim().is_empty() {
        return None;
    }
    validate(&serde_json::from_str::<Value>(content).ok()?).ok()
}
pub fn load(path: impl AsRef<Path>) -> LoadResult {
    load_guarded(path, |_| None)
}

pub fn load_guarded(
    path: impl AsRef<Path>,
    guard: impl FnOnce(&Value) -> Option<String>,
) -> LoadResult {
    let path = path.as_ref();
    let name = path.to_string_lossy();
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return LoadResult::Missing,
        Err(e) => {
            return LoadResult::Unreadable(format!(
                "{name} could not be read ({}).",
                errno_name(&e)
            ));
        }
    };
    // Node 的 UTF-8 文件读取把非法序列替换为 U+FFFD。
    let content = String::from_utf8_lossy(&bytes);
    if content.trim().is_empty() {
        return LoadResult::Empty;
    }
    let input = match serde_json::from_str(&content) {
        Ok(v) => v,
        Err(e) => return LoadResult::Invalid(format!("{name} is not valid JSON: {e}")),
    };
    if let Some(reason) = guard(&input) {
        return LoadResult::Invalid(reason);
    }
    match validate(&input) {
        Ok(v) => LoadResult::Ok(v),
        Err(issues) => LoadResult::Invalid(format!(
            "{name} does not hold a valid config — {}",
            issues
                .iter()
                .map(|i| format!("{}: {}", i.display_path(), i.message))
                .collect::<Vec<_>>()
                .join("; ")
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn classifications() {
        assert_eq!(load("/nonexistent/srt/settings.json"), LoadResult::Missing);
        assert!(
            matches!(load(std::env::temp_dir()),LoadResult::Unreadable(s) if s.ends_with("(EISDIR)."))
        );
        for s in ["", " \n\t", "{ invalid }", "{}", "null"] {
            assert!(load_from_string(s).is_none());
        }
        assert!(load_from_string(r#"{"network":{"allowedDomains":[],"deniedDomains":[]},"filesystem":{"denyRead":[],"allowWrite":[],"denyWrite":[]}}"#).is_some());
    }
    #[test]
    fn json_boundaries_remain_fail_closed() {
        let cases: Vec<Value> = serde_json::from_str(include_str!(
            "../../../../testdata/ts-golden/json-boundaries.json"
        ))
        .unwrap();
        for case in cases {
            let actual = load_from_string(case["raw"].as_str().unwrap()).is_some();
            assert_eq!(
                actual,
                case["rustAccepts"].as_bool().unwrap(),
                "{}",
                case["name"]
            );
        }
    }
    #[test]
    fn errno_vectors() {
        for (n, s) in [
            (libc::EACCES, "EACCES"),
            (libc::EISDIR, "EISDIR"),
            (libc::ENOTDIR, "ENOTDIR"),
            (libc::ELOOP, "ELOOP"),
        ] {
            assert_eq!(errno_name(&io::Error::from_raw_os_error(n)), s);
        }
    }
}
