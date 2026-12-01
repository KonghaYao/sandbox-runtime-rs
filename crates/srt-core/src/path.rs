use crate::glob::contains_glob_for_platform;
use std::{
    io,
    path::{Path, PathBuf},
};

pub fn is_at_or_under(p: &str, dir: &str) -> bool {
    p == dir
        || p.starts_with(&if dir == "/" {
            "/".into()
        } else {
            format!("{dir}/")
        })
}
pub fn proper_ancestors(p: &str) -> Vec<String> {
    let mut out = vec![];
    let mut rest = p;
    while let Some((parent, _)) = rest.rsplit_once('/') {
        if parent.is_empty() {
            break;
        }
        out.push(parent.into());
        rest = parent;
    }
    if p != "/" {
        out.push("/".into());
    }
    out
}
pub fn remove_trailing_glob(s: &str) -> &str {
    let s = s.strip_suffix("/**").unwrap_or(s);
    if s.is_empty() { "/" } else { s }
}
pub fn expand_tilde(s: &str, home: &str) -> String {
    if s == "~" {
        home.into()
    } else if s.starts_with("~/") {
        format!("{home}{}", &s[1..])
    } else {
        s.into()
    }
}
pub fn collapse_interior(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(c);
        if c == '/' {
            while chars.peek() == Some(&'/') {
                chars.next();
            }
        }
    }
    let parts = out.split('/').collect::<Vec<_>>();
    parts
        .iter()
        .enumerate()
        .filter(|(i, p)| !(**p == "." && *i > 0 && *i + 1 < parts.len()))
        .map(|(_, p)| *p)
        .collect::<Vec<_>>()
        .join("/")
}
pub fn lexical_absolute(p: &str, cwd: &Path) -> PathBuf {
    let joined = if p.starts_with('/') {
        PathBuf::from(p)
    } else {
        cwd.join(p)
    };
    let mut out = PathBuf::from("/");
    for part in joined.to_string_lossy().split('/') {
        match part {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            p => out.push(p),
        }
    }
    out
}
// Node path.posix.normalize：保留相对路径性质与末尾斜杠。
pub fn node_normalize(p: &str) -> String {
    let absolute = p.starts_with('/');
    let mut parts = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|p| *p != "..") => {
                parts.pop();
            }
            ".." if !absolute => parts.push(part),
            ".." => {}
            _ => parts.push(part),
        }
    }
    let mut out = format!("{}{}", if absolute { "/" } else { "" }, parts.join("/"));
    if out.is_empty() {
        out.push('.');
    }
    if p.ends_with('/') && out != "/" {
        out.push('/');
    }
    out
}
pub fn outside_boundary(original: &str, resolved: &str) -> bool {
    let a = node_normalize(original);
    let b = node_normalize(resolved);
    if a == b {
        return false;
    }
    let canonical = if a.starts_with("/tmp/") || a.starts_with("/var/") {
        format!("/private{a}")
    } else {
        a.clone()
    };
    if b == canonical {
        return false;
    }
    if b == "/" || b.split('/').filter(|s| !s.is_empty()).count() <= 1 {
        return true;
    }
    if a.starts_with(&format!("{b}/")) || canonical.starts_with(&format!("{b}/")) {
        return true;
    }
    !(b.starts_with(&format!("{a}/")) || b.starts_with(&format!("{canonical}/")))
}
pub fn real_path_of(p: &str) -> io::Result<String> {
    crate::util::real_path::real_path_of(p)
}
pub fn normalize(p: &str, literal: bool, home: &str, cwd: &Path) -> String {
    let glob = |s: &str| !literal && contains_glob_for_platform(s);
    let p = if p.ends_with('/') && !glob(p) {
        let stripped = p.trim_end_matches('/');
        if stripped.is_empty() { "/" } else { stripped }
    } else {
        p
    };
    let expanded = expand_tilde(p, home);
    let mut out = if expanded == p && !p.starts_with('/') {
        lexical_absolute(p, cwd).to_string_lossy().into_owned()
    } else {
        expanded
    };
    out = collapse_interior(&out);
    if glob(&out) {
        if let Some(at) = out.find(['*', '?', '[', ']']) {
            let prefix = &out[..at];
            let base = if prefix.ends_with('/') {
                prefix.trim_end_matches('/')
            } else {
                prefix.rsplit_once('/').map_or("", |(p, _)| p)
            };
            if !base.is_empty() {
                if let Ok(real) = real_path_of(base) {
                    if !outside_boundary(base, &real) {
                        return format!("{real}{}", &out[base.len()..]);
                    }
                }
            }
        }
        return out;
    }
    if !out.is_empty() {
        out = out
            .strip_suffix("/.")
            .unwrap_or(&out)
            .trim_end_matches('/')
            .to_owned();
        if out.is_empty() {
            out = "/".into();
        }
    }
    if let Ok(real) = real_path_of(&out) {
        if !outside_boundary(&out, &real) {
            out = real;
        }
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boundary_vectors() {
        for (a, b, no) in [
            ("/tmp/x", "/private/tmp/x", false),
            ("/tmp/x", "/", true),
            ("/a/b", "/a", true),
            ("/a/b", "/else/where", true),
            ("/a/b", "/a/b/c", false),
        ] {
            assert_eq!(outside_boundary(a, b), no);
        }
        assert!(!is_at_or_under("/xy", "/x"));
        assert!(is_at_or_under("/x", "/"));
    }
    #[test]
    fn normalization_vectors() {
        assert_eq!(
            normalize("~/missing//./x/", false, "/nonexistent", Path::new("/cwd")),
            "/nonexistent/missing/x"
        );
        assert_eq!(
            normalize("build/*/", false, "/home", Path::new("/cwd")),
            "/cwd/build/*"
        );
        assert_eq!(
            normalize("/nonexistent/*/", false, "/home", Path::new("/cwd")),
            "/nonexistent/*/"
        );
        assert_eq!(
            normalize("/nonexistent/a/../b", false, "/home", Path::new("/cwd")),
            "/nonexistent/a/../b"
        );
        assert_eq!(normalize("~", true, "", Path::new("/cwd")), "");
    }
}
