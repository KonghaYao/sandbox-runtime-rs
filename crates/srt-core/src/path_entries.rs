use crate::{glob, path};
use serde_json::Value;
use std::{fs, path::Path};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathEntry {
    Spelled(String),
    Literal(String),
}
impl PathEntry {
    pub fn from_json(v: &Value) -> Option<Self> {
        if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
            return Some(Self::Spelled(s.into()));
        }
        let o = v.as_object()?;
        if o.len() != 2 || o.get("literal") != Some(&Value::Bool(true)) {
            return None;
        }
        Some(Self::Literal(
            o.get("path")?.as_str().filter(|s| !s.is_empty())?.into(),
        ))
    }
    pub fn path(&self) -> &str {
        match self {
            Self::Spelled(s) | Self::Literal(s) => s,
        }
    }
    pub fn literal(&self) -> bool {
        matches!(self, Self::Literal(_))
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reading {
    Name(String),
    Pattern { path: String, anchor: String },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListKind {
    Allow,
    Deny,
}
fn absence(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP | libc::ENAMETOOLONG)
    )
}
fn there(p: &str, kind: ListKind) -> bool {
    match fs::symlink_metadata(p) {
        Ok(m) => kind == ListKind::Deny || !m.file_type().is_symlink(),
        Err(e) => kind == ListKind::Deny && !absence(&e),
    }
}
fn directory(p: &str, kind: ListKind) -> bool {
    let result = if kind == ListKind::Allow {
        fs::symlink_metadata(p)
    } else {
        fs::metadata(p)
    };
    match result {
        Ok(m) => m.is_dir(),
        Err(e) => kind == ListKind::Deny && !absence(&e),
    }
}
fn rest_unlinked(from: usize, to: usize, prefix: &impl Fn(usize) -> String) -> bool {
    for i in from + 1..=to {
        match fs::symlink_metadata(prefix(i)) {
            Ok(m) if m.file_type().is_symlink() => return false,
            Err(e) => return absence(&e),
            _ => {}
        }
    }
    true
}
pub fn literal_readings(spelling: &str, kind: ListKind, home: &str, cwd: &Path) -> Vec<Reading> {
    let stripped = path::remove_trailing_glob(spelling);
    if !glob::contains_glob_for_platform(stripped) {
        return vec![];
    }
    let expanded = path::expand_tilde(stripped, home);
    let absolute = if expanded == stripped && !stripped.starts_with('/') {
        path::lexical_absolute(stripped, cwd)
            .to_string_lossy()
            .into_owned()
    } else {
        expanded
    };
    let absolute = path::collapse_interior(&absolute);
    let parts = absolute.split('/').collect::<Vec<_>>();
    let at = parts
        .iter()
        .enumerate()
        .filter_map(|(i, p)| glob::contains_glob(p).then_some(i))
        .collect::<Vec<_>>();
    let (Some(&first), Some(&last)) = (at.first(), at.last()) else {
        return vec![];
    };
    let prefix = |i: usize| {
        let p = parts[..=i].join("/");
        if p.is_empty() { "/".into() } else { p }
    };
    let mut reach = first.saturating_sub(1);
    while reach < last && there(&prefix(reach + 1), kind) {
        reach += 1;
    }
    if reach < first {
        return vec![];
    }
    let mut out = vec![];
    if reach == last && (kind == ListKind::Deny || rest_unlinked(last, parts.len() - 1, &prefix)) {
        out.push(Reading::Name(path::normalize(stripped, true, home, cwd)));
    }
    for pair in at.windows(2).rev() {
        let (here, next) = (pair[0], pair[1]);
        if here > reach {
            continue;
        }
        let mut end = (next - 1).min(reach);
        while end > here && !directory(&prefix(end), kind) {
            end -= 1;
        }
        if !directory(&prefix(end), kind) {
            continue;
        }
        if kind == ListKind::Allow && !rest_unlinked(end, next - 1, &prefix) {
            continue;
        }
        let anchor = path::normalize(&prefix(end), true, home, cwd);
        let suffix = if stripped == spelling { "" } else { "/**" };
        out.push(Reading::Pattern {
            path: format!("{anchor}{}{suffix}", &absolute[prefix(end).len()..]),
            anchor,
        });
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn literal_entry_vectors() {
        assert_eq!(
            PathEntry::from_json(&serde_json::json!({"path":"/x[*]","literal":true})),
            Some(PathEntry::Literal("/x[*]".into()))
        );
        for v in [
            serde_json::json!({"path":"/x"}),
            serde_json::json!({"path":"/x","literal":true,"x":1}),
            serde_json::json!(""),
        ] {
            assert!(PathEntry::from_json(&v).is_none());
        }
    }
    #[test]
    fn dual_name_and_pattern() {
        let dir = std::env::temp_dir().join(format!("srt-name-reading-{}", std::process::id()));
        fs::create_dir_all(dir.join("[WIP]")).unwrap();
        let spelling = dir.join("[WIP]/file").to_string_lossy().into_owned();
        let readings = literal_readings(&spelling, ListKind::Deny, "/home", Path::new("/"));
        assert!(readings.iter().any(|r| matches!(r, Reading::Name(_))));
        let spelling = dir.join("[WIP]/*.txt").to_string_lossy().into_owned();
        assert!(
            literal_readings(&spelling, ListKind::Deny, "/home", Path::new("/"))
                .iter()
                .any(|r| matches!(r, Reading::Pattern { .. }))
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
