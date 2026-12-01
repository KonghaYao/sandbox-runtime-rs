use srt_core::{
    glob, path,
    path_entries::{ListKind, PathEntry, Reading, literal_readings},
};
use std::path::Path;

#[derive(Clone, Debug)]
pub struct Entry {
    path: String,
    pattern: bool,
    anchor: Option<String>,
}
impl Entry {
    pub fn literal(path: String) -> Self {
        Self {
            path,
            pattern: false,
            anchor: None,
        }
    }
    fn anchored(anchor: &str, tail: &str) -> Self {
        Self {
            path: format!(
                "{}/{}",
                anchor.trim_end_matches('/'),
                tail.trim_start_matches('/')
            ),
            pattern: true,
            anchor: Some(anchor.into()),
        }
    }
    fn regex(&self, deny: bool) -> String {
        let compile = if deny {
            glob::deny_regex
        } else {
            glob::to_regex
        };
        match &self.anchor {
            Some(anchor) => format!(
                "^{}{}",
                glob::escape_regex(anchor),
                &compile(&self.path[anchor.len()..])[1..]
            ),
            None => compile(&self.path),
        }
    }
    pub fn filter(&self, deny: bool) -> String {
        if self.pattern {
            format!("(regex {})", quoted(&self.regex(deny)))
        } else {
            format!("(subpath {})", quoted(&self.path))
        }
    }
    fn base(&self) -> &str {
        if !self.pattern {
            return &self.path;
        }
        if let Some(anchor) = &self.anchor {
            return anchor;
        }
        let at = self
            .path
            .find(['*', '?', '[', ']'])
            .unwrap_or(self.path.len());
        let prefix = &self.path[..at];
        let base = prefix.rsplit_once('/').map_or("", |(base, _)| base);
        if base.is_empty() { "/" } else { base }
    }
    fn sample(&self) -> String {
        if !self.pattern {
            return self.path.clone();
        }
        let anchor = self.anchor.as_deref().unwrap_or("");
        let re = regress::Regex::new(r"\[[^\]]*\]|[*?]+").expect("固定正则");
        let tail = &self.path[anchor.len()..];
        let mut result = anchor.to_owned();
        let mut end = 0;
        for found in re.find_iter(tail) {
            result.push_str(&tail[end..found.start()]);
            result.push('x');
            end = found.end();
        }
        result.push_str(&tail[end..]);
        result
    }
    fn covers(&self, other: &str, deny: bool) -> bool {
        if !self.pattern {
            return path::is_at_or_under(other, &self.path);
        }
        regress::Regex::new(&self.regex(deny)).is_ok_and(|re| re.find(other).is_some())
    }
    fn below(&self, root: &str) -> bool {
        let sample = self.sample();
        sample != root && path::is_at_or_under(&sample, root)
    }
}
pub fn quoted(s: &str) -> String {
    serde_json::to_string(s).expect("字符串可序列化")
}
pub fn entries(list: &[PathEntry], kind: ListKind, home: &str, cwd: &Path) -> Vec<Entry> {
    let mut result = Vec::new();
    for item in list {
        let spelling = if item.literal() {
            item.path()
        } else {
            path::remove_trailing_glob(item.path())
        };
        let pattern = !item.literal() && glob::contains_glob_for_platform(spelling);
        result.push(Entry {
            path: path::normalize(spelling, !pattern, home, cwd),
            pattern,
            anchor: None,
        });
        if !item.literal() {
            for reading in literal_readings(spelling, kind, home, cwd) {
                result.push(match reading {
                    Reading::Name(p) => Entry::literal(p),
                    Reading::Pattern { path, anchor } => Entry {
                        path,
                        anchor: Some(anchor),
                        pattern: true,
                    },
                });
            }
        }
    }
    result
}
pub fn both_spellings(list: Vec<Entry>, kind: ListKind) -> Vec<Entry> {
    let mut out = Vec::new();
    for entry in list {
        let base = entry.base();
        let canonical = if kind == ListKind::Deny || entry.pattern || base == "/" {
            path::real_path_of(base).unwrap_or_else(|_| base.into())
        } else {
            let p = Path::new(base);
            let parent = p.parent().unwrap_or(Path::new("/"));
            let parent = path::real_path_of(&parent.to_string_lossy())
                .unwrap_or_else(|_| parent.to_string_lossy().into_owned());
            format!(
                "{}/{}",
                parent.trim_end_matches('/'),
                p.file_name().unwrap_or_default().to_string_lossy()
            )
        };
        if canonical != base && canonical != "/" && !path::is_at_or_under(&canonical, "/dev") {
            out.push(if entry.pattern {
                Entry {
                    path: format!("{canonical}{}", &entry.path[base.len()..]),
                    pattern: true,
                    anchor: Some(canonical),
                }
            } else {
                Entry::literal(canonical)
            });
        }
        out.push(entry);
    }
    out
}
pub fn mandatory(cwd: &Path, allow_git: bool, home: &str) -> Vec<Entry> {
    let cwd = path::normalize(&cwd.to_string_lossy(), true, home, cwd);
    let files = [
        ".gitconfig",
        ".gitmodules",
        ".bashrc",
        ".bash_profile",
        ".zshrc",
        ".zprofile",
        ".profile",
        ".ripgreprc",
        ".mcp.json",
    ];
    let dirs = [
        ".vscode",
        ".idea",
        ".claude/commands",
        ".claude/agents",
        ".git/hooks",
    ];
    let mut result = Vec::new();
    for (name, directory) in files
        .iter()
        .map(|s| (*s, false))
        .chain(dirs.iter().map(|s| (*s, true)))
        .chain((!allow_git).then_some((".git/config", false)))
    {
        result.push(Entry::literal(format!(
            "{}/{name}",
            cwd.trim_end_matches('/')
        )));
        result.push(Entry::anchored(
            &cwd,
            &format!("**/{name}{}", if directory { "/**" } else { "" }),
        ));
    }
    result
}
fn unique(filters: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out = Vec::new();
    for f in filters {
        if !out.contains(&f) {
            out.push(f);
        }
    }
    out
}
pub fn rule(
    profile: &mut String,
    action: &str,
    ops: &str,
    filters: impl IntoIterator<Item = String>,
) {
    let filters = unique(filters);
    if !filters.is_empty() {
        profile.push_str(&format!("({action} {ops}\n  {})\n", filters.join("\n  ")));
    }
}
fn carve(filter: String, exceptions: impl IntoIterator<Item = String>) -> String {
    let exceptions = unique(exceptions);
    if exceptions.is_empty() {
        filter
    } else {
        format!(
            "(require-all {filter} {})",
            exceptions
                .iter()
                .map(|f| format!("(require-not {f})"))
                .collect::<Vec<_>>()
                .join(" ")
        )
    }
}
fn ancestors(base: &str) -> Vec<String> {
    path::proper_ancestors(base)
        .into_iter()
        .filter(|p| p != "/")
        .collect()
}
fn literal(p: &str) -> String {
    format!("(literal {})", quoted(p))
}
fn move_filters(entries: &[Entry]) -> Vec<String> {
    let mut filters = Vec::new();
    for entry in entries {
        filters.push(entry.filter(true));
        let base = entry.base();
        if entry.pattern && base != "/" {
            filters.push(literal(base));
        }
        filters.extend(ancestors(base).iter().map(|p| literal(p)));
    }
    filters
}
pub fn filesystem(
    profile: &mut String,
    denies: &[Entry],
    allows: &[Entry],
    writes: &[Entry],
    write_denies: &[Entry],
    own_read: &[Entry],
) {
    let own_filters = unique(own_read.iter().flat_map(|entry| {
        std::iter::once(entry.filter(false)).chain(
            ancestors(entry.base())
                .iter()
                .map(|p| literal(p))
                .collect::<Vec<_>>(),
        )
    }));
    profile.push_str("(allow file-read*)\n");
    rule(
        profile,
        "deny",
        "file-read*",
        denies
            .iter()
            .map(|e| carve(e.filter(true), own_filters.iter().cloned())),
    );
    rule(
        profile,
        "allow",
        "file-read*",
        allows.iter().map(|e| e.filter(false)),
    );
    let mut root = denies.iter().any(|d| d.path == "/");
    let mut late = Vec::new();
    for deny in denies {
        if deny.pattern {
            root |= deny.covers("/", true);
            late.push(carve(
                deny.filter(true),
                allows
                    .iter()
                    .filter(|a| deny.covers(&a.sample(), true))
                    .map(|a| a.filter(false)),
            ));
        } else if allows.iter().any(|a| !a.pattern && deny.below(&a.path)) {
            late.push(deny.filter(true));
        }
    }
    rule(
        profile,
        "deny",
        "file-read*",
        late.into_iter()
            .map(|filter| carve(filter, own_filters.iter().cloned())),
    );
    rule(profile, "allow", "file-read*", own_filters.iter().cloned());
    if root {
        profile.push_str("(allow file-read* (literal \"/\"))\n");
    }
    if !denies.is_empty() {
        profile.push_str("(allow file-read-metadata (vnode-type DIRECTORY))\n");
    }
    rule(
        profile,
        "deny",
        "file-write-unlink file-write-create",
        move_filters(denies),
    );
    rule(
        profile,
        "allow",
        "file-write-unlink file-write-create",
        writes.iter().map(|e| e.filter(false)),
    );
    rule(
        profile,
        "allow",
        "file-write*",
        writes.iter().map(|e| e.filter(false)),
    );
    rule(
        profile,
        "deny",
        "file-write*",
        write_denies.iter().map(|e| e.filter(true)),
    );
    rule(
        profile,
        "deny",
        "file-write-unlink file-write-create",
        move_filters(write_denies),
    );
    // 写根重新开放 unlink 后，再钉住读拒绝路径，防止 mv 后读取。
    let below_write = |p: &str| {
        writes.iter().any(|w| {
            if w.pattern {
                w.covers(p, false)
            } else {
                p != w.path && path::is_at_or_under(p, &w.path)
            }
        })
    };
    let mut unlink = Vec::new();
    for deny in denies {
        let base = deny.base();
        if deny.pattern {
            if !writes.iter().any(|w| {
                w.pattern
                    || base == w.path
                    || path::is_at_or_under(base, &w.path)
                    || path::is_at_or_under(&w.path, base)
            }) {
                continue;
            }
            unlink.push(carve(
                deny.filter(true),
                allows
                    .iter()
                    .chain(writes)
                    .filter(|e| deny.covers(&e.sample(), true))
                    .map(|e| e.filter(false)),
            ));
            if base != "/" && below_write(base) {
                unlink.push(literal(base));
            }
        } else {
            if !below_write(&deny.path) {
                continue;
            }
            unlink.push(carve(
                deny.filter(true),
                allows
                    .iter()
                    .chain(writes)
                    .filter(|e| e.below(&deny.path))
                    .map(|e| e.filter(false)),
            ));
        }
        unlink.extend(
            ancestors(base)
                .iter()
                .filter(|p| below_write(p))
                .map(|p| literal(p)),
        );
    }
    rule(profile, "deny", "file-write-unlink", unlink);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mandatory_anchor_is_literal() {
        let entries = mandatory(Path::new("/nonexistent/a[b]"), false, "/home");
        let hooks = entries
            .iter()
            .find(|e| e.pattern && e.path.ends_with(".git/hooks/**"))
            .unwrap();
        assert!(hooks.covers("/nonexistent/a[b]/nested/.git/hooks/pre-commit", true));
        assert!(!hooks.covers("/nonexistent/ab/nested/.git/hooks/pre-commit", true));
    }
    #[test]
    fn no_empty_filtered_rules() {
        let mut profile = String::new();
        rule(&mut profile, "deny", "file-read*", Vec::new());
        assert!(profile.is_empty());
        assert_eq!(
            carve("(subpath \"/x\")".into(), Vec::new()),
            "(subpath \"/x\")"
        );
    }
}
