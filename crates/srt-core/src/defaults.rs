use crate::{glob, path, path_entries::PathEntry};
use std::path::Path;
pub const OWN_WRITE_PATHS: &[&str] = &[
    "/dev/stdout",
    "/dev/stderr",
    "/dev/null",
    "/dev/tty",
    "/dev/dtracehelper",
    "/dev/autofs_nowait",
    "/tmp/claude",
    "/private/tmp/claude",
];
const HOME_DIRS: &[&str] = &[".npm/_logs", ".claude/debug"];
fn covers(entry: &PathEntry, target: &str, home: &str, cwd: &Path) -> bool {
    let spelling = if entry.literal() {
        entry.path()
    } else {
        path::remove_trailing_glob(entry.path())
    };
    let pattern = !entry.literal() && glob::contains_glob_for_platform(spelling);
    let normalized = path::normalize(spelling, !pattern, home, cwd);
    if !pattern {
        return path::is_at_or_under(target, &normalized);
    }
    let re = glob::deny_regex(&normalized);
    let compiled =
        regress::Regex::from_unicode(re.encode_utf16().map(u32::from), regress::Flags::default());
    compiled.map_or(true, |re| {
        re.find_from_ucs2(&target.encode_utf16().collect::<Vec<_>>(), 0)
            .next()
            .is_some()
    })
}
pub fn default_write_paths(
    home: &str,
    deny: &[PathEntry],
    allow: &[PathEntry],
    cwd: &Path,
) -> Vec<String> {
    let mut out = OWN_WRITE_PATHS
        .iter()
        .map(|s| (*s).into())
        .collect::<Vec<String>>();
    let normalized_home = path::normalize(home, true, home, cwd);
    let reopened = allow
        .iter()
        .filter_map(|entry| {
            let stripped = if entry.literal() {
                entry.path()
            } else {
                path::remove_trailing_glob(entry.path())
            };
            if !entry.literal() && glob::contains_glob_for_platform(stripped) {
                None
            } else {
                Some(path::normalize(stripped, true, home, cwd))
            }
        })
        .collect::<Vec<_>>();
    for dir in HOME_DIRS {
        let spellings = [
            format!("{}/{dir}", home.trim_end_matches('/')),
            format!("{}/{dir}", normalized_home.trim_end_matches('/')),
        ];
        let denied = deny.iter().any(|deny| {
            spellings.iter().any(|s| covers(deny, s, home, cwd))
                && !reopened.iter().any(|a| {
                    covers(deny, a, home, cwd)
                        && spellings.iter().any(|s| path::is_at_or_under(s, a))
                })
        });
        if !denied {
            out.push(spellings[0].clone());
        }
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn convenience_paths_respect_denies() {
        let deny = [PathEntry::Spelled("~/.npm/**".into())];
        let paths = default_write_paths("/home/u", &deny, &[], Path::new("/cwd"));
        assert!(!paths.contains(&"/home/u/.npm/_logs".into()));
        assert!(paths.contains(&"/tmp/claude".into()));
        let paths = default_write_paths(
            "/home/u",
            &deny,
            &[PathEntry::Literal("~/.npm/_logs".into())],
            Path::new("/cwd"),
        );
        assert!(paths.contains(&"/home/u/.npm/_logs".into()));
        let paths = default_write_paths(
            "/home/u",
            &[PathEntry::Spelled("**/.claude".into())],
            &[],
            Path::new("/"),
        );
        assert!(!paths.contains(&"/home/u/.claude/debug".into()));
    }
}
