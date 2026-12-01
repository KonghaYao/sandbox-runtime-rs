#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    env, fs,
    path::{Path, PathBuf},
};
fn executable(p: &Path) -> bool {
    fs::metadata(p).is_ok_and(|m| {
        if !m.is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            m.permissions().mode() & 0o111 != 0
        }
        #[cfg(not(unix))]
        {
            true
        }
    })
}
pub fn which(bin: &str, search: &std::ffi::OsStr, cwd: &Path) -> Option<PathBuf> {
    let p = Path::new(bin);
    if p.components().count() > 1 {
        let p = if p.is_absolute() {
            p.to_path_buf()
        } else {
            cwd.join(p)
        };
        return executable(&p).then_some(p);
    }
    env::split_paths(search)
        .map(|dir| {
            let dir = if dir.is_absolute() {
                dir
            } else {
                cwd.join(dir)
            };
            dir.join(bin)
        })
        .find(|p| executable(p))
}
