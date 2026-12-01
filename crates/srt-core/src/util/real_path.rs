use std::{collections::VecDeque, fs, io, path::PathBuf};

#[derive(Debug)]
pub struct Way {
    pub real: String,
    pub rest: Vec<String>,
    pub not_there: Option<io::Error>,
}
fn checked_text(path: PathBuf) -> io::Result<String> {
    path.into_os_string()
        .into_string()
        .map_err(|_| io::Error::from_raw_os_error(libc::EILSEQ))
}
pub fn way_to(folded: &str) -> io::Result<Way> {
    let mut real = String::new();
    let mut rest = folded
        .split('/')
        .map(str::to_owned)
        .collect::<VecDeque<_>>();
    let mut links = 0;
    while let Some(name) = rest.pop_front() {
        let next = if matches!(name.as_str(), "" | "." | "..") {
            format!("{real}/.")
        } else {
            format!("{real}/{name}")
        };
        let metadata = match fs::symlink_metadata(&next) {
            Ok(m) => m,
            Err(e) => {
                if matches!(
                    e.raw_os_error(),
                    Some(libc::ENOENT | libc::ENOTDIR | libc::EACCES)
                ) {
                    rest.push_front(name);
                    return Ok(Way {
                        real,
                        rest: rest.into(),
                        not_there: Some(e),
                    });
                }
                return Err(e);
            }
        };
        if matches!(name.as_str(), "" | "." | "..") {
            if name == ".." {
                real = real.rsplit_once('/').map_or("", |(p, _)| p).into();
            }
            continue;
        }
        if !metadata.file_type().is_symlink() {
            real = next;
            continue;
        }
        links += 1;
        if links > 40 {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }
        let target = checked_text(fs::read_link(&next)?)?;
        if target.starts_with('/') {
            real.clear();
        }
        for part in target.split('/').rev() {
            rest.push_front(part.into());
        }
    }
    Ok(Way {
        real,
        rest: vec![],
        not_there: None,
    })
}
pub fn real_path_of(p: &str) -> io::Result<String> {
    let absolute = crate::path::lexical_absolute(p, &std::env::current_dir()?);
    if cfg!(windows) || !p.contains('\\') {
        return checked_text(fs::canonicalize(absolute)?);
    }
    let way = way_to(&checked_text(absolute)?)?;
    if let Some(e) = way.not_there {
        return Err(e);
    }
    Ok(if way.real.is_empty() {
        "/".into()
    } else {
        way.real
    })
}
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::{ffi::OsStringExt, fs::symlink};
    #[test]
    fn partial_and_link_errors() {
        let dir = std::env::temp_dir().join(format!("srt-realpath-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("missing/child");
        let way = way_to(p.to_str().unwrap()).unwrap();
        assert_eq!(way.rest, ["missing", "child"]);
        assert_eq!(way.not_there.unwrap().raw_os_error(), Some(libc::ENOENT));
        symlink("loop", dir.join("loop")).unwrap();
        assert_eq!(
            way_to(dir.join("loop").to_str().unwrap())
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ELOOP)
        );
        symlink(std::ffi::OsString::from_vec(vec![255]), dir.join("bad")).unwrap();
        assert_eq!(
            way_to(dir.join("bad").to_str().unwrap())
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EILSEQ)
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
