use std::{
    fs,
    io::{self, Read},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

// 文件和目录分开持有：空目录必须保持为空，不能把占位源文件暴露给目录 deny。
pub(super) struct TempFile {
    path: PathBuf,
    _dir: TempDir,
}
impl TempFile {
    pub fn new() -> io::Result<Self> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let dir = TempDir::new("srt-empty-file-")?;
        let path = dir.path().join("empty");
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o666)
            .open(&path)?;
        let source = Self { path, _dir: dir };
        // TS 缺失目标的文件 mount point 为当前 uid 的 0666 文件；只读性由 bind 保证。
        file.set_permissions(fs::Permissions::from_mode(0o666))?;
        Ok(source)
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
}
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub(super) struct TempDir(PathBuf);
impl TempDir {
    pub fn new(prefix: &str) -> io::Result<Self> {
        let mut random = [0u8; 16];
        fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
        let name = random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let path = Path::new("/tmp").join(format!("{prefix}{name}"));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        // 只移除我们创建的空目录与 socket；不递归删除后来进入的用户文件。
        if let Ok(entries) = fs::read_dir(&self.0) {
            use std::os::unix::fs::FileTypeExt;
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|t| t.is_socket()) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        let _ = fs::remove_dir(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn empty_file_is_regular_owned_and_cleaned() {
        let file = TempFile::new().unwrap();
        let path = file.path().to_path_buf();
        let dir = path.parent().unwrap().to_path_buf();
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.len(), 0);
        assert_eq!(metadata.uid(), nix::unistd::geteuid().as_raw());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o666);
        assert_eq!(fs::read(&path).unwrap(), b"");
        drop(file);
        assert!(!path.exists());
        assert!(!dir.exists());
    }
}
