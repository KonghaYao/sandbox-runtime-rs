use super::dependencies::Dependencies;
use serde_json::Value;
use srt_core::{
    defaults::default_write_paths,
    glob,
    path::{self, is_at_or_under},
    path_entries::{ListKind, PathEntry, Reading, literal_readings},
    util::real_path::way_to,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::Mutex,
};

static CLEANUP: Mutex<(usize, Vec<PathBuf>)> = Mutex::new((0, Vec::new()));
struct ActiveSandbox;
impl ActiveSandbox {
    fn new() -> Self {
        CLEANUP.lock().expect("挂载点清理锁").0 += 1;
        Self
    }
}
impl Drop for ActiveSandbox {
    fn drop(&mut self) {
        let mut cleanup = CLEANUP.lock().expect("挂载点清理锁");
        cleanup.0 -= 1;
        if cleanup.0 == 0 {
            for p in cleanup.1.drain(..).rev() {
                if fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file() && m.len() == 0) {
                    let _ = fs::remove_file(p);
                } else {
                    let _ = fs::remove_dir(p);
                }
            }
        }
    }
}

const FILES: &[&str] = &[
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
const DIRS: &[&str] = &[".vscode", ".idea", ".claude/commands", ".claude/agents"];
const KERNEL: &[&str] = &["/proc", "/dev", "/sys"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    pub flag: &'static str,
    pub source: String,
    pub dest: String,
}
impl Mount {
    fn bind(source: &str, dest: &str, writable: bool) -> Self {
        Self {
            flag: if writable { "--bind" } else { "--ro-bind" },
            source: source.into(),
            dest: dest.into(),
        }
    }
    fn hidden(dest: &str) -> Self {
        Self {
            flag: "--tmpfs",
            source: String::new(),
            dest: dest.into(),
        }
    }
    pub fn words(&self) -> Vec<String> {
        if self.flag == "--tmpfs" {
            vec![self.flag.into(), self.dest.clone()]
        } else {
            vec![self.flag.into(), self.source.clone(), self.dest.clone()]
        }
    }
}
// 生命周期由 manager 持有；只清理由本次规划发现缺失的空挂载点。
pub struct MountPlan {
    pub mounts: Vec<Mount>,
    pub skipped: Vec<String>,
    pub read_only_tmpfs: BTreeSet<String>,
    placeholders: Vec<PathBuf>,
    empty: super::temp::TempDir,
    empty_file: super::temp::TempFile,
    _active: ActiveSandbox,
}
impl Drop for MountPlan {
    fn drop(&mut self) {
        CLEANUP
            .lock()
            .expect("挂载点清理锁")
            .1
            .append(&mut self.placeholders);
    }
}
struct Resolver(BTreeMap<String, String>);
impl Resolver {
    fn real(&mut self, p: &str) -> Result<String, String> {
        if let Some(real) = self.0.get(p) {
            return Ok(real.clone());
        }
        let way = way_to(p).map_err(|_| format!("Cannot resolve sandbox path: {p}"))?;
        if way
            .not_there
            .as_ref()
            .is_some_and(|e| e.kind() != std::io::ErrorKind::NotFound)
        {
            return Err(format!("Cannot inspect sandbox path: {p}"));
        }
        let mut real = if way.real.is_empty() {
            "/".into()
        } else {
            way.real
        };
        for part in way.rest {
            // 缺失组件后出现 '..' 无法安全推断目标，不静默丢掉 deny。
            if part == ".." {
                return Err(format!(
                    "Cannot resolve missing sandbox path with '..': {p}"
                ));
            }
            real = format!("{}/{part}", real.trim_end_matches('/'));
        }
        self.0.insert(p.into(), real.clone());
        Ok(real)
    }
}
fn list(config: &Value, key: &str) -> Vec<PathEntry> {
    config[key]
        .as_array()
        .map(|a| a.iter().filter_map(PathEntry::from_json).collect())
        .unwrap_or_default()
}
fn names(
    entries: &[PathEntry],
    kind: ListKind,
    home: &str,
    cwd: &Path,
) -> Result<Vec<String>, String> {
    let mut result = BTreeSet::new();
    for entry in entries {
        let spelling = if entry.literal() {
            entry.path()
        } else {
            path::remove_trailing_glob(entry.path())
        };
        let absolute = path::lexical_absolute(&path::expand_tilde(spelling, home), cwd)
            .to_string_lossy()
            .into_owned();
        if absolute.contains('\0') {
            return Err("Sandbox profile contains a path with a NUL byte, which neither a command line nor a file of bwrap arguments can carry".into());
        }
        if entry.literal() || !glob::contains_glob_for_platform(spelling) {
            result.insert(absolute);
        } else {
            for reading in literal_readings(spelling, kind, home, cwd) {
                if let Reading::Name(p) = reading {
                    result.insert(p);
                }
            }
            // allowWrite 的模式不是名称；deny glob 不完整展开时拒绝启动。
            if kind == ListKind::Deny {
                return Err(format!(
                    "Linux deny glob expansion is not implemented in Phase 5a: {spelling}"
                ));
            }
        }
    }
    Ok(result.into_iter().collect())
}
fn mandatory(config: &Value, deps: &Dependencies, cwd: &Path) -> Result<Vec<String>, String> {
    use std::os::unix::process::CommandExt;
    let allow_git = config.pointer("/filesystem/allowGitConfig") == Some(&Value::Bool(true));
    let depth = config["mandatoryDenySearchDepth"].as_u64().unwrap_or(3) as usize;
    let mut deny = FILES
        .iter()
        .chain(DIRS)
        .map(|s| cwd.join(s).to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    let git = cwd.join(".git");
    if git.is_dir() {
        deny.push(git.join("hooks").to_string_lossy().into_owned());
        if !allow_git {
            deny.push(git.join("config").to_string_lossy().into_owned());
        }
    } else if git.exists() {
        deny.push(git.to_string_lossy().into_owned());
    }
    let mut cmd = Command::new(&deps.rg);
    if let Some(argv0) = config.pointer("/ripgrep/argv0").and_then(Value::as_str) {
        cmd.arg0(argv0);
    }
    if let Some(args) = config.pointer("/ripgrep/args").and_then(Value::as_array) {
        cmd.args(args.iter().filter_map(Value::as_str));
    }
    cmd.args([
        "--files",
        "--hidden",
        "--no-ignore",
        "--no-config",
        "--line-buffered",
        "--null",
        "--max-depth",
        &(depth + 1).to_string(),
    ]);
    for file in FILES {
        cmd.args(["--iglob", file]);
    }
    let mut dirs = DIRS.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    dirs.extend([".git/hooks".into(), ".git/HEAD".into()]);
    if !allow_git {
        dirs.push(".git/config".into());
    }
    for dir in &dirs {
        cmd.args([
            "--iglob",
            &if DIRS.contains(&dir.as_str()) || dir == ".git/hooks" {
                format!("**/{dir}/**")
            } else {
                format!("**/{dir}")
            },
        ]);
    }
    cmd.args(["-g", "!**/node_modules/**"]).arg(cwd);
    let output = super::probe::output(&mut cmd, std::time::Duration::from_secs(10))
        .map_err(|_| "Failed to scan mandatory denies".to_owned())?;
    // 扫描失败无法证明所有危险名称已覆盖；比 TS 更严格，拒绝而非漏 deny。
    if !output.status.success() && output.status.code() != Some(1) {
        return Err("Failed to scan mandatory denies (ripgrep)".into());
    }
    for name in output.stdout.split(|b| *b == 0).filter(|s| !s.is_empty()) {
        let name = std::str::from_utf8(name).map_err(|_| "Mandatory deny path is not UTF-8")?;
        let relative = Path::new(name)
            .strip_prefix(cwd)
            .map_err(|_| "Mandatory deny escaped cwd")?;
        let parts = relative
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        let lower = parts.iter().map(|s| s.to_lowercase()).collect::<Vec<_>>();
        let mut at = parts.len().saturating_sub(1);
        let mut length = 1;
        let mut deepest = depth.checked_sub(1);
        'search: for i in 0..parts.len() {
            for dir in &dirs {
                let d = dir
                    .to_lowercase()
                    .split('/')
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
                if lower[i..].starts_with(&d) {
                    at = i;
                    length = d.len();
                    deepest = depth.checked_sub(2);
                    break 'search;
                }
            }
        }
        if !deepest.is_some_and(|d| at <= d) {
            continue;
        }
        let mut p = cwd.to_path_buf();
        for part in &parts[..at + length] {
            p.push(part);
        }
        if lower[at] == ".git" && lower.get(at + 1).is_some_and(|s| s == "head") {
            p.set_file_name("hooks");
        }
        deny.push(p.to_string_lossy().into_owned());
    }
    Ok(deny)
}
fn under_any(p: &str, roots: &[String]) -> bool {
    roots.iter().any(|r| is_at_or_under(p, r))
}
fn first_missing(p: &str) -> Result<String, String> {
    let mut current = PathBuf::from("/");
    for part in Path::new(p).iter().skip(1) {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(current.to_string_lossy().into_owned());
            }
            Err(_) => {
                return Err(format!(
                    "Cannot inspect deny mount point: {}",
                    current.display()
                ));
            }
            Ok(m) if !m.is_dir() && current != Path::new(p) => {
                return Err(format!(
                    "File obstructs deny mount point: {}",
                    current.display()
                ));
            }
            _ => {}
        }
    }
    Ok(p.into())
}
impl MountPlan {
    pub fn build(
        config: &Value,
        deps: &Dependencies,
        home: &str,
        protected: &[String],
        own_read: &[String],
    ) -> Result<Self, String> {
        let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
        let fsconfig = &config["filesystem"];
        let disabled = fsconfig["disabled"] == true;
        let mut plan = Self {
            mounts: Vec::new(),
            skipped: Vec::new(),
            read_only_tmpfs: BTreeSet::new(),
            placeholders: Vec::new(),
            empty: super::temp::TempDir::new("srt-empty-").map_err(|e| e.to_string())?,
            empty_file: super::temp::TempFile::new().map_err(|e| e.to_string())?,
            _active: ActiveSandbox::new(),
        };
        let mut resolver = Resolver(BTreeMap::new());
        // 先扫描，再取本次 wrap 的路径快照。
        let mut denies = if disabled {
            vec![]
        } else {
            mandatory(config, deps, &cwd)?
        };
        let read_entries = list(fsconfig, "denyRead");
        let read_allows = list(fsconfig, "allowRead");
        let mut writes = Vec::new();
        if disabled {
            writes.push("/".into());
        } else {
            let mut entries = default_write_paths(home, &read_entries, &read_allows, &cwd)
                .into_iter()
                .map(PathEntry::Literal)
                .collect::<Vec<_>>();
            entries.extend(list(fsconfig, "allowWrite"));
            for raw in names(&entries, ListKind::Allow, home, &cwd)? {
                if raw.starts_with("/dev/") || !Path::new(&raw).exists() {
                    plan.skipped.push(raw);
                    continue;
                }
                let real = resolver.real(&raw)?;
                if path::outside_boundary(&raw, &real) {
                    plan.skipped.push(raw);
                    continue;
                }
                writes.push(real);
            }
            denies.extend(names(
                &list(fsconfig, "denyWrite"),
                ListKind::Deny,
                home,
                &cwd,
            )?);
        }
        writes.sort_by_key(String::len);
        writes.dedup();
        let mut read_denies = if disabled {
            vec![]
        } else {
            names(&read_entries, ListKind::Deny, home, &cwd)?
        };
        let mut allows = if disabled {
            vec![]
        } else {
            names(&read_allows, ListKind::Allow, home, &cwd)?
        };
        allows.extend(own_read.iter().cloned());
        let mut canonical_denies = BTreeSet::new();
        for raw in read_denies.drain(..) {
            if raw == "/" {
                for entry in fs::read_dir("/").map_err(|e| e.to_string())? {
                    let raw = entry
                        .map_err(|e| e.to_string())?
                        .path()
                        .to_string_lossy()
                        .into_owned();
                    if !KERNEL.contains(&raw.as_str()) {
                        canonical_denies.insert(resolver.real(&raw)?);
                    }
                }
            } else {
                match fs::metadata(&raw) {
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if fs::symlink_metadata(&raw).is_ok() {
                            return Err(format!(
                                "Cannot safely mask dangling read deny in Phase 5a: {raw}"
                            ));
                        }
                        plan.skipped.push(raw);
                        continue;
                    }
                    Err(_) => return Err(format!("Cannot inspect sandbox read deny: {raw}")),
                }
                let real = resolver.real(&raw)?;
                if real != raw && under_any(&raw, &writes) {
                    return Err(format!(
                        "Cannot safely pin symlinked read deny in Phase 5a: {raw}"
                    ));
                }
                canonical_denies.insert(real);
            }
        }
        if !disabled && Path::new("/etc/ssh/ssh_config.d").is_dir() {
            canonical_denies.insert("/etc/ssh/ssh_config.d".into());
        }
        let mut read = BTreeMap::new();
        for deny in canonical_denies {
            // allowRead 的末端 symlink 不得凭名字重开目标。
            let reopened = allows.iter().any(|a| {
                resolver
                    .real(a)
                    .is_ok_and(|real| real == *a && is_at_or_under(&deny, &real))
            });
            if reopened {
                continue;
            }
            read.insert(
                deny.clone(),
                if Path::new(&deny).is_dir() {
                    Mount::hidden(&deny)
                } else {
                    Mount::bind("/dev/null", &deny, false)
                },
            );
        }
        let mut mounts = BTreeMap::<String, Mount>::new();
        // tmpfs 目录只露出显式 allowRead；读拒绝的同一目标不被 allowWrite 重开。
        writes.retain(|w| {
            !read.keys().any(|d| is_at_or_under(w, d))
                || allows.iter().any(|a| is_at_or_under(w, a))
        });
        mounts.insert("/".into(), Mount::bind("/", "/", disabled));
        for write in &writes {
            mounts.insert(write.clone(), Mount::bind(write, write, true));
        }
        // 先保留每个 dest 的最终 mount，然后按祖先优先发出，避免父 bind 重新暴露 deny。
        for (dest, mount) in &read {
            mounts.insert(dest.clone(), mount.clone());
        }
        for allow in &allows {
            if fs::symlink_metadata(allow).is_ok_and(|m| !m.file_type().is_symlink()) {
                let real = resolver.real(allow)?;
                // 未移植 nameLocation 的混合别名 carve-out 前，跨名称恢复一律拒绝。
                if real != *allow {
                    continue;
                }
                if read.keys().any(|d| is_at_or_under(&real, d)) {
                    mounts.entry(real.clone()).or_insert_with(|| {
                        Mount::bind(
                            &real,
                            &real,
                            writes.iter().any(|w| {
                                is_at_or_under(&real, w)
                                    && read.keys().any(|d| is_at_or_under(w, d))
                            }),
                        )
                    });
                }
            }
        }
        let mut denied_write_dirs = Vec::<String>::new();
        let mut canonical_write_denies = BTreeSet::new();
        for raw in denies {
            let real = resolver.real(&raw)?;
            if raw != real && under_any(&raw, &writes) {
                // canonical target 的 bind 无法阻止替换 writable 名称中的 symlink。
                // 复杂 symlink placeholder 留待补齐；不能仅保护目标却放行原名称。
                return Err(format!(
                    "Cannot safely pin symlinked write deny in Phase 5a: {raw}"
                ));
            }
            if !real.starts_with("/dev/")
                && (under_any(&real, &writes)
                    || writes.iter().any(|w| is_at_or_under(w, &real))
                    || (read.keys().any(|d| is_at_or_under(&real, d))
                        && !allows.iter().any(|a| is_at_or_under(&real, a))))
            {
                canonical_write_denies.insert(real);
            }
        }
        let mut sorted = canonical_write_denies.into_iter().collect::<Vec<_>>();
        sorted.sort_by_key(String::len);
        for deny in &sorted {
            if under_any(deny, &denied_write_dirs) {
                continue;
            }
            // tmpfs 也可写，denyWrite 仍须生效；只是不能重新绑定宿主目录，
            // 否则会把 denyRead 隐藏的内容重新带回。
            let hidden = read.keys().any(|d| is_at_or_under(deny, d))
                && !allows.iter().any(|a| is_at_or_under(deny, a));
            let exists = Path::new(deny).exists();
            let dest = if exists {
                deny.clone()
            } else {
                first_missing(deny)?
            };
            if under_any(&dest, &denied_write_dirs) {
                continue;
            }
            let directory = Path::new(&dest).is_dir()
                || sorted
                    .iter()
                    .any(|s| s != &dest && is_at_or_under(s, &dest));
            if !exists {
                plan.placeholders.push(PathBuf::from(&dest));
            }
            let source = if hidden && !directory && exists {
                // 读拒绝的 mask 不得被写拒绝重新暴露。
                "/dev/null".into()
            } else if hidden && directory {
                plan.empty.path().to_string_lossy().into_owned()
            } else if Path::new(&dest).is_dir() {
                dest.clone()
            } else if !hidden && exists {
                // 写拒绝保留原文件内容；不能用 nodev 上不可读的字符设备替代。
                dest.clone()
            } else if directory {
                plan.empty.path().to_string_lossy().into_owned()
            } else {
                plan.empty_file.path().to_string_lossy().into_owned()
            };
            if directory {
                denied_write_dirs.push(dest.clone());
            }
            mounts.insert(dest.clone(), Mount::bind(&source, &dest, false));
            // denyWrite 不能通过重新绑定父目录撤销已有的 read mask。
            // 子 write carve-out 保留可读，但不再 writable。
            for (p, mount) in &mut mounts {
                if p != &dest && is_at_or_under(p, &dest) {
                    if mount.flag == "--bind" {
                        mount.flag = "--ro-bind";
                    } else if mount.flag == "--tmpfs" {
                        plan.read_only_tmpfs.insert(p.clone());
                    }
                }
            }
        }
        // CA 私钥及凭证 deny 不允许被 filesystem.disabled/allowRead 取消。
        for raw in protected {
            let real = resolver.real(raw)?;
            if Path::new(&real).exists() {
                mounts.insert(
                    real.clone(),
                    if Path::new(&real).is_dir() {
                        plan.read_only_tmpfs.insert(real.clone());
                        Mount::hidden(&real)
                    } else {
                        Mount::bind("/dev/null", &real, false)
                    },
                );
            }
        }
        // 即使 /tmp 可写，占位源也不能被沙箱改写或替换。
        let source_dir = plan.empty_file.path().parent().expect("占位文件目录");
        let source_dir = source_dir.to_string_lossy().into_owned();
        mounts.insert(
            source_dir.clone(),
            Mount::bind(&source_dir, &source_dir, false),
        );
        let seeds = mounts
            .values()
            .filter(|m| m.flag != "--bind")
            .map(|m| m.dest.clone())
            .collect::<Vec<_>>();
        let mut pins = BTreeMap::<String, Mount>::new();
        let mut covers = BTreeSet::new();
        let root_writable = writes.iter().any(|w| w == "/");
        for seed in seeds {
            if root_writable && KERNEL.iter().any(|k| is_at_or_under(&seed, k)) {
                continue;
            }
            for ancestor in path::proper_ancestors(&seed) {
                if read.keys().any(|d| is_at_or_under(&ancestor, d)) {
                    continue;
                }
                if ancestor == "/" || !under_any(&ancestor, &writes) {
                    break;
                }
                if KERNEL.iter().any(|k| is_at_or_under(&ancestor, k)) {
                    continue;
                }
                if Path::new(&ancestor).is_dir()
                    && (!mounts.contains_key(&ancestor) || root_writable)
                {
                    if root_writable && Path::new(&ancestor).parent() == Some(Path::new("/")) {
                        covers.insert(ancestor.clone());
                    } else {
                        pins.insert(ancestor.clone(), Mount::bind(&ancestor, &ancestor, false));
                    }
                }
            }
        }
        let root = mounts.remove("/").expect("根挂载已规划");
        let by_depth = |a: &Mount, b: &Mount| {
            a.dest
                .split('/')
                .count()
                .cmp(&b.dest.split('/').count())
                .then(a.dest.cmp(&b.dest))
        };
        let mut pin_mounts = pins.into_values().collect::<Vec<_>>();
        pin_mounts.sort_by(by_depth);
        let mut rest = mounts.into_values().collect::<Vec<_>>();
        rest.sort_by(by_depth);
        // pins 先发出，随后 allowWrite 的递归 bind 将目录可见性恢复为 writable，
        // 内核仍禁止 rename 那些已被 bind 的 dentry。
        if root_writable {
            // '/' 的 recursive bind 会埋掉先前的 pins；放在它后面，再以顶层
            // writable cover 恢复可见性。此特殊形状沿用 TS 的重复 self-bind。
            for cover in covers {
                pin_mounts.push(Mount::bind(&cover, &cover, true));
            }
        }
        plan.mounts.push(root);
        plan.mounts.extend(pin_mounts);
        plan.mounts.extend(rest);
        // 强制凭证目录 mask 的子挂载不能把原内容重新带回来。
        for raw in protected {
            let real = resolver.real(raw)?;
            plan.mounts
                .retain(|m| m.dest == real || !is_at_or_under(&m.dest, &real));
        }
        Ok(plan)
    }
}
