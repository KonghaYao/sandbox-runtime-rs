use nix::{
    errno::Errno,
    sys::wait::{WaitPidFlag, WaitStatus, waitpid},
    unistd::Pid,
};

// 容器的 PID 1 未必回收孤儿；CLI 接管自己派生的 bwrap/socat 后代。
// manager 必须在启动任何桥之前创建，并让它在所有 Child 资源之后析构。
pub struct ProcessReaper;
#[allow(unsafe_code)]
fn enable_subreaper() -> Result<(), String> {
    // SAFETY: PR_SET_CHILD_SUBREAPER 只读整数参数，不传入或解引用指针；
    // 此调用在 manager 启动任何子进程前完成。nix 0.26 未封装这个 prctl。
    if unsafe { nix::libc::prctl(nix::libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } == 0 {
        Ok(())
    } else {
        Err("Failed to prepare sandbox child reaper".into())
    }
}
impl ProcessReaper {
    pub fn new() -> Result<Self, String> {
        enable_subreaper()?;
        Ok(Self)
    }
}
impl Drop for ProcessReaper {
    fn drop(&mut self) {
        let start = std::time::Instant::now();
        loop {
            match waitpid(Pid::from_raw(-1), Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::StillAlive)
                    if start.elapsed() < std::time::Duration::from_millis(300) =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(5))
                }
                Ok(WaitStatus::StillAlive) | Err(Errno::ECHILD) => break,
                Ok(_) | Err(Errno::EINTR) => continue,
                Err(_) => break,
            }
        }
    }
}
