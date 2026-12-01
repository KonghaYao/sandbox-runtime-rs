use nix::{
    poll::{PollFd, PollFlags, poll},
    unistd::read,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

pub struct Control {
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl Control {
    pub fn start(fd: i32, state: Option<Arc<srt_proxy::PolicyState>>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let worker = std::thread::spawn(move || {
            let mut pending = Vec::new();
            while !stopping.load(Ordering::Relaxed) {
                let mut fds = [PollFd::new(fd, PollFlags::POLLIN)];
                match poll(&mut fds, 100) {
                    Ok(0) => continue,
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(_) => break,
                    _ => {}
                }
                let mut bytes = [0; 4096];
                match read(fd, &mut bytes) {
                    Ok(0) => {
                        if !pending.is_empty() {
                            apply(fd, &pending, state.as_deref());
                        }
                        break;
                    }
                    Ok(n) => {
                        pending.extend_from_slice(&bytes[..n]);
                        while let Some(end) = pending.iter().position(|b| *b == b'\n') {
                            apply(fd, &pending[..end], state.as_deref());
                            pending.drain(..=end);
                        }
                        // 超大控制行不保存在内存中，也不打印内容（可能包含凭证）。
                        if pending.len() > 1024 * 1024 {
                            invalid(fd);
                            break;
                        }
                    }
                    Err(nix::errno::Errno::EINTR) => {}
                    Err(_) => {
                        eprintln!(
                            "Error reading control fd {fd}: read failed. The control channel is closed; no further updates will be applied."
                        );
                        break;
                    }
                }
            }
        });
        Self {
            stop,
            worker: Some(worker),
        }
    }
}
fn invalid(fd: i32) {
    eprintln!("Invalid config on control fd {fd}: ignored, previous config still in force");
}
fn apply(fd: i32, line: &[u8], state: Option<&srt_proxy::PolicyState>) {
    let line = String::from_utf8_lossy(line);
    if line.trim().is_empty() {
        return;
    }
    let input = serde_json::from_str(&line).ok();
    let config = input
        .filter(|v| super::backend::unsupported(v).is_none())
        .filter(|config| state.is_none_or(|state| state.accepts_tls_update(config)))
        .and_then(|v| srt_core::config::validate(&v).ok());
    match config {
        Some(config) => {
            if let Some(state) = state {
                state.update(config);
            }
        }
        None => invalid(fd),
    }
}
impl Drop for Control {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
