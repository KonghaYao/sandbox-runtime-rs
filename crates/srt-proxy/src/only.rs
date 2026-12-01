//! 独立代理生命周期；不加载本地配置，也不启动沙箱。
use crate::{
    PolicyState,
    decider::Decider,
    inherited::{FdStream, duplicate},
};
use std::{io, os::fd::AsRawFd, sync::Arc, time::Duration};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, UnixListener},
    task::JoinSet,
};

pub enum Listen {
    Fd(i32),
    Address(String, u16),
}
pub struct Options {
    pub listen: Listen,
    pub decider_in: i32,
    pub decider_out: i32,
    pub lifeline: Option<i32>,
    pub ca: Option<i32>,
    pub strip_response_headers: Vec<String>,
    pub plaintext_header_set: bool,
    pub debug: bool,
}

pub fn run(options: Options) -> i32 {
    let mut signals = nix::sys::signal::SigSet::empty();
    signals.add(nix::sys::signal::Signal::SIGTERM);
    let _ = signals.thread_block();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("srt proxy: stopped (start failed: {e})");
            return 1;
        }
    };
    let debug = options.debug;
    match runtime.block_on(start(options)) {
        Ok((why, code)) => {
            if debug {
                eprintln!("[SandboxDebug] [proxy-only] shutting down: {why}");
            }
            eprintln!("srt proxy: stopped ({why})");
            code
        }
        Err(e) => {
            eprintln!("srt proxy: {e}");
            2
        }
    }
}
enum Listener {
    Tcp(TcpListener),
    Unix(UnixListener),
}
impl Listener {
    async fn open(listen: &Listen) -> io::Result<Self> {
        match listen {
            Listen::Address(host, port) => Ok(Self::Tcp(
                TcpListener::bind((if host.is_empty() { "0.0.0.0" } else { host }, *port)).await?,
            )),
            Listen::Fd(fd) => {
                let fd = duplicate(*fd)?;
                let addr = nix::sys::socket::getsockname::<nix::sys::socket::SockaddrStorage>(
                    fd.as_raw_fd(),
                )?;
                nix::fcntl::fcntl(
                    fd.as_raw_fd(),
                    nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK),
                )?;
                if addr.as_unix_addr().is_some() {
                    Ok(Self::Unix(UnixListener::from_std(
                        std::os::unix::net::UnixListener::from(fd),
                    )?))
                } else {
                    Ok(Self::Tcp(TcpListener::from_std(
                        std::net::TcpListener::from(fd),
                    )?))
                }
            }
        }
    }
    async fn accept(&self) -> io::Result<crate::http::Stream> {
        match self {
            Self::Tcp(l) => Ok(Box::new(l.accept().await?.0)),
            Self::Unix(l) => Ok(Box::new(l.accept().await?.0)),
        }
    }
}
async fn lifeline(fd: Option<i32>) -> String {
    let Some(fd) = fd else {
        return std::future::pending().await;
    };
    let mut stream = match FdStream::open(fd) {
        Ok(s) => s,
        Err(_) => return "lifeline error".into(),
    };
    let mut buf = [0; 1024];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => return "lifeline closed".into(),
            Ok(_) => {}
            Err(_) => return "lifeline error".into(),
        }
    }
}
async fn termination() -> String {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut signals = nix::sys::signal::SigSet::empty();
        signals.add(nix::sys::signal::Signal::SIGTERM);
        let _ = signals.wait();
        let _ = tx.send(());
    });
    let _ = rx.await;
    "SIGTERM".into()
}
async fn rss() {
    let every = std::env::var("SRT_PROXY_REPORT_RSS_MS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| *n > 0);
    let Some(every) = every else { return };
    loop {
        tokio::time::sleep(Duration::from_millis(every)).await;
        #[cfg(target_os = "linux")]
        if let Ok(stat) = std::fs::read_to_string("/proc/self/statm") {
            if let Some(pages) = stat
                .split_whitespace()
                .nth(1)
                .and_then(|n| n.parse::<u64>().ok())
            {
                let size = nix::unistd::sysconf(nix::unistd::SysconfVar::PAGE_SIZE)
                    .ok()
                    .flatten()
                    .unwrap_or(4096) as u64;
                eprintln!("srt-proxy rss {}", pages * size);
            }
        }
        #[cfg(target_os = "macos")]
        if let Ok(out) = std::process::Command::new("/bin/ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
        {
            if let Some(kib) = std::str::from_utf8(&out.stdout)
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
            {
                eprintln!("srt-proxy rss {}", kib * 1024);
            }
        }
    }
}
async fn start(options: Options) -> io::Result<(String, i32)> {
    let input = FdStream::open(options.decider_in)?;
    let output = FdStream::open(options.decider_out)?;
    let (decider, hello) = Decider::start(input, output);
    let mut dead = decider.subscribe();
    let life = lifeline(options.lifeline);
    tokio::pin!(life);
    let signal = termination();
    tokio::pin!(signal);
    tokio::spawn(rss());
    let hello = tokio::select! {
        result = hello => match result {
            Ok(Ok(v)) => v,
            Ok(Err(why)) => return Err(io::Error::other(why)),
            Err(_) => return Err(io::Error::other(format!("decider unavailable: {}", dead.borrow().as_deref().unwrap_or("closed")))),
        },
        why = &mut life => return Ok((why, 0)),
        why = &mut signal => return Ok((why, 0)),
    };
    let mut policy = PolicyState::new(serde_json::json!({"network": {
        "allowedDomains": hello["allowedDomains"], "deniedDomains": hello["deniedDomains"],
        "deniedResolvedAddresses": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"],
        "requireHostMatch": true, "refuseOpaqueTunnels": true
    }}));
    if let Some(fd) = options.ca {
        let copy = duplicate(fd)?;
        let mut pem = String::new();
        if nix::sys::stat::fstat(copy.as_raw_fd())?.st_mode & nix::sys::stat::SFlag::S_IFMT.bits()
            == nix::sys::stat::SFlag::S_IFREG.bits()
        {
            std::io::Read::read_to_string(&mut std::fs::File::from(copy), &mut pem)?;
        } else {
            let mut stream = FdStream::open(fd)?;
            tokio::select! {
                result = stream.read_to_string(&mut pem) => { result?; },
                why = &mut life => return Ok((why, 0)),
                why = &mut signal => return Ok((why, 0)),
                _ = dead.changed() => return Ok((format!("decider: {}", dead.borrow().as_deref().unwrap_or("closed")), 0)),
            }
        }
        policy.ca = Some(Arc::new(crate::mitm::MitmCa::from_pem(&pem)?));
    }
    policy.external = Some(Arc::clone(&decider));
    policy.strip_response_headers = options.strip_response_headers;
    policy.plaintext_header_set = options.plaintext_header_set;
    let state = Arc::new(policy);
    let listener = match Listener::open(&options.listen).await {
        Ok(l) => l,
        Err(e) => {
            let message = match &options.listen {
                Listen::Address(host, port) if e.kind() == io::ErrorKind::AddrInUse => {
                    format!("listen EADDRINUSE: address already in use {host}:{port}")
                }
                Listen::Fd(_) => "listen EINVAL: invalid argument ::".into(),
                _ => format!("listen {e}"),
            };
            return Err(io::Error::other(message));
        }
    };
    match &options.listen {
        Listen::Fd(fd) => eprintln!("srt proxy: serving fd {fd}"),
        Listen::Address(_, _) => {
            if let Listener::Tcp(l) = &listener {
                let a = l.local_addr()?;
                eprintln!("srt proxy: serving {}:{}", a.ip(), a.port());
            }
        }
    }
    let mut tasks = JoinSet::new();
    let why = loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(socket) => { let state = Arc::clone(&state); tasks.spawn(async move { let _ = crate::http::serve_only(socket, state).await; }); }
                Err(e) => break format!("listener: {e}"),
            },
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            _ = dead.changed() => break format!("decider: {}", dead.borrow().as_deref().unwrap_or("closed")),
            why = &mut life => break why,
            why = &mut signal => break why,
        }
    };
    drop(listener);
    decider.die("closed");
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    tasks.abort_all();
    Ok((why, 0))
}
