#![deny(unsafe_code)]

mod budget;
pub mod credential;
pub mod decider;
mod http;
mod inherited;
pub mod mitm;
pub mod only;
mod policy;
pub mod sigv4;
mod socks;
pub mod source;
mod substitution;
mod tunnel;

pub use policy::{PolicyState, canonical_host};
use std::{
    fs, io, io::Read, os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc, time::Duration,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixListener, UnixStream},
    runtime::Runtime,
    task::JoinSet,
};

// 不派生 Debug：会话 token 只能进入子进程代理环境，不能进入日志。
pub struct Proxy {
    runtime: Option<Runtime>,
    directory: TempDir,
    pub port: u16,
    pub token: String,
    pub state: Arc<PolicyState>,
}
impl Proxy {
    pub fn start(config: serde_json::Value) -> io::Result<Self> {
        Self::start_with(config, None)
    }
    pub fn start_with(
        config: serde_json::Value,
        source: Option<source::SourcePolicy>,
    ) -> io::Result<Self> {
        if (config.pointer("/credentials/source").is_some()
            || config.pointer("/network/tlsTerminate/caKeyDir").is_some())
            && srt_core::config::validate(&config).is_err()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "credentials.source invalid configuration",
            ));
        }
        let source = match (source, config.pointer("/credentials/source")) {
            (Some(source), _) => source,
            (None, Some(options)) => source::read_fd(
                options["fd"].as_i64().unwrap_or(-1) as i32,
                &config,
                Duration::from_millis(options["timeoutMs"].as_u64().unwrap_or(5000)),
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
            (None, None) => source::SourcePolicy::default(),
        };
        if (!source.is_empty() || config.pointer("/credentials/source").is_some())
            && !source.matches_config(&config)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "credentials.source policy/config mismatch",
            ));
        }
        let mut policy = PolicyState::new(config.clone());
        let mut credentials = credential::Credentials::build(&config, &std::env::vars().collect())
            .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
        credentials.install_source_fakes(&source);
        policy.credentials = Arc::new(credentials);
        policy.source = Arc::new(source);
        if config.pointer("/network/tlsTerminate").is_some() {
            policy.ca = Some(Arc::new(mitm::MitmCa::create_checked(&config)?));
        }
        let mut random = [0; 16];
        fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
        let token = random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let directory = tempfile::Builder::new()
            .prefix("srt-proxy-")
            .tempdir_in("/tmp")?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let state = Arc::new(policy);
        let http_path = directory.path().join("http.sock");
        let socks_path = directory.path().join("socks.sock");
        let port = runtime.block_on(async {
            let http = UnixListener::bind(&http_path)?;
            let socks = UnixListener::bind(&socks_path)?;
            for p in [&http_path, &socks_path] {
                fs::set_permissions(p, fs::Permissions::from_mode(0o600))?;
            }
            let mux = TcpListener::bind("127.0.0.1:0").await?;
            let port = mux.local_addr()?.port();
            tokio::spawn(backends(http, socks, Arc::clone(&state), token.clone()));
            tokio::spawn(frontend(mux, http_path, socks_path));
            Ok::<_, io::Error>(port)
        })?;
        Ok(Self {
            runtime: Some(runtime),
            directory,
            port,
            token,
            state,
        })
    }
    pub fn ca(&self) -> Option<&mitm::MitmCa> {
        self.state.ca.as_deref()
    }
    pub fn socket_directory(&self) -> &std::path::Path {
        self.directory.path()
    }
}
impl Drop for Proxy {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(Duration::from_secs(1));
        }
        // TempDir 在 runtime 关闭后删除，所有连接任务与监听已取消。
    }
}
async fn backends(http: UnixListener, socks: UnixListener, state: Arc<PolicyState>, token: String) {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            result = http.accept() => match result {
                Ok((socket, _)) => { let state = Arc::clone(&state); let token = token.clone(); tasks.spawn(async move { let _ = http::serve(socket, state, &token).await; }); }
                Err(_) => break,
            },
            result = socks.accept() => match result {
                Ok((socket, _)) => { let state = Arc::clone(&state); let token = token.clone(); tasks.spawn(async move { let _ = socks::serve(socket, state, &token).await; }); }
                Err(_) => break,
            },
            _ = tasks.join_next(), if !tasks.is_empty() => {},
        }
    }
}
async fn frontend(listener: TcpListener, http: PathBuf, socks: PathBuf) {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((client, _)) => {
                    let http = http.clone(); let socks = socks.clone();
                    tasks.spawn(async move { let _ = dispatch(client, http, socks).await; });
                },
                Err(_) => break,
            },
            _ = tasks.join_next(), if !tasks.is_empty() => {},
        }
    }
}
async fn dispatch(mut client: TcpStream, http: PathBuf, socks: PathBuf) -> io::Result<()> {
    let mut first = [0];
    if !matches!(
        tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut first)).await,
        Ok(Ok(_))
    ) {
        return Ok(());
    }
    let backend = if matches!(first[0], 4 | 5) {
        socks
    } else {
        http
    };
    match UnixStream::connect(backend).await {
        Ok(mut stream) => {
            stream.write_all(&first).await?;
            tokio::io::copy_bidirectional(&mut client, &mut stream).await?;
        }
        Err(e) => {
            let code = srt_core::config::loader::errno_name(&e);
            client.write_all(format!("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\nmux backend dial failed ({code})\n").as_bytes()).await?;
            client.shutdown().await?;
            // 先发 FIN 再限时排空输入，避免带未读请求直接 drop 产生 RST，吞掉 502。
            let _ = tokio::time::timeout(
                Duration::from_secs(1),
                tokio::io::copy(&mut client, &mut tokio::io::sink()),
            )
            .await;
        }
    }
    Ok(())
}
