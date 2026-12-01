use crate::{PolicyState, canonical_host, policy::DialError};
#[cfg(test)]
#[path = "http_tests.rs"]
mod tests;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{io, sync::Arc};
use tokio::{
    io::{
        AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
        BufReader,
    },
    net::UnixStream,
};

pub(crate) type Headers = Vec<(String, Vec<u8>)>;
const ALLOWLIST: &str = "Connection blocked by network allowlist";
const HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP framing")
}
async fn head<R: AsyncBufRead + Unpin>(read: &mut R) -> io::Result<Vec<u8>> {
    head_limit(read, 16384).await
}
async fn head_limit<R: AsyncBufRead + Unpin>(read: &mut R, limit: usize) -> io::Result<Vec<u8>> {
    let mut result = Vec::new();
    loop {
        let line = line(read, limit).await?;
        if line.is_empty() && result.is_empty() {
            return Ok(result);
        }
        if !line.ends_with(b"\r\n") {
            return Err(invalid());
        }
        result.extend_from_slice(&line);
        if result.len() > limit {
            return Err(invalid());
        }
        if line == b"\r\n" {
            return Ok(result);
        }
    }
}
async fn only_head(
    read: &mut (dyn AsyncBufRead + Unpin + Send),
    budget: &crate::budget::Budget,
) -> io::Result<(Vec<u8>, Vec<crate::budget::Reservation>)> {
    let mut out = Vec::new();
    let mut reservations = Vec::new();
    loop {
        let chunk = read.fill_buf().await?;
        if chunk.is_empty() {
            return Ok((out, reservations));
        }
        let n = chunk
            .iter()
            .position(|b| *b == b'\n')
            .map_or(chunk.len(), |n| n + 1);
        let needed = out.len() + n;
        if needed > 2 << 20 {
            return Err(invalid());
        }
        if needed > out.capacity() {
            let capacity = needed.next_power_of_two();
            // 同时覆盖后续解析得到的头、JSON 与转发头副本。
            reservations.push(
                budget
                    .reserve(4 * (capacity - out.capacity()))
                    .map_err(io::Error::other)?,
            );
            out.reserve_exact(capacity - out.len());
        }
        out.extend_from_slice(&chunk[..n]);
        read.consume(n);
        if out.ends_with(b"\n") && !out.ends_with(b"\r\n") {
            return Err(invalid());
        }
        if out.ends_with(b"\r\n\r\n") || out == b"\r\n" {
            return Ok((out, reservations));
        }
    }
}

async fn line<R: AsyncBufRead + Unpin>(read: &mut R, max: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let chunk = read.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(out);
        }
        let n = chunk
            .iter()
            .position(|b| *b == b'\n')
            .map_or(chunk.len(), |n| n + 1);
        if out.len() + n > max {
            return Err(invalid());
        }
        let end = chunk[n - 1] == b'\n';
        out.extend_from_slice(&chunk[..n]);
        read.consume(n);
        if end {
            return Ok(out);
        }
    }
}
fn headers(input: &[httparse::Header<'_>]) -> Headers {
    let mut out: Headers = Vec::new();
    for header in input {
        let name = header.name.to_lowercase();
        if let Some((_, value)) = out.iter_mut().find(|(key, _)| *key == name) {
            if name == "set-cookie" {
                out.push((name, header.value.to_vec()));
            } else if ![
                "age",
                "authorization",
                "content-length",
                "content-type",
                "etag",
                "expires",
                "from",
                "host",
                "if-modified-since",
                "if-unmodified-since",
                "last-modified",
                "location",
                "max-forwards",
                "proxy-authorization",
                "referer",
                "retry-after",
                "server",
                "user-agent",
            ]
            .contains(&name.as_str())
            {
                value.extend_from_slice(if name == "cookie" { b"; " } else { b", " });
                value.extend_from_slice(header.value);
            }
        } else {
            out.push((name, header.value.to_vec()));
        }
    }
    out
}
pub(crate) fn get<'a>(headers: &'a Headers, key: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == key)
        .and_then(|(_, v)| std::str::from_utf8(v).ok())
}
fn clean(headers: &Headers) -> Headers {
    let extra = get(headers, "connection")
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().to_lowercase())
        .collect::<Vec<_>>();
    headers
        .iter()
        .filter(|(k, _)| !HOP.contains(&k.as_str()) && !extra.contains(k))
        .cloned()
        .collect()
}
fn auth(headers: &Headers, token: &str) -> bool {
    let Some((kind, text)) =
        get(headers, "proxy-authorization").and_then(|s| s.split_once(char::is_whitespace))
    else {
        return false;
    };
    if !kind.eq_ignore_ascii_case("basic") {
        return false;
    }
    let Ok(decoded) = STANDARD.decode(text.trim()) else {
        return false;
    };
    let Some(sep) = decoded.iter().position(|b| *b == b':') else {
        return false;
    };
    sep > 0 && decoded[sep + 1..] == *token.as_bytes()
}
#[derive(Clone, Copy)]
enum Body {
    Empty,
    Length(u64),
    Chunked,
    DecodedChunked,
    Eof,
}
fn framing(headers: &Headers, response: bool) -> io::Result<Body> {
    let lengths = headers
        .iter()
        .filter(|(k, _)| k == "content-length")
        .collect::<Vec<_>>();
    let transfers = headers
        .iter()
        .filter(|(k, _)| k == "transfer-encoding")
        .collect::<Vec<_>>();
    if lengths.len() > 1 || transfers.len() > 1 || (!lengths.is_empty() && !transfers.is_empty()) {
        return Err(invalid());
    }
    if let Some(te) = get(headers, "transfer-encoding") {
        if !te.eq_ignore_ascii_case("chunked") {
            return Err(invalid());
        }
        return Ok(Body::Chunked);
    }
    if let Some(n) = get(headers, "content-length") {
        if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        return Ok(Body::Length(n.parse().map_err(|_| invalid())?));
    }
    Ok(if response { Body::Eof } else { Body::Empty })
}
async fn write_headers<W: AsyncWrite + Unpin>(
    write: &mut W,
    first: &str,
    headers: &Headers,
    body: Body,
    close: bool,
) -> io::Result<()> {
    write.write_all(first.as_bytes()).await?;
    for (name, value) in headers {
        write.write_all(name.as_bytes()).await?;
        write.write_all(b": ").await?;
        write.write_all(value).await?;
        write.write_all(b"\r\n").await?;
    }
    if matches!(body, Body::Chunked) {
        write.write_all(b"transfer-encoding: chunked\r\n").await?;
    }
    write
        .write_all(if close {
            b"Connection: close\r\n\r\n"
        } else {
            b"Connection: keep-alive\r\n\r\n"
        })
        .await
}
async fn exact<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    read: &mut R,
    write: &mut W,
    length: u64,
) -> io::Result<()> {
    let n = tokio::io::copy(&mut read.take(length), write).await?;
    if n != length {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }
    Ok(())
}
async fn body<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    read: &mut R,
    write: &mut W,
    mode: Body,
) -> io::Result<()> {
    match mode {
        Body::Empty => {}
        Body::Length(n) => exact(read, write, n).await?,
        Body::Eof => {
            tokio::io::copy(read, write).await?;
        }
        Body::Chunked | Body::DecodedChunked => loop {
            let size = line(read, 8192).await?;
            if !size.ends_with(b"\r\n") {
                return Err(invalid());
            }
            let text = std::str::from_utf8(&size[..size.len() - 2]).map_err(|_| invalid())?;
            let digits = text.split(';').next().ok_or_else(invalid)?;
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid());
            }
            let n = u64::from_str_radix(digits, 16).map_err(|_| invalid())?;
            if n == 0 {
                let mut total = 0;
                loop {
                    let trailer = line(read, 16384).await?;
                    total += trailer.len();
                    if total > 16384 || !trailer.ends_with(b"\r\n") {
                        return Err(invalid());
                    }
                    if trailer == b"\r\n" {
                        break;
                    }
                }
                if matches!(mode, Body::Chunked) {
                    write.write_all(b"0\r\n\r\n").await?;
                }
                break;
            }
            if matches!(mode, Body::Chunked) {
                write.write_all(format!("{n:x}\r\n").as_bytes()).await?;
            }
            exact(read, write, n).await?;
            let mut crlf = [0; 2];
            read.read_exact(&mut crlf).await?;
            if crlf != *b"\r\n" {
                return Err(invalid());
            }
            if matches!(mode, Body::Chunked) {
                write.write_all(&crlf).await?;
            }
        },
    }
    write.flush().await
}
async fn response<W: AsyncWrite + Unpin>(
    write: &mut W,
    code: u16,
    reason: &str,
    text: &str,
    raw: bool,
    mark: Option<&str>,
) -> io::Result<()> {
    let mut result = format!("HTTP/1.1 {code} {reason}\r\n");
    if code == 407 {
        result.push_str("Proxy-Authenticate: Basic realm=\"srt\"\r\n");
    }
    if !text.is_empty() {
        result.push_str("Content-Type: text/plain\r\n");
    }
    if let Some(mark) = mark {
        result.push_str(&format!("X-Proxy-Error: {mark}\r\n"));
    }
    let body = if raw || text.is_empty() || code == 502 {
        text.to_owned()
    } else {
        format!("{text}\n")
    };
    if raw {
        result.push_str("\r\n");
        result.push_str(&body);
    } else {
        result.push_str(&format!(
            "Date: {}\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n",
            httpdate::fmt_http_date(std::time::SystemTime::now())
        ));
        if !body.is_empty() {
            result.push_str(&format!("{:x}\r\n{body}\r\n", body.len()));
        }
        result.push_str("0\r\n\r\n");
    }
    write.write_all(result.as_bytes()).await
}
async fn denied<W: AsyncWrite + Unpin>(
    write: &mut W,
    text: &str,
    phrase: &str,
    raw: bool,
    mark: &str,
) -> io::Result<()> {
    let phrase = srt_core::attribution::sanitize_denial_reason(phrase)
        .chars()
        .map(|c| if c.is_ascii() { c } else { '?' })
        .collect::<String>();
    response(write, 403, &phrase, text, raw, Some(mark)).await
}
fn authority(host: &str, port: u16, default: u16) -> String {
    let h = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == default {
        h
    } else {
        format!("{h}:{port}")
    }
}
fn connect_target(target: &str) -> Option<(String, u16)> {
    let url = url::Url::parse(&format!("http://{target}/")).ok()?;
    if target.contains(['/', '?', '#', '@']) {
        return None;
    }
    let host = canonical_host(url.host_str()?)?;
    // URL 会去掉默认 80，因此使用显式 authority 的端口。
    let port = target.rsplit_once(':')?.1.parse::<u16>().ok()?;
    (port != 0).then_some((host, port))
}
fn redact(url: &str) -> String {
    url.find(['?', '#'])
        .map_or_else(|| url.to_owned(), |i| format!("{}…", &url[..=i]))
}
pub(crate) trait IoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> IoStream for T {}
pub(crate) type Stream = Box<dyn IoStream>;

struct BufferedIo {
    read: Box<dyn AsyncRead + Unpin + Send>,
    write: tokio::io::WriteHalf<Stream>,
}
impl AsyncRead for BufferedIo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.read).poll_read(cx, buf)
    }
}
impl AsyncWrite for BufferedIo {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.write).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.write).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

struct Replay {
    raw: Option<io::Cursor<Vec<u8>>>,
    budget: Option<crate::budget::Reservation>,
    next: Box<dyn AsyncBufRead + Unpin + Send>,
}
impl AsyncRead for Replay {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if let Some(raw) = &mut self.raw {
            let n = std::io::Read::read(raw, buf.initialize_unfilled())?;
            buf.advance(n);
            if raw.position() as usize == raw.get_ref().len() {
                self.raw = None;
                self.budget = None;
            }
            if n > 0 {
                return std::task::Poll::Ready(Ok(()));
            }
        }
        std::pin::Pin::new(&mut self.next).poll_read(cx, buf)
    }
}

pub async fn serve(socket: UnixStream, state: Arc<PolicyState>, token: &str) -> io::Result<()> {
    crate::policy::COMMAND
        .scope(
            std::cell::RefCell::new(None),
            serve_inner(Box::new(socket), state, token),
        )
        .await
}
tokio::task_local! { static ONLY_CLOSE: std::cell::Cell<bool>; }
pub(crate) async fn serve_only(socket: Stream, state: Arc<PolicyState>) -> io::Result<()> {
    ONLY_CLOSE
        .scope(
            std::cell::Cell::new(false),
            crate::policy::COMMAND.scope(
                std::cell::RefCell::new(None),
                async {
                    let watchdog = Arc::new(crate::tunnel::Watchdog::default());
                    tokio::select! {
                        result = serve_inner_with_watchdog(socket, state, "", Some(Arc::clone(&watchdog))) => result,
                        _ = watchdog.expired() => Ok(()),
                    }
                },
            ),
        )
        .await
}
async fn serve_inner(socket: Stream, state: Arc<PolicyState>, token: &str) -> io::Result<()> {
    serve_inner_with_watchdog(socket, state, token, None).await
}
async fn serve_inner_with_watchdog(
    socket: Stream,
    state: Arc<PolicyState>,
    token: &str,
    watchdog: Option<Arc<crate::tunnel::Watchdog>>,
) -> io::Result<()> {
    let only = state.external.is_some();
    let _connection_budget = if let Some(decider) = &state.external {
        match decider.budget.reserve(64 << 10) {
            Ok(reservation) => Some(reservation),
            Err(why) => {
                let mut socket = socket;
                return only_response(&mut socket, 503, &why, "decider_unavailable", true).await;
            }
        }
    } else {
        None
    };
    let (read, mut write) = tokio::io::split(socket);
    let mut read: Box<dyn AsyncBufRead + Unpin + Send> = Box::new(BufReader::new(read));
    let mut terminated: Option<(String, u16, Option<String>)> = None;
    let mut _slot = None;
    loop {
        let result = if let Some(decider) = &state.external {
            only_head(read.as_mut(), &decider.budget).await
        } else {
            head_limit(&mut read, 16384)
                .await
                .map(|bytes| (bytes, Vec::new()))
        };
        let (bytes, _head_budget) = match result {
            Ok((b, _)) if b.is_empty() => return Ok(()),
            Ok(result) => result,
            Err(e) if only && e.to_string() == crate::budget::EXHAUSTED => {
                return only_response(
                    &mut write,
                    503,
                    crate::budget::EXHAUSTED,
                    "decider_unavailable",
                    true,
                )
                .await;
            }
            Err(_) if only => return only_response(&mut write, 400, "", "bad_request", true).await,
            Err(_) => return response(&mut write, 400, "Bad Request", "", true, None).await,
        };
        if terminated.is_some() {
            if let Some(watchdog) = &watchdog {
                watchdog.active();
            }
        }
        let mut slots = vec![httparse::EMPTY_HEADER; if only { 4096 } else { 128 }];
        let mut request = httparse::Request::new(&mut slots);
        if !matches!(request.parse(&bytes), Ok(httparse::Status::Complete(_))) {
            if only {
                return only_response(&mut write, 400, "", "bad_request", true).await;
            }
            return response(&mut write, 400, "Bad Request", "", true, None).await;
        }
        let method = request.method.ok_or_else(invalid)?.to_owned();
        let target = request.path.ok_or_else(invalid)?.to_owned();
        let raw_headers = request
            .headers
            .iter()
            .map(|h| (h.name.to_lowercase(), h.value.to_vec()))
            .collect::<Headers>();
        let mode = match framing(&raw_headers, false) {
            Ok(mode) => mode,
            Err(_) => {
                return write
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    .await;
            }
        };
        let h = headers(request.headers);
        if only {
            ONLY_CLOSE.with(|c| {
                c.set(
                    request.version == Some(0)
                        || get(&h, "connection").is_some_and(|v| {
                            v.split(',').any(|s| s.trim().eq_ignore_ascii_case("close"))
                        }),
                )
            });
        }
        if request.version == Some(1) && !h.iter().any(|(k, _)| k == "host") {
            if only {
                return only_response(
                    &mut write,
                    400,
                    "HTTP/1.1 request without a Host header",
                    "bad_request",
                    false,
                )
                .await;
            }
            if terminated.is_some() {
                return response(
                    &mut write,
                    400,
                    "Bad Request",
                    "HTTP/1.1 request without a Host header",
                    false,
                    Some("blocked-by-sandbox-runtime"),
                )
                .await;
            }
            return write.write_all(format!("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nDate: {}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", httpdate::fmt_http_date(std::time::SystemTime::now())).as_bytes()).await;
        }
        let tunnel = method == "CONNECT";
        let crl = state.ca.as_ref().filter(|_| {
            !only
                && terminated.is_none()
                && method == "GET"
                && url::Url::parse(&target)
                    .or_else(|_| url::Url::parse("http://x").and_then(|base| base.join(&target)))
                    .is_ok_and(|u| u.path() == "/srt.crl")
        });
        if let Some(ca) = crl {
            let crl = &ca.crl_der;
            let close = get(&h, "connection")
                .is_some_and(|value| value.eq_ignore_ascii_case("close"))
                || request.version == Some(0);
            let connection = if close {
                "Connection: close\r\n"
            } else {
                "Connection: keep-alive\r\nKeep-Alive: timeout=5\r\n"
            };
            write.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {}\r\nDate: {}\r\n{connection}\r\n", crl.len(), httpdate::fmt_http_date(std::time::SystemTime::now())).as_bytes()).await?;
            write.write_all(crl).await?;
            if close {
                return write.shutdown().await;
            }
            body(&mut read, &mut tokio::io::sink(), mode).await?;
            continue;
        }
        if !only && terminated.is_none() && !auth(&h, token) {
            return response(
                &mut write,
                407,
                "Proxy Authentication Required",
                "",
                tunnel,
                None,
            )
            .await;
        }
        if terminated.is_none() {
            let user = get(&h, "proxy-authorization")
                .and_then(|s| s.split_once(' '))
                .and_then(|(_, s)| STANDARD.decode(s.trim()).ok())
                .and_then(|s| String::from_utf8(s).ok())
                .and_then(|s| {
                    s.split_once(':')
                        .and_then(|(u, _)| crate::policy::command_user(u))
                });
            crate::policy::COMMAND.with(|c| *c.borrow_mut() = user);
        }
        let parsed = if let Some((host, port, _)) = &terminated {
            let path = if target.starts_with('/') || target == "*" {
                Some(target.clone())
            } else {
                url::Url::parse(&target)
                    .ok()
                    .filter(|u| matches!(u.scheme(), "http" | "https"))
                    .map(|u| {
                        format!(
                            "{}{}",
                            u.path(),
                            u.query().map_or(String::new(), |q| format!("?{q}"))
                        )
                    })
            };
            path.filter(|_| !tunnel)
                .map(|path| (host.clone(), *port, path, 443))
        } else if tunnel {
            connect_target(&target).map(|(h, p)| (h, p, String::new(), 0))
        } else {
            url::Url::parse(&target)
                .ok()
                .filter(|u| matches!(u.scheme(), "http" | "https"))
                .and_then(|u| {
                    let host = canonical_host(u.host_str()?)?;
                    Some((
                        host,
                        u.port_or_known_default()?,
                        format!(
                            "{}{}",
                            u.path(),
                            u.query().map_or(String::new(), |q| format!("?{q}"))
                        ),
                        if u.scheme() == "https" { 443 } else { 80 },
                    ))
                })
        };
        let Some((host, port, mut path, default)) = parsed else {
            if only {
                return only_response(&mut write, 400, "", "bad_request", tunnel).await;
            }
            return response(&mut write, 400, "Bad Request", "", tunnel, None).await;
        };
        if only {
            let raw_authority = target
                .split_once("://")
                .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(""))
                .or_else(|| tunnel.then_some(target.as_str()));
            if raw_authority.is_some_and(|s| s.contains(['%', '@']))
                || !host.is_ascii()
                || target.contains(['\\', '#'])
                || target.bytes().any(|b| b <= 32 || b >= 127)
            {
                return only_response(
                    &mut write,
                    400,
                    "invalid request target",
                    "bad_request",
                    tunnel,
                )
                .await;
            }
            if !tunnel {
                path = match spelled_target(&target) {
                    Some(p) => p,
                    None => {
                        return only_response(
                            &mut write,
                            400,
                            "invalid request target",
                            "bad_request",
                            false,
                        )
                        .await;
                    }
                };
            }
        }
        if let Err(reason) = state.check(&host, port) {
            if only {
                return only_response(&mut write, 403, ALLOWLIST, "host_not_allowed", tunnel).await;
            }
            return denied(
                &mut write,
                ALLOWLIST,
                if tunnel { &reason } else { "Forbidden" },
                tunnel,
                "blocked-by-allowlist",
            )
            .await;
        }
        let ca = state
            .ca
            .as_ref()
            .filter(|ca| tunnel && ca.terminates(&host, port));
        if let Some(ca) = ca {
            let Ok(slot) = Arc::clone(&ca.tunnels).try_acquire_owned() else {
                if only {
                    return only_response(
                        &mut write,
                        503,
                        "too many TLS-terminated tunnels at once",
                        "too_many_tunnels",
                        true,
                    )
                    .await;
                }
                return write.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nX-Proxy-Error: too-many-tunnels\r\nConnection: close\r\n\r\ntoo many TLS-terminated tunnels at once").await;
            };
            let deadline = tokio::time::Instant::now() + ca.handshake_timeout;
            write
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            let mut prefix = [0; 3];
            if !matches!(
                tokio::time::timeout_at(deadline, read.read_exact(&mut prefix)).await,
                Ok(Ok(_))
            ) {
                return Ok(());
            }
            let socket = BufferedIo {
                read: Box::new(io::Cursor::new(prefix).chain(read)),
                write,
            };
            if prefix[0] != 0x16 || prefix[1] != 3 || prefix[2] > 3 {
                drop(slot);
                if state.refuses_opaque_tunnels() {
                    return Ok(());
                }
                if let Ok(mut upstream) = state.dial(&host, port).await {
                    let mut socket = socket;
                    tokio::io::copy_bidirectional(&mut socket, &mut upstream).await?;
                }
                return Ok(());
            }
            let accepted = match tokio::time::timeout_at(
                deadline,
                tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), socket),
            )
            .await
            {
                Ok(Ok(accepted)) => accepted,
                _ => return Ok(()),
            };
            let sni = accepted.client_hello().server_name().map(str::to_owned);
            if let Some(watchdog) = &watchdog {
                watchdog.idle(tokio::time::Instant::now() + std::time::Duration::from_secs(10));
            }
            let leaf_host = if state.flag("requireHostMatch") {
                &host
            } else {
                sni.as_deref().unwrap_or(&host)
            };
            let config = ca.server_config(leaf_host)?;
            let tls = match tokio::time::timeout_at(deadline, accepted.into_stream(config)).await {
                Ok(Ok(tls)) => tls,
                _ => return Ok(()),
            };
            let tls: Stream = if let Some(watchdog) = &watchdog {
                Box::new(crate::tunnel::ProgressIo {
                    inner: tls,
                    watchdog: Arc::clone(watchdog),
                })
            } else {
                Box::new(tls)
            };
            let (r, w) = tokio::io::split(tls);
            read = Box::new(BufReader::new(r));
            write = w;
            terminated = Some((host, port, sni));
            _slot = Some(slot);
            continue;
        }
        if tunnel && state.refuses_opaque_tunnels() {
            let reason = "this proxy does not tunnel CONNECTs it cannot inspect";
            if only {
                return only_response(&mut write, 403, reason, "opaque_tunnel", true).await;
            }
            state.record(format!(
                "deny http-request CONNECT {} ({reason})",
                authority(&host, port, 0)
            ));
            return denied(
                &mut write,
                reason,
                "Forbidden",
                true,
                "blocked-by-sandbox-runtime",
            )
            .await;
        }
        if !tunnel && state.flag("requireHostMatch") {
            let hosts = raw_headers
                .iter()
                .filter(|(k, _)| k == "host")
                .collect::<Vec<_>>();
            let reason = if terminated
                .as_ref()
                .and_then(|(_, _, sni)| sni.as_deref())
                .is_some_and(|sni| canonical_host(sni).as_deref() != Some(&host))
            {
                Some("TLS server name does not match the request target")
            } else if terminated.is_some()
                && url::Url::parse(&target).is_ok_and(|u| {
                    canonical_host(u.host_str().unwrap_or("")).as_deref() != Some(&host)
                        || u.port_or_known_default() != Some(port)
                })
            {
                Some("request-target authority does not match the request target")
            } else if hosts.is_empty() {
                (request.version == Some(1)).then_some("HTTP/1.1 request without a Host header")
            } else if hosts.len() > 1 {
                Some("more than one Host header")
            } else if get(&h, "host").is_none_or(|v| {
                !v.eq_ignore_ascii_case(&authority(&host, port, default))
                    && !v.eq_ignore_ascii_case(&authority(&host, port, 0))
            }) {
                Some("Host header does not match the request target")
            } else {
                None
            };
            if let Some(reason) = reason {
                if only {
                    return only_response(
                        &mut write,
                        if hosts.is_empty() { 400 } else { 421 },
                        reason,
                        if hosts.is_empty() {
                            "bad_request"
                        } else {
                            "misdirected"
                        },
                        false,
                    )
                    .await;
                }
                let url = format!("http://{}{path}", authority(&host, port, default));
                state.record(format!(
                    "deny http-request {method} {} ({reason})",
                    redact(&url)
                ));
                return response(
                    &mut write,
                    if hosts.is_empty() { 400 } else { 421 },
                    if hosts.is_empty() {
                        "Bad Request"
                    } else {
                        "Misdirected Request"
                    },
                    reason,
                    false,
                    Some("blocked-by-sandbox-runtime"),
                )
                .await;
            }
        }
        let mut external_verdict = None;
        if let Some(decider) = &state.external {
            if matches!(method.as_str(), "TRACE" | "TRACK") {
                return only_response(
                    &mut write,
                    405,
                    &format!("the {method} method is not forwarded"),
                    "method_refused",
                    false,
                )
                .await;
            }
            let fields = match crate::decider::request_fields(
                &method,
                &host,
                port,
                terminated.as_ref().and_then(|(_, _, sni)| sni.as_deref()),
                &path,
                &raw_headers,
            ) {
                Ok(fields) => fields,
                Err(why) => return only_response(&mut write, 400, why, "bad_request", false).await,
            };
            let decision = decide(decider, fields, &method, mode, &mut read, &mut write).await;
            match decision {
                Ok(v) if v["action"] == "allow" => {
                    if terminated.is_none()
                        && !state.plaintext_header_set
                        && (v.get("credential").is_some()
                            || v["setHeaders"].as_object().is_some_and(|o| {
                                o.values()
                                    .any(|a| a.as_array().is_some_and(|a| !a.is_empty()))
                            }))
                    {
                        return only_response(
                            &mut write,
                            403,
                            "the allow decision sets headers, and headers are not set on plain-HTTP requests unless plaintext header sets are enabled; nothing was forwarded",
                            "plaintext_header_set",
                            false,
                        )
                        .await;
                    }
                    external_verdict = Some(v);
                }
                Ok(v) => {
                    return only_response(
                        &mut write,
                        v["status"].as_u64().unwrap_or(403) as u16,
                        v["reason"].as_str().unwrap_or("denied by sandbox policy"),
                        "decider",
                        false,
                    )
                    .await;
                }
                Err((code, mark, why)) => {
                    return only_response(&mut write, code, &why, mark, false).await;
                }
            }
        }
        if !tunnel && terminated.is_none() && state.source.contains_host(&host) {
            return write.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\nX-Proxy-Error: credential_requires_tls\r\nContent-Length: 23\r\n\r\ncredential_requires_tls").await;
        }
        // HTTPS absolute-form 需要 TLS 客户端；未实现时拒绝，绝不能明文转发到 TLS 端口。
        if !tunnel && default == 443 && terminated.is_none() {
            return response(&mut write, 502, "Bad Gateway", "Bad Gateway", false, None).await;
        }
        let upstream = match state.dial(&host, port).await {
            Ok(stream) => stream,
            Err(DialError::Denied(reason)) => {
                if only {
                    return only_response(&mut write, 403, &reason, "address_not_allowed", tunnel)
                        .await;
                }
                return denied(
                    &mut write,
                    &reason,
                    if tunnel {
                        reason
                            .split_once(" blocked: ")
                            .map_or("Forbidden", |(_, why)| why)
                    } else {
                        "Forbidden"
                    },
                    tunnel,
                    "blocked-by-sandbox-runtime",
                )
                .await;
            }
            Err(DialError::Io(_)) => {
                return response(
                    &mut write,
                    502,
                    "Bad Gateway",
                    if tunnel { "" } else { "Bad Gateway" },
                    tunnel,
                    None,
                )
                .await;
            }
        };
        let mut upstream: Stream = if terminated.is_some() {
            let ca = state.ca.as_ref().expect("终止连接有 CA");
            let name =
                rustls::pki_types::ServerName::try_from(host.clone()).map_err(|_| invalid())?;
            match tokio::time::timeout(
                std::time::Duration::from_secs(30),
                tokio_rustls::TlsConnector::from(Arc::clone(&ca.upstream)).connect(name, upstream),
            )
            .await
            {
                Ok(Ok(tls)) => Box::new(tls),
                _ => {
                    return response(&mut write, 502, "Bad Gateway", "Bad Gateway", false, None)
                        .await;
                }
            }
        } else {
            Box::new(upstream)
        };
        if only && terminated.is_some() {
            if let Some(watchdog) = &watchdog {
                upstream = Box::new(crate::tunnel::ProgressIo {
                    inner: upstream,
                    watchdog: Arc::clone(watchdog),
                });
            }
        }
        if tunnel {
            write
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            let (mut ur, mut uw) = tokio::io::split(&mut upstream);
            tokio::try_join!(
                async {
                    tokio::io::copy(&mut read, &mut uw).await?;
                    uw.shutdown().await
                },
                async {
                    tokio::io::copy(&mut ur, &mut write).await?;
                    write.shutdown().await
                }
            )?;
            return Ok(());
        }
        let http10 = request.version == Some(0);
        let close = http10
            || ["connection", "proxy-connection"].iter().any(|key| {
                get(&h, key).is_some_and(|value| {
                    value
                        .split(',')
                        .any(|token| token.trim().eq_ignore_ascii_case("close"))
                })
            });
        let mut forward = clean(&h);
        if let Some((_, v)) = forward.iter_mut().find(|(k, _)| k == "host") {
            *v = authority(&host, port, default).into_bytes();
        } else {
            forward.push(("host".into(), authority(&host, port, default).into_bytes()));
        }
        if let Some(verdict) = &external_verdict {
            crate::decider::apply(verdict, &host, &mut forward);
        }
        if only {
            let extra = h
                .iter()
                .filter(|(k, _)| crate::decider::fold(k) == "connection")
                .flat_map(|(_, v)| {
                    String::from_utf8_lossy(v)
                        .split(',')
                        .map(|s| crate::decider::fold(s.trim()))
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            forward.retain(|(k, _)| {
                let k = crate::decider::fold(k);
                !HOP.contains(&k.as_str()) && !extra.contains(&k)
            });
        }
        let sigv4_config = state.sigv4_config();
        let plan = if terminated.is_some() {
            match crate::sigv4::plan(&state.credentials.pairs, &sigv4_config, &h, &path, &host) {
                Ok(plan) => plan,
                Err(reason) => {
                    // SigV4 自身的拒绝不属于 filterRequest 违规事件。
                    return response(
                        &mut write,
                        403,
                        "Forbidden",
                        &reason,
                        false,
                        Some("blocked-by-sandbox-runtime"),
                    )
                    .await;
                }
            }
        } else {
            None
        };
        let pairs = if terminated.is_some() || state.plaintext_inject() {
            state.credentials.for_host(&host)
        } else {
            Vec::new()
        };
        for (_, value) in &mut forward {
            *value = crate::credential::substitute(value, &pairs);
        }
        let mut forward = zeroize::Zeroizing::new(forward);
        let guarded = state.source.guard(&host);
        if guarded.is_some() {
            forward.retain(|(name, _)| {
                !["accept-encoding", "range", "if-range"].contains(&name.as_str())
            });
        }
        let injected = state
            .source
            .inject(&host, &mut forward)
            .map_err(|_| io::Error::other("credential injection failed"))?;
        // 注入后必须拒绝换行，避免宿主凭证中的控制字符改变 HTTP framing。
        if forward
            .iter()
            .any(|(_, v)| v.iter().any(|b| matches!(b, 0 | 10 | 13)))
        {
            return response(&mut write, 502, "Bad Gateway", "Bad Gateway", false, None).await;
        }
        let body_pairs = if get(&h, "content-encoding").is_none() {
            pairs
        } else {
            Vec::new()
        };
        let changed_length = body_pairs
            .iter()
            .any(|(fake, real)| fake.len() != real.len());
        let mut out_mode = if changed_length && !matches!(mode, Body::Empty) {
            forward.retain(|(k, _)| k != "content-length");
            Body::Chunked
        } else {
            mode
        };
        let mut buffered = None;
        if let Some(plan) = plan.as_ref().filter(|p| !p.buffers()) {
            if let Err(reason) = plan.apply(&mut forward, &method, &path, &[]) {
                return response(
                    &mut write,
                    403,
                    "Forbidden",
                    &reason,
                    false,
                    Some("blocked-by-sandbox-runtime"),
                )
                .await;
            }
        }
        if plan.as_ref().is_some_and(|p| p.buffers()) {
            if get(&h, "expect").is_some_and(|v| v.eq_ignore_ascii_case("100-continue")) {
                write.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
            }
            let mut data = crate::substitution::LimitedBody(Vec::new());
            let decoded = if matches!(mode, Body::Chunked) {
                Body::DecodedChunked
            } else {
                mode
            };
            let collected = if body_pairs.is_empty() {
                body(&mut read, &mut data, decoded).await
            } else {
                let (mut writer, mut reader) = tokio::io::duplex(32768);
                tokio::try_join!(
                    async {
                        body(&mut read, &mut writer, decoded).await?;
                        writer.shutdown().await
                    },
                    crate::substitution::transform(&mut reader, &mut data, &body_pairs, false)
                )
                .map(|_| ())
            };
            if let Err(error) = collected {
                if error.kind() != io::ErrorKind::FileTooLarge {
                    return Err(error);
                }
                return response(
                    &mut write,
                    403,
                    "Forbidden",
                    "AWS SigV4 request uses a masked credential and signs a literal body hash, so the proxy must buffer the body to re-sign it, but the body exceeds the 67108864-byte buffering limit; denied. Sign the payload as UNSIGNED-PAYLOAD to stream it without buffering, or use an unmasked credential to have the request forwarded untouched.",
                    false,
                    Some("blocked-by-sandbox-runtime"),
                )
                .await;
            }
            let data = data.0;
            crate::sigv4::set(&mut forward, "content-length", data.len().to_string());
            out_mode = Body::Length(data.len() as u64);
            if let Err(reason) =
                plan.as_ref()
                    .expect("已检查签名计划")
                    .apply(&mut forward, &method, &path, &data)
            {
                return response(
                    &mut write,
                    403,
                    "Forbidden",
                    &reason,
                    false,
                    Some("blocked-by-sandbox-runtime"),
                )
                .await;
            }
            buffered = Some(data);
        }
        if forward
            .iter()
            .any(|(_, v)| v.iter().any(|b| matches!(b, 0 | 10 | 13)))
        {
            return response(&mut write, 502, "Bad Gateway", "Bad Gateway", false, None).await;
        }
        let header_result = write_headers(
            &mut upstream,
            &format!("{method} {path} HTTP/1.1\r\n"),
            &forward,
            out_mode,
            !(only && terminated.is_some()),
        )
        .await;
        for index in injected {
            zeroize::Zeroize::zeroize(&mut forward[index].1);
        }
        header_result?;
        if !plan.as_ref().is_some_and(|p| p.buffers())
            && get(&h, "expect").is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
        {
            write.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        }
        let (ur, mut uw) = tokio::io::split(&mut upstream);
        let mut ur = BufReader::new(ur);
        let send_body = async {
            if let Some(data) = buffered {
                crate::substitution::emit(&mut uw, &data, matches!(out_mode, Body::Chunked))
                    .await?;
                if matches!(out_mode, Body::Chunked) {
                    uw.write_all(b"0\r\n\r\n").await?;
                }
                Ok(())
            } else if body_pairs.is_empty() || matches!(mode, Body::Empty) {
                body(&mut read, &mut uw, mode).await
            } else {
                let (mut writer, mut reader) = tokio::io::duplex(32768);
                let decoded = if matches!(mode, Body::Chunked) {
                    Body::DecodedChunked
                } else {
                    mode
                };
                tokio::try_join!(
                    async {
                        body(&mut read, &mut writer, decoded).await?;
                        writer.shutdown().await
                    },
                    crate::substitution::transform(
                        &mut reader,
                        &mut uw,
                        &body_pairs,
                        matches!(out_mode, Body::Chunked)
                    )
                )?;
                Ok(())
            }
        };
        let eof = if let Some(mut needles) = guarded {
            needles.extend(state.credentials.reals_for_host(&host));
            let guarded_result = tokio::time::timeout(GUARD_TIMEOUT, async {
                send_body.await?;
                forward_response_guarded(
                    &mut ur,
                    &method,
                    close,
                    &state.strip_response_headers,
                    &needles,
                )
                .await
            })
            .await;
            match guarded_result {
                Ok(Ok((headers, data, eof))) => {
                    write.write_all(&headers).await?;
                    write.write_all(&data).await?;
                    write.flush().await?;
                    eof
                }
                _ => {
                    state.record(format!(
                        "deny response-guard {host}:{port} (credential echo blocked)"
                    ));
                    write.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\nX-Proxy-Error: response_guard_blocked\r\nContent-Length: 22\r\n\r\nresponse_guard_blocked").await?;
                    true
                }
            }
        } else {
            let (_, eof) = tokio::try_join!(
                send_body,
                forward_response(
                    &mut ur,
                    &mut write,
                    &method,
                    close,
                    http10,
                    &state.strip_response_headers
                )
            )?;
            eof
        };
        if close || eof {
            return Ok(());
        }
        if terminated.is_some() {
            if let Some(watchdog) = &watchdog {
                watchdog.idle(tokio::time::Instant::now() + std::time::Duration::from_secs(6));
            }
        }
    }
}
fn spelled_target(target: &str) -> Option<String> {
    if target.starts_with('/') && !target.starts_with("//") {
        return Some(target.into());
    }
    if target.starts_with('/') {
        return None;
    }
    let (_, rest) = target.split_once("://")?;
    let at = rest.find(['/', '?']).unwrap_or(rest.len());
    let tail = &rest[at..];
    if tail.starts_with("//") {
        return None;
    }
    Some(if tail.is_empty() {
        "/".into()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.into()
    })
}
async fn only_response<W: AsyncWrite + Unpin>(
    write: &mut W,
    code: u16,
    reason: &str,
    mark: &str,
    raw: bool,
) -> io::Result<()> {
    let mut out = format!(
        "HTTP/1.1 {code} {}\r\nContent-Type: text/plain\r\nX-Deny-Reason: {mark}\r\n",
        status_phrase(code)
    );
    let text = format!("{reason}\n");
    if raw {
        out.push_str("\r\n");
        out.push_str(reason);
    } else {
        let connection = if ONLY_CLOSE.try_with(|c| c.get()).unwrap_or(false) {
            "Connection: close\r\n"
        } else {
            "Connection: keep-alive\r\nKeep-Alive: timeout=5\r\n"
        };
        out.push_str(&format!(
            "Date: {}\r\n{connection}Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{text}\r\n0\r\n\r\n",
            httpdate::fmt_http_date(std::time::SystemTime::now()),
            text.len()
        ));
    }
    write.write_all(out.as_bytes()).await
}

// 保留已经消费的原始 framing，allow 后按原样回放；最多读取 max+1 正文字节。
async fn inspect(
    mut read: &mut (dyn AsyncBufRead + Unpin + Send),
    mode: Body,
    max: usize,
) -> io::Result<(Vec<u8>, Vec<u8>, bool)> {
    let capacity = match mode {
        Body::Length(n) => (n.min(max as u64 + 1) as usize, (n as usize).min(max)),
        Body::Chunked => (max + 65536, max + 1),
        _ => (0, 0),
    };
    let mut raw = Vec::with_capacity(capacity.0);
    let mut data = Vec::with_capacity(capacity.1);
    match mode {
        Body::Length(n) => {
            let n = n.min(max as u64 + 1) as usize;
            raw.resize(n, 0);
            read.read_exact(&mut raw).await?;
            data.extend_from_slice(&raw[..raw.len().min(max)]);
            Ok((raw, data, n > max))
        }
        Body::Chunked => loop {
            let size = line(&mut read, 8192).await?;
            let text = std::str::from_utf8(&size).map_err(|_| invalid())?;
            let n = u64::from_str_radix(
                text.trim_end_matches("\r\n")
                    .split(';')
                    .next()
                    .ok_or_else(invalid)?,
                16,
            )
            .map_err(|_| invalid())?;
            if raw.len() + size.len() > max + 65536 {
                return Err(invalid());
            }
            raw.extend(size);
            if n == 0 {
                loop {
                    let trailer = line(&mut read, 16384).await?;
                    let end = trailer == b"\r\n";
                    if raw.len() + trailer.len() > max + 65536 {
                        return Err(invalid());
                    }
                    raw.extend(trailer);
                    if raw.len() > max + 65536 {
                        return Err(invalid());
                    }
                    if end {
                        return Ok((raw, data, false));
                    }
                }
            }
            let take = n.min((max + 1 - data.len()) as u64) as usize;
            let start = raw.len();
            if start + take + 2 > max + 65536 {
                return Err(invalid());
            }
            raw.resize(start + take, 0);
            read.read_exact(&mut raw[start..]).await?;
            data.extend_from_slice(&raw[start..]);
            if data.len() > max {
                data.truncate(max);
                return Ok((raw, data, true));
            }
            let mut crlf = [0; 2];
            read.read_exact(&mut crlf).await?;
            if crlf != *b"\r\n" {
                return Err(invalid());
            }
            raw.extend(crlf);
            if raw.len() > max + 65536 {
                return Err(invalid());
            }
        },
        _ => Ok((raw, data, false)),
    }
}
type DecisionError = (u16, &'static str, String);
async fn decide<W: AsyncWrite + Unpin>(
    decider: &Arc<crate::decider::Decider>,
    fields: serde_json::Value,
    method: &str,
    mode: Body,
    read: &mut Box<dyn AsyncBufRead + Unpin + Send>,
    write: &mut W,
) -> Result<serde_json::Value, DecisionError> {
    let unavailable = |why| {
        (
            503,
            "decider_unavailable",
            format!("request decider: {why}"),
        )
    };
    let expect_continue = fields["headers"]["expect"].as_array().is_some_and(|a| {
        a.iter().any(|v| {
            v.as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("100-continue"))
        })
    });
    let mut request = decider.request(fields).map_err(unavailable)?;
    let mut verdict = request.next(true).await.map_err(unavailable)?;
    if verdict["action"] == "need_body" {
        if matches!(method, "GET" | "HEAD" | "OPTIONS")
            && matches!(mode, Body::Length(1..) | Body::Chunked)
        {
            return Err((403, "bodyless_method_body", "the decider asked to see the body of a request whose method normally has none, and it has one".into()));
        }
        let max = verdict["max"].as_u64().expect("已校验 max") as usize;
        let want = match mode {
            Body::Empty => 0,
            Body::Length(n) => (n as usize).min(max),
            _ => max,
        };
        let _reservation = decider.reserve(want).map_err(unavailable)?;
        // 解码副本由 64MiB 预留覆盖；原始 framing 的计数延续到回放完成。
        let replay_size = match mode {
            Body::Length(n) => n.min(max as u64 + 1) as usize,
            Body::Chunked => max + 65536,
            _ => 0,
        };
        let replay_budget = decider.budget.reserve(replay_size).map_err(unavailable)?;
        if expect_continue {
            write
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .map_err(|_| unavailable("client write failed".into()))?;
        }
        let (raw, data, cut) = tokio::select! {
            body = inspect(read.as_mut(), mode, max) => body.map_err(|_| unavailable("body read failed".into()))?,
            v = request.next(false) => { let v = v.map_err(unavailable)?; request.finish(); return Ok(v); }
        };
        let old = std::mem::replace(read, Box::new(BufReader::new(tokio::io::empty())));
        *read = Box::new(BufReader::new(Replay {
            raw: Some(io::Cursor::new(raw)),
            budget: Some(replay_budget),
            next: old,
        }));
        request.shown();
        request.body(&data, cut).map_err(unavailable)?;
        verdict = request.next(true).await.map_err(unavailable)?;
    }
    request.finish();
    Ok(verdict)
}

fn status_phrase(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        203 => "Non-Authoritative Information",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        208 => "Already Reported",
        226 => "IM Used",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        305 => "Use Proxy",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        417 => "Expectation Failed",
        418 => "I'm a Teapot",
        421 => "Misdirected Request",
        422 => "Unprocessable Entity",
        423 => "Locked",
        424 => "Failed Dependency",
        425 => "Too Early",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        506 => "Variant Also Negotiates",
        507 => "Insufficient Storage",
        508 => "Loop Detected",
        509 => "Bandwidth Limit Exceeded",
        510 => "Not Extended",
        511 => "Network Authentication Required",
        _ => "unknown",
    }
}
const GUARD_MAX_BODY: usize = 16 << 20;
const GUARD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
async fn guard_body<R: AsyncBufRead + Unpin>(
    read: &mut R,
    mode: Body,
) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut out = zeroize::Zeroizing::new(Vec::new());
    match mode {
        Body::Empty => (),
        Body::Length(n) => {
            if n > GUARD_MAX_BODY as u64 {
                return Err(invalid());
            }
            out.resize(n as usize, 0);
            read.read_exact(&mut out).await?;
        }
        Body::Chunked | Body::DecodedChunked => loop {
            let size = line(read, 8192).await?;
            let text = std::str::from_utf8(&size).map_err(|_| invalid())?;
            let size = text.strip_suffix("\r\n").ok_or_else(invalid)?;
            let n = usize::from_str_radix(size.split(';').next().unwrap_or(""), 16)
                .map_err(|_| invalid())?;
            if n == 0 {
                if line(read, 8192).await? != b"\r\n" {
                    return Err(invalid());
                }
                break;
            }
            if n > GUARD_MAX_BODY - out.len() {
                return Err(invalid());
            }
            let start = out.len();
            out.resize(start + n, 0);
            read.read_exact(&mut out[start..]).await?;
            let mut end = [0; 2];
            read.read_exact(&mut end).await?;
            if end != *b"\r\n" {
                return Err(invalid());
            }
        },
        Body::Eof => loop {
            let mut chunk = zeroize::Zeroizing::new([0; 8192]);
            let n = read.read(chunk.as_mut()).await?;
            if n == 0 {
                break;
            }
            if n > GUARD_MAX_BODY - out.len() {
                return Err(invalid());
            }
            out.extend_from_slice(&chunk[..n]);
        },
    }
    Ok(out)
}
async fn forward_response_guarded<R: AsyncBufRead + Unpin>(
    read: &mut R,
    method: &str,
    close: bool,
    strip: &[String],
    needles: &[&[u8]],
) -> io::Result<(
    zeroize::Zeroizing<Vec<u8>>,
    zeroize::Zeroizing<Vec<u8>>,
    bool,
)> {
    loop {
        let bytes = zeroize::Zeroizing::new(head(read).await?);
        let mut slots = [httparse::EMPTY_HEADER; 128];
        let mut parsed = httparse::Response::new(&mut slots);
        if !matches!(parsed.parse(&bytes), Ok(httparse::Status::Complete(_))) {
            return Err(invalid());
        }
        let code = parsed.code.ok_or_else(invalid)?;
        if code < 100
            || matches!(code, 101 | 206)
            || parsed
                .headers
                .iter()
                .any(|header| header.name.eq_ignore_ascii_case("content-range"))
        {
            return Err(invalid());
        }
        if code < 200 {
            continue;
        }
        let mut h = headers(parsed.headers);
        let no_body = method == "HEAD" || matches!(code, 204 | 304);
        if !no_body
            && parsed.headers.iter().any(|header| {
                header.name.eq_ignore_ascii_case("trailer")
                    || header.name.eq_ignore_ascii_case("content-encoding")
                        && !header.value.eq_ignore_ascii_case(b"identity")
            })
        {
            return Err(invalid());
        }
        let raw = parsed
            .headers
            .iter()
            .map(|h| (h.name.to_ascii_lowercase(), h.value.to_vec()))
            .collect();
        let mode = if no_body {
            Body::Empty
        } else {
            framing(&raw, true)?
        };
        let data = guard_body(read, mode).await?;
        h = clean(&h);
        h.retain(|(name, _)| {
            !strip.iter().any(|s| s.eq_ignore_ascii_case(name))
                && !["transfer-encoding", "trailer"].contains(&name.as_str())
        });
        let mut output = zeroize::Zeroizing::new(
            format!("HTTP/1.1 {code} {}\r\n", status_phrase(code)).into_bytes(),
        );
        for (name, value) in &h {
            if !no_body && name == "content-length" {
                continue;
            }
            output.extend_from_slice(name.as_bytes());
            output.extend_from_slice(b": ");
            output.extend_from_slice(value);
            output.extend_from_slice(b"\r\n");
        }
        if !h.iter().any(|(name, _)| name == "date") {
            output.extend_from_slice(
                format!(
                    "Date: {}\r\n",
                    httpdate::fmt_http_date(std::time::SystemTime::now())
                )
                .as_bytes(),
            );
        }
        if !no_body {
            output.extend_from_slice(format!("Content-Length: {}\r\n", data.len()).as_bytes());
        }
        let eof = close
            || matches!(mode, Body::Eof)
            || method == "HEAD" && get(&h, "content-length").is_some();
        output.extend_from_slice(if eof {
            b"Connection: close\r\n\r\n"
        } else {
            b"Connection: keep-alive\r\nKeep-Alive: timeout=5\r\n\r\n"
        });
        if needles.iter().filter(|n| !n.is_empty()).any(|n| {
            output.windows(n.len()).any(|w| w == *n) || data.windows(n.len()).any(|w| w == *n)
        }) {
            return Err(invalid());
        }
        return Ok((output, data, eof));
    }
}

async fn forward_response<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    read: &mut R,
    write: &mut W,
    method: &str,
    close: bool,
    http10: bool,
    strip: &[String],
) -> io::Result<bool> {
    loop {
        let bytes = match head(read).await {
            Ok(bytes) => bytes,
            Err(_) => {
                response(write, 502, "Bad Gateway", "Bad Gateway", false, None).await?;
                return Ok(true);
            }
        };
        let mut slots = [httparse::EMPTY_HEADER; 128];
        let mut parsed = httparse::Response::new(&mut slots);
        if !matches!(parsed.parse(&bytes), Ok(httparse::Status::Complete(_))) {
            response(write, 502, "Bad Gateway", "Bad Gateway", false, None).await?;
            return Ok(true);
        }
        let code = parsed.code.ok_or_else(invalid)?;
        if code < 100 {
            response(write, 502, "Bad Gateway", "Bad Gateway", false, None).await?;
            return Ok(true);
        }
        if code < 200 {
            // 上游 information 事件不对应客户端响应；只转发最终响应。
            continue;
        }
        let raw_headers = parsed
            .headers
            .iter()
            .map(|h| (h.name.to_lowercase(), h.value.to_vec()))
            .collect::<Headers>();
        let h = headers(parsed.headers);
        let mode = if method == "HEAD" || code < 200 || matches!(code, 204 | 304) {
            Body::Empty
        } else {
            match framing(&raw_headers, true) {
                Ok(m) => m,
                Err(_) => {
                    response(write, 502, "Bad Gateway", "Bad Gateway", false, None).await?;
                    return Ok(true);
                }
            }
        };
        // Node ServerResponse 根据状态码生成 phrase，不沿用上游的自定义 phrase。
        write
            .write_all(format!("HTTP/1.1 {code} {}\r\n", status_phrase(code)).as_bytes())
            .await?;
        // Node 的 plain HTTP 路径按首次出现顺序写出小写头名，保留 latin1 值。
        let mut cleaned = clean(&h);
        cleaned.retain(|(name, _)| !strip.iter().any(|s| s.eq_ignore_ascii_case(name)));
        for (name, value) in &cleaned {
            write.write_all(name.as_bytes()).await?;
            write.write_all(b": ").await?;
            write.write_all(value).await?;
            write.write_all(b"\r\n").await?;
        }
        if !cleaned.iter().any(|(name, _)| name == "date") {
            write
                .write_all(
                    format!(
                        "Date: {}\r\n",
                        httpdate::fmt_http_date(std::time::SystemTime::now())
                    )
                    .as_bytes(),
                )
                .await?;
        }
        let eof = matches!(mode, Body::Eof);
        if code >= 200 {
            write
                .write_all(if close {
                    b"Connection: close\r\n"
                } else {
                    b"Connection: keep-alive\r\nKeep-Alive: timeout=5\r\n"
                })
                .await?;
        }
        if !http10 && matches!(mode, Body::Chunked | Body::Eof) {
            write.write_all(b"Transfer-Encoding: chunked\r\n").await?;
        }
        write.write_all(b"\r\n").await?;
        if http10 {
            body(
                read,
                write,
                if matches!(mode, Body::Chunked) {
                    Body::DecodedChunked
                } else {
                    mode
                },
            )
            .await?;
        } else if eof {
            let mut buffer = [0; 8192];
            loop {
                let n = read.read(&mut buffer).await?;
                if n == 0 {
                    break;
                }
                write.write_all(format!("{n:x}\r\n").as_bytes()).await?;
                write.write_all(&buffer[..n]).await?;
                write.write_all(b"\r\n").await?;
            }
            write.write_all(b"0\r\n\r\n").await?;
        } else {
            body(read, write, mode).await?;
        }
        if code >= 200 {
            return Ok(eof);
        }
    }
}
