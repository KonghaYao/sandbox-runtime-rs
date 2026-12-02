use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, unix::AsyncFd};

pub(crate) fn duplicate(fd: i32) -> io::Result<OwnedFd> {
    let copy = nix::unistd::dup(fd).map_err(io::Error::from)?;
    // SAFETY: dup 返回全新且由本函数独占的 fd；只在这里转移一次所有权。
    #[allow(unsafe_code)]
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

pub(crate) struct FdStream(AsyncFd<OwnedFd>);
impl FdStream {
    pub(crate) fn open(fd: i32) -> io::Result<Self> {
        let fd = duplicate(fd)?;
        let flags = nix::fcntl::fcntl(fd.as_raw_fd(), nix::fcntl::FcntlArg::F_GETFL)?;
        nix::fcntl::fcntl(
            fd.as_raw_fd(),
            nix::fcntl::FcntlArg::F_SETFL(
                nix::fcntl::OFlag::from_bits_truncate(flags) | nix::fcntl::OFlag::O_NONBLOCK,
            ),
        )?;
        // tokio 1.53 has no `AsyncFd::register`, while 1.54 deprecates
        // `try_new` in favour of the unsafe `register`. The fd is an owned,
        // already non-blocking `OwnedFd` moved into `AsyncFd`, so nothing can
        // close or reuse it while registered; the deprecated safe constructor
        // is sound for this ownership model.
        #[allow(deprecated)]
        let registered = AsyncFd::try_new(fd).map_err(|e| io::Error::other(e.to_string()))?;
        Ok(Self(registered))
    }
}
impl AsyncRead for FdStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let mut ready = std::task::ready!(self.0.poll_read_ready(cx))?;
            match ready.try_io(|fd| {
                nix::unistd::read(fd.as_raw_fd(), buf.initialize_unfilled())
                    .map_err(io::Error::from)
            }) {
                Ok(Ok(n)) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(e)) => return Poll::Ready(Err(e)),
                Err(_) => continue,
            }
        }
    }
}
impl AsyncWrite for FdStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut ready = std::task::ready!(self.0.poll_write_ready(cx))?;
            match ready
                .try_io(|fd| nix::unistd::write(fd.as_raw_fd(), buf).map_err(io::Error::from))
            {
                Ok(result) => return Poll::Ready(result),
                Err(_) => continue,
            }
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
