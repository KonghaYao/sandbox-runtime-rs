//! TLS 隧道首请求、响应后空闲及无进展截止时间。
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
    time::Instant,
};

#[derive(Default)]
pub(crate) struct Watchdog {
    state: Mutex<State>,
    changed: Notify,
}
#[derive(Default)]
struct State {
    deadline: Option<Instant>,
    active: bool,
}
impl Watchdog {
    pub(crate) fn idle(&self, deadline: Instant) {
        *self.state.lock().expect("隧道计时锁") = State {
            deadline: Some(deadline),
            active: false,
        };
        self.changed.notify_one();
    }
    pub(crate) fn active(&self) {
        *self.state.lock().expect("隧道计时锁") = State {
            deadline: Some(Instant::now() + Duration::from_secs(300)),
            active: true,
        };
        self.changed.notify_one();
    }
    fn progress(&self) {
        let mut state = self.state.lock().expect("隧道计时锁");
        if state.active {
            state.deadline = Some(Instant::now() + Duration::from_secs(300));
            self.changed.notify_one();
        }
    }
    pub(crate) async fn expired(&self) {
        loop {
            let deadline = self.state.lock().expect("隧道计时锁").deadline;
            tokio::select! {
                _ = async {
                    match deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                } => {
                    if self.state.lock().expect("隧道计时锁").deadline.is_some_and(|d| d <= Instant::now()) {
                        return;
                    }
                },
                _ = self.changed.notified() => {},
            }
        }
    }
}

pub(crate) struct ProgressIo<T> {
    pub(crate) inner: T,
    pub(crate) watchdog: Arc<Watchdog>,
}
impl<T: AsyncRead + Unpin> AsyncRead for ProgressIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.watchdog.progress();
        }
        result
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for ProgressIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(1..))) {
            self.watchdog.progress();
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn idle_and_stall_boundaries() {
        for seconds in [6, 10] {
            let watch = Watchdog::default();
            watch.idle(Instant::now() + Duration::from_secs(seconds));
            tokio::time::advance(Duration::from_secs(seconds - 1)).await;
            assert!(
                tokio::time::timeout(Duration::ZERO, watch.expired())
                    .await
                    .is_err()
            );
            tokio::time::advance(Duration::from_secs(1)).await;
            watch.expired().await;
        }
        let watch = Watchdog::default();
        watch.active();
        tokio::time::advance(Duration::from_secs(299)).await;
        watch.progress();
        tokio::time::advance(Duration::from_secs(299)).await;
        assert!(
            tokio::time::timeout(Duration::ZERO, watch.expired())
                .await
                .is_err()
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        watch.expired().await;
    }
}
