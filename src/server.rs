//! The public port: how many connections are served at once and how long each one is waited for.
//!
//! `axum::serve` sets no deadlines: whoever opens connections and leaves them half-done holds them forever.
use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
    time::Duration,
};

use axum::{
    extract::{ConnectInfo, Request},
    Router,
};
use hyper::{body::Incoming, server::conn::http1, service::Service};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    server::graceful::GracefulShutdown,
    service::TowerToHyperService,
};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpListener,
    sync::Semaphore,
    time::{sleep, timeout, Sleep},
};

/// On shutdown, how long in-flight requests are waited for.
const GRACE: Duration = Duration::from_secs(20);
/// How long a visitor who does not collect the response is waited for.
const NO_READ: Duration = Duration::from_secs(60);
const MAX_HEADERS: usize = 64 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Above this, new connections wait for room. 0: no cap.
    max_connections: usize,
    /// Deadline to send the full headers; also how long an idle connection lasts. 0: no deadline.
    /// More than the one of the proxy in front (60 s in many): if it reuses one just as it closes, it gives a 502.
    headers_timeout_seconds: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self { max_connections: 2000, headers_timeout_seconds: 75 }
    }
}

pub async fn serve(l: TcpListener, paths: Router, cfg: &Config, shutdown: impl Future<Output = ()>) {
    let wait = Some(cfg.headers_timeout_seconds).filter(|s| *s > 0).map(Duration::from_secs);
    let mut http = http1::Builder::new();
    http.timer(TokioTimer::new()).header_read_timeout(wait).max_header_size(MAX_HEADERS);
    let max = if cfg.max_connections == 0 { usize::MAX } else { cfg.max_connections };
    let slots = Arc::new(Semaphore::new(max.min(Semaphore::MAX_PERMITS)));
    let in_flight = GracefulShutdown::new();
    let paths = TowerToHyperService::new(paths);

    let accept_loop = async {
        loop {
            let Ok(slot) = slots.clone().acquire_owned().await else { return };
            let (tcp, visitor) = match l.accept().await {
                Ok(x) => x,
                Err(e) => {
                    // No free descriptors, for example: we resume once one frees up.
                    if !matches!(e.kind(), io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset) {
                        eprintln!("while accepting a connection: {e}");
                        sleep(Duration::from_secs(1)).await;
                    }
                    continue;
                }
            };
            let paths = paths.clone();
            let service = hyper::service::service_fn(move |mut req: Request<Incoming>| {
                req.extensions_mut().insert(ConnectInfo::<SocketAddr>(visitor));
                paths.call(req)
            });
            let io = TokioIo::new(WithDeadline::new(tcp, NO_READ));
            let connection = in_flight.watch(http.serve_connection(io, service));
            tokio::spawn(async move {
                // An error here belongs to that visitor: they left or sent something unreadable.
                let _ = connection.await;
                drop(slot);
            });
        }
    };
    tokio::select! { _ = accept_loop => {}, _ = shutdown => {} }
    drop(l);
    // In-flight requests are finished, but without waiting forever.
    let _ = timeout(GRACE, in_flight.shutdown()).await;
}

/// Cuts off if the other side goes the whole deadline without collecting anything sent to it.
struct WithDeadline<T> {
    io: T,
    deadline: Duration,
    stall: Option<Pin<Box<Sleep>>>,
}

impl<T> WithDeadline<T> {
    fn new(io: T, deadline: Duration) -> Self {
        Self { io, deadline, stall: None }
    }

    fn watch<R>(&mut self, cx: &mut Context<'_>, r: Poll<io::Result<R>>) -> Poll<io::Result<R>> {
        if r.is_ready() {
            self.stall = None;
            return r;
        }
        let deadline = self.deadline;
        ready!(self.stall.get_or_insert_with(|| Box::pin(sleep(deadline))).as_mut().poll(cx));
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for WithDeadline<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, b)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for WithDeadline<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write(cx, b);
        self.watch(cx, r)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write_vectored(cx, b);
        self.watch(cx, r)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn whoever_does_not_collect_the_response_is_cut_off_and_a_slow_one_is_not() {
        let deadline = Duration::from_millis(200);
        let (wall, _visitante) = tokio::io::duplex(8);
        let e = WithDeadline::new(wall, deadline).write_all(&[0; 64]).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);

        let (wall, mut visitor) = tokio::io::duplex(8);
        let slow = tokio::spawn(async move {
            let mut b = [0; 8];
            for _ in 0..8 {
                sleep(Duration::from_millis(60)).await;
                visitor.read_exact(&mut b).await.unwrap();
            }
        });
        // It takes longer than the deadline overall, but never pauses that long at once.
        WithDeadline::new(wall, deadline).write_all(&[0; 64]).await.unwrap();
        slow.await.unwrap();
    }
}
