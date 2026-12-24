//! El puerto público: cuántas conexiones se atienden a la vez y cuánto se espera a cada una.
//!
//! `axum::serve` no pone plazos: quien abre conexiones y las deja a medias las ocupa para siempre.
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

/// Al parar, lo que se espera a las peticiones en curso.
const GRACE: Duration = Duration::from_secs(20);
/// Lo que se espera a un visitante que no recoge la respuesta.
const NO_READ: Duration = Duration::from_secs(60);
const MAX_HEADERS: usize = 64 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Por encima, las conexiones nuevas esperan a que quede sitio. 0: sin tope.
    max_connections: usize,
    /// Plazo para mandar las cabeceras enteras; también lo que dura una conexión sin usar. 0: sin plazo.
    /// Más que el del proxy de delante (60 s en muchos): si reutiliza una justo al cerrarse, da un 502.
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
                    // Sin descriptores libres, por ejemplo: se sigue al quedar alguno.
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
                // Un error aquí es de ese visitante: se ha ido o ha mandado algo ilegible.
                let _ = connection.await;
                drop(slot);
            });
        }
    };
    tokio::select! { _ = accept_loop => {}, _ = shutdown => {} }
    drop(l);
    // Se terminan las peticiones en curso, pero sin esperar para siempre.
    let _ = timeout(GRACE, in_flight.shutdown()).await;
}

/// Corta si el otro lado pasa el plazo entero sin recoger nada de lo que se le manda.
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
    async fn quien_no_recoge_la_respuesta_se_corta_y_quien_va_lento_no() {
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
        // Tarda más que el plazo en total, pero nunca se para tanto.
        WithDeadline::new(wall, deadline).write_all(&[0; 64]).await.unwrap();
        slow.await.unwrap();
    }
}
