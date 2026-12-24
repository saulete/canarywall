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
const GRACIA: Duration = Duration::from_secs(20);
/// Lo que se espera a un visitante que no recoge la respuesta.
const SIN_LEER: Duration = Duration::from_secs(60);
const MAX_CABECERAS: usize = 64 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Por encima, las conexiones nuevas esperan a que quede sitio. 0: sin tope.
    max_conexiones: usize,
    /// Plazo para mandar las cabeceras enteras; también lo que dura una conexión sin usar. 0: sin plazo.
    /// Más que el del proxy de delante (60 s en muchos): si reutiliza una justo al cerrarse, da un 502.
    espera_cabeceras_segundos: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self { max_conexiones: 2000, espera_cabeceras_segundos: 75 }
    }
}

pub async fn sirve(l: TcpListener, rutas: Router, cfg: &Config, parada: impl Future<Output = ()>) {
    let espera = Some(cfg.espera_cabeceras_segundos).filter(|s| *s > 0).map(Duration::from_secs);
    let mut http = http1::Builder::new();
    http.timer(TokioTimer::new()).header_read_timeout(espera).max_header_size(MAX_CABECERAS);
    let max = if cfg.max_conexiones == 0 { usize::MAX } else { cfg.max_conexiones };
    let plazas = Arc::new(Semaphore::new(max.min(Semaphore::MAX_PERMITS)));
    let en_curso = GracefulShutdown::new();
    let rutas = TowerToHyperService::new(rutas);

    let acepta = async {
        loop {
            let Ok(plaza) = plazas.clone().acquire_owned().await else { return };
            let (tcp, visitante) = match l.accept().await {
                Ok(x) => x,
                Err(e) => {
                    // Sin descriptores libres, por ejemplo: se sigue al quedar alguno.
                    if !matches!(e.kind(), io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset) {
                        eprintln!("al aceptar una conexión: {e}");
                        sleep(Duration::from_secs(1)).await;
                    }
                    continue;
                }
            };
            let rutas = rutas.clone();
            let servicio = hyper::service::service_fn(move |mut req: Request<Incoming>| {
                req.extensions_mut().insert(ConnectInfo::<SocketAddr>(visitante));
                rutas.call(req)
            });
            let io = TokioIo::new(ConPlazo::new(tcp, SIN_LEER));
            let conexion = en_curso.watch(http.serve_connection(io, servicio));
            tokio::spawn(async move {
                // Un error aquí es de ese visitante: se ha ido o ha mandado algo ilegible.
                let _ = conexion.await;
                drop(plaza);
            });
        }
    };
    tokio::select! { _ = acepta => {}, _ = parada => {} }
    drop(l);
    // Se terminan las peticiones en curso, pero sin esperar para siempre.
    let _ = timeout(GRACIA, en_curso.shutdown()).await;
}

/// Corta si el otro lado pasa el plazo entero sin recoger nada de lo que se le manda.
struct ConPlazo<T> {
    io: T,
    plazo: Duration,
    atasco: Option<Pin<Box<Sleep>>>,
}

impl<T> ConPlazo<T> {
    fn new(io: T, plazo: Duration) -> Self {
        Self { io, plazo, atasco: None }
    }

    fn vigila<R>(&mut self, cx: &mut Context<'_>, r: Poll<io::Result<R>>) -> Poll<io::Result<R>> {
        if r.is_ready() {
            self.atasco = None;
            return r;
        }
        let plazo = self.plazo;
        ready!(self.atasco.get_or_insert_with(|| Box::pin(sleep(plazo))).as_mut().poll(cx));
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ConPlazo<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, b)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ConPlazo<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write(cx, b);
        self.vigila(cx, r)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write_vectored(cx, b);
        self.vigila(cx, r)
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
        let plazo = Duration::from_millis(200);
        let (muro, _visitante) = tokio::io::duplex(8);
        let e = ConPlazo::new(muro, plazo).write_all(&[0; 64]).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);

        let (muro, mut visitante) = tokio::io::duplex(8);
        let lento = tokio::spawn(async move {
            let mut b = [0; 8];
            for _ in 0..8 {
                sleep(Duration::from_millis(60)).await;
                visitante.read_exact(&mut b).await.unwrap();
            }
        });
        // Tarda más que el plazo en total, pero nunca se para tanto.
        ConPlazo::new(muro, plazo).write_all(&[0; 64]).await.unwrap();
        lento.await.unwrap();
    }
}
