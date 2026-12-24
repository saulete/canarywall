//! robots.txt: el del upstream, más un Disallow por cada cebo que en esa web da 404.
//!
//! Un bot honesto evita así los cebos y quien los pide después se delata.
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use axum::{
    body::Body,
    extract::Request,
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::Response,
};
use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use tokio::{sync::Mutex, time::timeout};

use crate::{origen::Origen, proxy::Proxy};

const VIGENCIA: Duration = Duration::from_secs(3600);
/// Un Host inventado no debe multiplicar las peticiones al upstream.
const ENTRE_SONDEOS: Duration = Duration::from_secs(60);
const MAX_BYTES: usize = 512 * 1024;

#[derive(Deserialize, Serialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Apagado: la lista delata que hay un muro.
    listar_cebos: bool,
}

#[derive(Default)]
struct Estado {
    ultimo: Option<Instant>,
    por_host: HashMap<Vec<u8>, (Instant, Vec<String>)>,
}

pub struct Robots {
    cfg: Config,
    /// Rutas exactas del catálogo. Un Disallow de carpeta podría tapar páginas reales.
    rutas: Vec<String>,
    estado: Mutex<Estado>,
}

impl Robots {
    pub fn new(cfg: Config, rutas: Vec<String>) -> Self {
        Self { cfg, rutas, estado: Mutex::default() }
    }

    pub async fn responde(
        &self,
        proxy: &Proxy,
        url: reqwest::Url,
        origen: &Origen,
        mut req: Request,
    ) -> Response {
        let leer = matches!(*req.method(), Method::GET | Method::HEAD);
        let cebos = if self.cfg.listar_cebos && leer {
            self.ausentes(proxy, req.headers(), origen.fiable).await
        } else {
            Vec::new()
        };
        if cebos.is_empty() {
            return proxy.reenvia(url, origen, req).await;
        }
        let es_head = req.method() == Method::HEAD;
        for n in [
            header::IF_NONE_MATCH,
            header::IF_MODIFIED_SINCE,
            header::RANGE,
            header::ACCEPT_ENCODING,
        ] {
            req.headers_mut().remove(n);
        }
        let mut resp = proxy.reenvia(url, origen, req).await;
        let bloque = format!("User-agent: *\n{}", cebos.concat());

        if matches!(resp.status(), StatusCode::NOT_FOUND | StatusCode::GONE) {
            let mut nueva = Response::new(Body::from(bloque));
            let tipo = HeaderValue::from_static("text/plain; charset=utf-8");
            nueva.headers_mut().insert(header::CONTENT_TYPE, tipo);
            proxy.pon_huella(nueva.headers_mut());
            return nueva;
        }
        let cab = resp.headers();
        let empieza = |n, v: &[u8]| cab.get(n).is_some_and(|t: &HeaderValue| t.as_bytes().starts_with(v));
        let grande = cab
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
            .is_some_and(|n| n > MAX_BYTES);
        if resp.status() != StatusCode::OK
            || !empieza(header::CONTENT_TYPE, b"text/plain")
            || cab.contains_key(header::CONTENT_ENCODING)
            || grande
        {
            return resp;
        }
        for n in [header::CONTENT_LENGTH, header::ETAG, header::LAST_MODIFIED, header::ACCEPT_RANGES] {
            resp.headers_mut().remove(n);
        }
        if es_head {
            return resp;
        }
        let (partes, cuerpo) = resp.into_parts();
        let leido = timeout(Duration::from_secs(10), axum::body::to_bytes(cuerpo, MAX_BYTES)).await;
        let Ok(Ok(original)) = leido else {
            return proxy.error_502("robots.txt a medias");
        };
        let texto = [&original[..], b"\n\n", bloque.as_bytes()].concat();
        Response::from_parts(partes, Body::from(texto))
    }

    /// Líneas Disallow de los cebos que ahora mismo dan 404 en el upstream.
    async fn ausentes(&self, proxy: &Proxy, cab: &HeaderMap, fiable: bool) -> Vec<String> {
        let host = cab.get(header::HOST).map(|h| h.as_bytes().to_vec()).unwrap_or_default();
        // Si ya hay un sondeo en marcha, este robots.txt sale tal cual.
        let Ok(mut estado) = self.estado.try_lock() else {
            return Vec::new();
        };
        if let Some((cuando, lista)) = estado.por_host.get(&host) {
            if cuando.elapsed() < VIGENCIA {
                return lista.clone();
            }
        }
        if estado.ultimo.is_some_and(|t| t.elapsed() < ENTRE_SONDEOS) {
            return Vec::new();
        }
        estado.ultimo = Some(Instant::now());
        let sondeos = self.rutas.iter().map(|r| async move {
            let falta = timeout(Duration::from_secs(5), proxy.da_404(r, cab, fiable)).await;
            // El $ evita tapar rutas reales que solo empiecen igual (/llm y /llms.txt).
            (falta == Ok(true)).then(|| format!("Disallow: {r}$\n"))
        });
        let lista: Vec<String> = join_all(sondeos).await.into_iter().flatten().collect();
        if estado.por_host.len() >= 100 {
            estado.por_host.clear();
        }
        estado.por_host.insert(host, (Instant::now(), lista.clone()));
        lista
    }
}
