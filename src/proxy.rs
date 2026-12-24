//! Camino legítimo: reenvío en streaming en los dos sentidos.
use std::{
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    body::{Body, HttpBody},
    extract::Request,
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
};
use futures_util::{stream, StreamExt};
use serde::{Deserialize, Serialize};

use crate::{
    cerrojo::Coge,
    origen::{junta, Origen},
};

const CONEXION: Duration = Duration::from_secs(3);
/// Node cierra a los 5 s las conexiones sin uso. Hay que soltarlas antes: reutilizar una justo
/// cuando se cierra acaba en 502, y un POST no se puede repetir.
const OCIOSA: Duration = Duration::from_secs(4);
/// Silencio máximo a mitad de una respuesta.
const SILENCIO: Duration = Duration::from_secs(60);

/// Lo que un cebo copia del upstream. Solo se copia lo que el upstream mande.
const HUELLA: [&str; 9] = [
    "server",
    "x-powered-by",
    "via",
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
];

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// "original" (el que pidió el visitante), "upstream" o un valor fijo.
    host: String,
    /// Espera máxima sin cabeceras del upstream y sin que avance la subida.
    espera_segundos: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self { host: "original".into(), espera_segundos: 60 }
    }
}

pub struct Proxy {
    upstream: String,
    cfg: Config,
    cliente: reqwest::Client,
    huella: Mutex<Option<HeaderMap>>,
}

pub fn cliente() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(CONEXION)
        .pool_idle_timeout(OCIOSA)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
}

impl Proxy {
    pub fn new(upstream: &str, cfg: Config, cliente: reqwest::Client) -> Result<Self, String> {
        reqwest::Url::parse(upstream).map_err(|e| format!("upstream: {e}"))?;
        HeaderValue::from_str(&cfg.host).map_err(|e| format!("host: {e}"))?;
        Ok(Self {
            upstream: upstream.trim_end_matches('/').to_string(),
            cfg,
            cliente,
            huella: Mutex::default(),
        })
    }

    pub fn url(&self, pq: &str) -> Option<reqwest::Url> {
        if !pq.starts_with('/') {
            return None;
        }
        reqwest::Url::parse(&format!("{}{pq}", self.upstream)).ok()
    }

    /// Pide la portada hasta conocer la huella; después la refresca el tráfico normal.
    pub async fn sondea_huella(&self) {
        let mut pausa = Duration::from_secs(1);
        while self.huella.coge().is_none() {
            let peticion = self.cliente.get(format!("{}/", self.upstream));
            if let Ok(r) = peticion.timeout(Duration::from_secs(10)).send().await {
                self.aprende_huella(r.status(), r.headers());
            }
            tokio::time::sleep(pausa).await;
            pausa = (pausa * 2).min(Duration::from_secs(60));
        }
    }

    fn aprende_huella(&self, estado: StatusCode, cab: &HeaderMap) {
        let html = cab
            .get(header::CONTENT_TYPE)
            .is_some_and(|v| v.as_bytes().starts_with(b"text/html"));
        // Se prefiere una página; si la web no sirve HTML, vale lo primero que conteste.
        if estado.is_server_error() || (!html && self.huella.coge().is_some()) {
            return;
        }
        let mut nueva = HeaderMap::new();
        for n in HUELLA {
            for v in cab.get_all(n) {
                nueva.append(HeaderName::from_static(n), v.clone());
            }
        }
        *self.huella.coge() = Some(nueva);
    }

    pub fn pon_huella(&self, cab: &mut HeaderMap) {
        if let Some(h) = &*self.huella.coge() {
            for (n, v) in h {
                cab.append(n, v.clone());
            }
        }
    }

    /// ¿No hay nada en esta ruta? Se pregunta con el Host del visitante y sin sus credenciales.
    pub async fn da_404(&self, ruta: &str, visitante: &HeaderMap, fiable: bool) -> bool {
        let Some(url) = self.url(ruta) else {
            return false;
        };
        let mut cab = HeaderMap::new();
        for n in ["host", "x-forwarded-host", "x-forwarded-proto"] {
            if let Some(v) = visitante.get(n) {
                cab.insert(n, v.clone());
            }
        }
        self.cabeceras_ida(&mut cab, IpAddr::from([127, 0, 0, 1]), fiable);
        let r = self.cliente.get(url).headers(cab).send().await;
        r.is_ok_and(|r| matches!(r.status(), StatusCode::NOT_FOUND | StatusCode::GONE))
    }

    /// Genérico a propósito: el detalle solo va a stderr.
    pub fn error_502(&self, motivo: &str) -> Response {
        eprintln!("upstream: {motivo}");
        let html = "<html><head><title>502 Bad Gateway</title></head>\
                    <body><h1>502 Bad Gateway</h1></body></html>\n";
        let mut r = (StatusCode::BAD_GATEWAY, Html(html)).into_response();
        self.pon_huella(r.headers_mut());
        r
    }

    /// Host y X-Forwarded-* tal como los necesita la web de detrás.
    fn cabeceras_ida(&self, cab: &mut HeaderMap, conexion: IpAddr, fiable: bool) {
        quita_salto(cab);
        if !fiable {
            cab.remove("x-forwarded-host");
            // El esquema sí lo pone la plataforma en toda petición, y quitarlo podría meter en un bucle a
            // una web que redirige a https. Solo se descarta lo que no es un esquema.
            let vale = |v: &HeaderValue| [&b"http"[..], b"https"].contains(&v.as_bytes());
            if !cab.get_all("x-forwarded-proto").iter().all(vale) {
                cab.remove("x-forwarded-proto");
            }
        }
        let original = cab.get(header::HOST).cloned();
        match self.cfg.host.as_str() {
            "original" => {}
            "upstream" => {
                cab.remove(header::HOST); // lo pone el cliente HTTP a partir de la URL
            }
            fijo => {
                if let Ok(v) = HeaderValue::from_str(fijo) {
                    cab.insert(header::HOST, v);
                }
            }
        }
        // Si el edge ya las puso, se respetan.
        if let Some(h) = original {
            cab.entry("x-forwarded-host").or_insert(h);
        }
        cab.entry("x-forwarded-proto")
            .or_insert(HeaderValue::from_static("http"));
        let xff = match junta(cab, "x-forwarded-for") {
            Some(p) => format!("{p}, {conexion}"),
            None => conexion.to_string(),
        };
        if let Ok(v) = HeaderValue::from_str(&xff) {
            cab.insert("x-forwarded-for", v);
        }
    }

    pub async fn reenvia(&self, url: reqwest::Url, origen: &Origen, req: Request) -> Response {
        let (partes, cuerpo) = req.into_parts();
        let mut cab = partes.headers;
        self.cabeceras_ida(&mut cab, origen.conexion, origen.fiable);

        let espera = Duration::from_secs(self.cfg.espera_segundos);
        let mut salida = self.cliente.request(partes.method, url).headers(cab);
        let actividad = Arc::new(Mutex::new(Instant::now()));
        if !cuerpo.is_end_stream() {
            let reloj = actividad.clone();
            salida = salida.body(reqwest::Body::wrap_stream(
                cuerpo.into_data_stream().inspect(move |_| {
                    *reloj.coge() = Instant::now();
                }),
            ));
        }

        let envio = salida.send();
        tokio::pin!(envio);
        let resp = loop {
            let limite = *actividad.coge() + espera;
            tokio::select! {
                r = &mut envio => match r {
                    Ok(r) => break r,
                    // Sin URL: la query puede llevar datos del visitante.
                    Err(e) => return self.error_502(&format!("{:?}", e.without_url())),
                },
                _ = tokio::time::sleep_until(limite.into()) => {
                    if *actividad.coge() + espera <= Instant::now() {
                        return self.error_502("no responde a tiempo");
                    }
                }
            }
        };
        self.aprende_huella(resp.status(), resp.headers());
        de_vuelta(resp)
    }
}

fn de_vuelta(resp: reqwest::Response) -> Response {
    let estado = resp.status();
    let mut cab = resp.headers().clone();
    quita_salto(&mut cab);
    let trozos = stream::unfold(Some(resp.bytes_stream().boxed()), |s| async {
        let mut s = s?;
        match tokio::time::timeout(SILENCIO, s.next()).await {
            Ok(Some(Ok(b))) => Some((Ok(b), Some(s))),
            Ok(Some(Err(e))) => Some((Err(std::io::Error::other(e)), None)),
            Ok(None) => None,
            Err(_) => Some((Err(std::io::ErrorKind::TimedOut.into()), None)),
        }
    });
    let mut salida = Response::new(Body::from_stream(trozos));
    *salida.status_mut() = estado;
    *salida.headers_mut() = cab;
    salida
}

/// Cabeceras que solo valen para un salto y no se reenvían.
fn quita_salto(cab: &mut HeaderMap) {
    let nombradas: Vec<HeaderName> = cab
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|n| n.trim().parse().ok())
        .collect();
    for n in nombradas {
        cab.remove(n);
    }
    for n in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        cab.remove(n);
    }
}
