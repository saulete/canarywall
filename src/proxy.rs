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
    lock::Take,
    origin::{join, Origin},
};

const CONNECT: Duration = Duration::from_secs(3);
/// Node cierra a los 5 s las conexiones sin uso. Hay que soltarlas antes: reutilizar una justo
/// cuando se cierra acaba en 502, y un POST no se puede repetir.
const IDLE: Duration = Duration::from_secs(4);
/// Silencio máximo a mitad de una respuesta.
const SILENCE: Duration = Duration::from_secs(60);

/// Lo que un cebo copia del upstream. Solo se copia lo que el upstream mande.
const FINGERPRINT_HEADERS: [&str; 9] = [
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
    timeout_seconds: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self { host: "original".into(), timeout_seconds: 60 }
    }
}

pub struct Proxy {
    upstream: String,
    cfg: Config,
    client: reqwest::Client,
    fingerprint: Mutex<Option<HeaderMap>>,
}

pub fn client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(CONNECT)
        .pool_idle_timeout(IDLE)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
}

impl Proxy {
    pub fn new(upstream: &str, cfg: Config, client: reqwest::Client) -> Result<Self, String> {
        reqwest::Url::parse(upstream).map_err(|e| format!("upstream: {e}"))?;
        HeaderValue::from_str(&cfg.host).map_err(|e| format!("host: {e}"))?;
        Ok(Self {
            upstream: upstream.trim_end_matches('/').to_string(),
            cfg,
            client,
            fingerprint: Mutex::default(),
        })
    }

    pub fn url(&self, pq: &str) -> Option<reqwest::Url> {
        if !pq.starts_with('/') {
            return None;
        }
        reqwest::Url::parse(&format!("{}{pq}", self.upstream)).ok()
    }

    /// Pide la portada hasta conocer la huella; después la refresca el tráfico normal.
    pub async fn probe_fingerprint(&self) {
        let mut pause = Duration::from_secs(1);
        while self.fingerprint.take().is_none() {
            let request = self.client.get(format!("{}/", self.upstream));
            if let Ok(r) = request.timeout(Duration::from_secs(10)).send().await {
                self.learn_fingerprint(r.status(), r.headers());
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(Duration::from_secs(60));
        }
    }

    fn learn_fingerprint(&self, status: StatusCode, headers: &HeaderMap) {
        let html = headers
            .get(header::CONTENT_TYPE)
            .is_some_and(|v| v.as_bytes().starts_with(b"text/html"));
        // Se prefiere una página; si la web no sirve HTML, vale lo primero que conteste.
        if status.is_server_error() || (!html && self.fingerprint.take().is_some()) {
            return;
        }
        let mut nueva = HeaderMap::new();
        for n in FINGERPRINT_HEADERS {
            for v in headers.get_all(n) {
                nueva.append(HeaderName::from_static(n), v.clone());
            }
        }
        *self.fingerprint.take() = Some(nueva);
    }

    pub fn set_fingerprint(&self, headers: &mut HeaderMap) {
        if let Some(h) = &*self.fingerprint.take() {
            for (n, v) in h {
                headers.append(n, v.clone());
            }
        }
    }

    /// ¿No hay nada en esta ruta? Se pregunta con el Host del visitante y sin sus credenciales.
    pub async fn gives_404(&self, path: &str, visitor: &HeaderMap, reliable: bool) -> bool {
        let Some(url) = self.url(path) else {
            return false;
        };
        let mut headers = HeaderMap::new();
        for n in ["host", "x-forwarded-host", "x-forwarded-proto"] {
            if let Some(v) = visitor.get(n) {
                headers.insert(n, v.clone());
            }
        }
        self.forward_headers(&mut headers, IpAddr::from([127, 0, 0, 1]), reliable);
        let r = self.client.get(url).headers(headers).send().await;
        r.is_ok_and(|r| matches!(r.status(), StatusCode::NOT_FOUND | StatusCode::GONE))
    }

    /// Genérico a propósito: el detalle solo va a stderr.
    pub fn error_502(&self, reason: &str) -> Response {
        eprintln!("upstream: {reason}");
        let html = "<html><head><title>502 Bad Gateway</title></head>\
                    <body><h1>502 Bad Gateway</h1></body></html>\n";
        let mut r = (StatusCode::BAD_GATEWAY, Html(html)).into_response();
        self.set_fingerprint(r.headers_mut());
        r
    }

    /// Host y X-Forwarded-* tal como los necesita la web de detrás.
    fn forward_headers(&self, headers: &mut HeaderMap, connection: IpAddr, reliable: bool) {
        strip_newline(headers);
        if !reliable {
            headers.remove("x-forwarded-host");
            // El esquema sí lo pone la plataforma en toda petición, y quitarlo podría meter en un bucle a
            // una web que redirige a https. Solo se descarta lo que no es un esquema.
            let vale = |v: &HeaderValue| [&b"http"[..], b"https"].contains(&v.as_bytes());
            if !headers.get_all("x-forwarded-proto").iter().all(vale) {
                headers.remove("x-forwarded-proto");
            }
        }
        let original = headers.get(header::HOST).cloned();
        match self.cfg.host.as_str() {
            "original" => {}
            "upstream" => {
                headers.remove(header::HOST); // lo pone el cliente HTTP a partir de la URL
            }
            fijo => {
                if let Ok(v) = HeaderValue::from_str(fijo) {
                    headers.insert(header::HOST, v);
                }
            }
        }
        // Si el edge ya las puso, se respetan.
        if let Some(h) = original {
            headers.entry("x-forwarded-host").or_insert(h);
        }
        headers.entry("x-forwarded-proto")
            .or_insert(HeaderValue::from_static("http"));
        let xff = match join(headers, "x-forwarded-for") {
            Some(p) => format!("{p}, {connection}"),
            None => connection.to_string(),
        };
        if let Ok(v) = HeaderValue::from_str(&xff) {
            headers.insert("x-forwarded-for", v);
        }
    }

    pub async fn forward(&self, url: reqwest::Url, origin: &Origin, req: Request) -> Response {
        let (parts, body) = req.into_parts();
        let mut headers = parts.headers;
        self.forward_headers(&mut headers, origin.connection, origin.reliable);

        let wait = Duration::from_secs(self.cfg.timeout_seconds);
        let mut out = self.client.request(parts.method, url).headers(headers);
        let activity = Arc::new(Mutex::new(Instant::now()));
        if !body.is_end_stream() {
            let clock = activity.clone();
            out = out.body(reqwest::Body::wrap_stream(
                body.into_data_stream().inspect(move |_| {
                    *clock.take() = Instant::now();
                }),
            ));
        }

        let sending = out.send();
        tokio::pin!(sending);
        let resp = loop {
            let ratelimit = *activity.take() + wait;
            tokio::select! {
                r = &mut sending => match r {
                    Ok(r) => break r,
                    // Sin URL: la query puede llevar datos del visitante.
                    Err(e) => return self.error_502(&format!("{:?}", e.without_url())),
                },
                _ = tokio::time::sleep_until(ratelimit.into()) => {
                    if *activity.take() + wait <= Instant::now() {
                        return self.error_502("no responde a tiempo");
                    }
                }
            }
        };
        self.learn_fingerprint(resp.status(), resp.headers());
        stream_back(resp)
    }
}

fn stream_back(resp: reqwest::Response) -> Response {
    let status = resp.status();
    let mut headers = resp.headers().clone();
    strip_newline(&mut headers);
    let chunks = stream::unfold(Some(resp.bytes_stream().boxed()), |s| async {
        let mut s = s?;
        match tokio::time::timeout(SILENCE, s.next()).await {
            Ok(Some(Ok(b))) => Some((Ok(b), Some(s))),
            Ok(Some(Err(e))) => Some((Err(std::io::Error::other(e)), None)),
            Ok(None) => None,
            Err(_) => Some((Err(std::io::ErrorKind::TimedOut.into()), None)),
        }
    });
    let mut out = Response::new(Body::from_stream(chunks));
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    out
}

/// Cabeceras que solo valen para un salto y no se reenvían.
fn strip_newline(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|n| n.trim().parse().ok())
        .collect();
    for n in named {
        headers.remove(n);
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
        headers.remove(n);
    }
}
