//! robots.txt: the upstream's, plus a Disallow for each decoy that returns 404 on that site.
//!
//! An honest bot thus avoids the decoys, and whoever requests them afterwards gives itself away.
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

use crate::{origin::Origin, proxy::Proxy};

const VALIDITY: Duration = Duration::from_secs(3600);
/// A made-up Host must not multiply the requests to the upstream.
const BETWEEN_PROBES: Duration = Duration::from_secs(60);
const MAX_BYTES: usize = 512 * 1024;

#[derive(Deserialize, Serialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Off: the list reveals that there is a wall.
    list_decoys: bool,
}

#[derive(Default)]
struct Status {
    last: Option<Instant>,
    by_host: HashMap<Vec<u8>, (Instant, Vec<String>)>,
}

pub struct Robots {
    cfg: Config,
    /// Exact paths from the catalog. A folder Disallow could hide real pages.
    paths: Vec<String>,
    status: Mutex<Status>,
}

impl Robots {
    pub fn new(cfg: Config, paths: Vec<String>) -> Self {
        Self { cfg, paths, status: Mutex::default() }
    }

    pub async fn respond(
        &self,
        proxy: &Proxy,
        url: reqwest::Url,
        origin: &Origin,
        mut req: Request,
    ) -> Response {
        let readable = matches!(*req.method(), Method::GET | Method::HEAD);
        let decoys = if self.cfg.list_decoys && readable {
            self.missing(proxy, req.headers(), origin.reliable).await
        } else {
            Vec::new()
        };
        if decoys.is_empty() {
            return proxy.forward(url, origin, req).await;
        }
        let is_head = req.method() == Method::HEAD;
        for n in [
            header::IF_NONE_MATCH,
            header::IF_MODIFIED_SINCE,
            header::RANGE,
            header::ACCEPT_ENCODING,
        ] {
            req.headers_mut().remove(n);
        }
        let mut resp = proxy.forward(url, origin, req).await;
        let block = format!("User-agent: *\n{}", decoys.concat());

        if matches!(resp.status(), StatusCode::NOT_FOUND | StatusCode::GONE) {
            let mut fresh = Response::new(Body::from(block));
            let kind = HeaderValue::from_static("text/plain; charset=utf-8");
            fresh.headers_mut().insert(header::CONTENT_TYPE, kind);
            proxy.set_fingerprint(fresh.headers_mut());
            return fresh;
        }
        let headers = resp.headers();
        let empieza = |n, v: &[u8]| headers.get(n).is_some_and(|t: &HeaderValue| t.as_bytes().starts_with(v));
        let big = headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
            .is_some_and(|n| n > MAX_BYTES);
        if resp.status() != StatusCode::OK
            || !empieza(header::CONTENT_TYPE, b"text/plain")
            || headers.contains_key(header::CONTENT_ENCODING)
            || big
        {
            return resp;
        }
        for n in [header::CONTENT_LENGTH, header::ETAG, header::LAST_MODIFIED, header::ACCEPT_RANGES] {
            resp.headers_mut().remove(n);
        }
        if is_head {
            return resp;
        }
        let (parts, body) = resp.into_parts();
        let read_buf = timeout(Duration::from_secs(10), axum::body::to_bytes(body, MAX_BYTES)).await;
        let Ok(Ok(original)) = read_buf else {
            return proxy.error_502("partial robots.txt");
        };
        let text = [&original[..], b"\n\n", block.as_bytes()].concat();
        Response::from_parts(parts, Body::from(text))
    }

    /// Disallow lines for the decoys that right now return 404 on the upstream.
    async fn missing(&self, proxy: &Proxy, headers: &HeaderMap, reliable: bool) -> Vec<String> {
        let host = headers.get(header::HOST).map(|h| h.as_bytes().to_vec()).unwrap_or_default();
        // If a probe is already running, this robots.txt is served as-is.
        let Ok(mut status) = self.status.try_lock() else {
            return Vec::new();
        };
        if let Some((when, list)) = status.by_host.get(&host) {
            if when.elapsed() < VALIDITY {
                return list.clone();
            }
        }
        if status.last.is_some_and(|t| t.elapsed() < BETWEEN_PROBES) {
            return Vec::new();
        }
        status.last = Some(Instant::now());
        let probes = self.paths.iter().map(|r| async move {
            let absent = timeout(Duration::from_secs(5), proxy.gives_404(r, headers, reliable)).await;
            // The $ avoids hiding real paths that merely start the same (/llm and /llms.txt).
            (absent == Ok(true)).then(|| format!("Disallow: {r}$\n"))
        });
        let list: Vec<String> = join_all(probes).await.into_iter().flatten().collect();
        if status.by_host.len() >= 100 {
            status.by_host.clear();
        }
        status.by_host.insert(host, (Instant::now(), list.clone()));
        list
    }
}
