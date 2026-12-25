//! Trap paths: when to serve a decoy and how.
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    body::{Body, Bytes, HttpBody},
    extract::Request,
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::Response,
};
use futures_util::stream;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{
    alert::Alert,
    canary::{Issued, Secret},
    lock::Take,
    catalog::{self, Decoy, Context, Families, Reply},
    store::{fingerprint, Fingerprint, Store},
    origin::{join, Origin},
    patterns::{normalize, Pattern},
    prompts::Capture,
    log::{Event, Log},
};

/// A path that answered something other than 404 carries no decoy for this long, even if it later
/// returns a 404: it is a real path (an API that cannot find an item, a page behind a session).
pub const ALIVE: Duration = Duration::from_secs(24 * 3600);
const MAX_CACHE: usize = 10_000;
/// With these, a site can answer as if another path or another host had been requested.
const REWRITE_THE_ROUTE: [&str; 7] = [
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-prefix",
    "forwarded",
    "x-original-url",
    "x-rewrite-url",
    "x-http-method-override",
];

/// A trap added in the config, apart from the catalog.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Extra {
    path: String,
    decoy: Decoy,
    #[serde(default)]
    tarpit: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Probe {
    /// How long a 404 on a path is remembered. A new page may take this long to show up
    /// if its path matches a decoy.
    cache_seconds: u64,
}

impl Default for Probe {
    fn default() -> Self {
        Self { cache_seconds: 300 }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tarpit {
    chunk_bytes: usize,
    pause_ms: u64,
    max_seconds: u64,
    max_connections: usize,
}

impl Default for Tarpit {
    fn default() -> Self {
        Self { chunk_bytes: 24, pause_ms: 400, max_seconds: 20, max_connections: 50 }
    }
}

struct Trap {
    name: String,
    pattern: Pattern,
    decoy: Decoy,
    tarpit: bool,
}

/// What is needed from the request once it has been forwarded.
pub struct Visit {
    method: Method,
    uri: String,
    path: String,
    headers: HeaderMap,
    query: Vec<u8>,
    has_body: bool,
    key: Option<String>,
    pub has_canary: bool,
}

impl Visit {
    /// With a cookie, key or body, a 404 may be specific to that request: it neither uses nor fills the cache.
    fn is_any(&self) -> bool {
        self.key.is_none()
            && !self.has_body
            && !self.headers.contains_key(header::COOKIE)
            && !self.headers.contains_key(header::AUTHORIZATION)
    }

    fn parts(&self) -> [Vec<u8>; 3] {
        let host = self.headers.get(header::HOST).map(|h| h.as_bytes()).unwrap_or_default();
        [self.method.as_str().into(), host.to_ascii_lowercase(), self.path.clone().into()]
    }

    /// That a path exists holds for the whole path, with any query.
    fn as_alive(&self) -> Fingerprint {
        fingerprint(self.parts().iter().map(Vec::as_slice))
    }

    /// That it is missing holds only for an identical request: otherwise a forced 404 would hide the real page.
    fn as_missing(&self) -> Fingerprint {
        let rewrites = REWRITE_THE_ROUTE.map(|n| join(&self.headers, n).unwrap_or_default().into_bytes());
        let parts = self.parts();
        fingerprint(parts.iter().chain([&self.query]).chain(&rewrites).map(Vec::as_slice))
    }
}

pub struct Traps {
    list: Vec<Trap>,
    /// Separate, so that filling one with 404s does not make the existing paths be forgotten.
    alive: Mutex<Store>,
    missing: Mutex<Store>,
    tarpit: Tarpit,
    slots: Arc<Semaphore>,
    secret: Secret,
    issued: Issued,
    /// Path of the fake gateway the canaries point to.
    gateway: Option<&'static str>,
    /// Credulous mode: with the canary key, a plausible 200 instead of the 429 quota error (off by default).
    credulous: bool,
    log: Arc<Log>,
    alert: Arc<Alert>,
}

impl Traps {
    pub fn new(
        families: &Families,
        extras: Vec<Extra>,
        probe: Probe,
        tarpit: Tarpit,
        secret: Secret,
        log: Arc<Log>,
        alert: Alert,
    ) -> Result<Self, String> {
        let extras = extras.into_iter().map(|e| (e.path, e.decoy, e.tarpit));
        let catalog = families.traps().into_iter().map(|(r, c, t)| (r.to_string(), c, t));
        let list = extras
            .chain(catalog)
            .map(|(name, decoy, tarpit)| {
                let pattern = match Pattern::new(&name)? {
                    Pattern::Exact(r) => Pattern::Exact(normalize(&r)),
                    Pattern::Folder(r) => Pattern::Folder(normalize(&r) + "/"),
                    re => re,
                };
                Ok(Trap { name, pattern, decoy, tarpit })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(Self {
            list,
            alive: Mutex::new(Store::new(ALIVE, MAX_CACHE)),
            missing: Mutex::new(Store::new(Duration::from_secs(probe.cache_seconds), MAX_CACHE)),
            slots: Arc::new(Semaphore::new(tarpit.max_connections)),
            tarpit,
            secret,
            issued: Issued::default(),
            gateway: None,
            credulous: false,
            log,
            alert: Arc::new(alert),
        })
    }

    /// Turns on credulous mode (see `Context::credulous`).
    pub fn with_credulous(mut self, credulous: bool) -> Self {
        self.credulous = credulous;
        self
    }

    /// Chooses where the canaries point: a path the wall actually serves.
    pub fn with_gateway(mut self, allowed: impl Fn(&str) -> bool) -> Self {
        self.gateway = ["/llm/v1", "/litellm/v1", "/v1"].into_iter().find(|p| {
            let path = format!("{p}/chat/completions");
            let trap = self.list.iter().find(|t| t.pattern.matches(&path));
            trap.is_some_and(|t| t.decoy == Decoy::Gateway) && !allowed(&path)
        });
        self
    }

    /// Exact paths, for robots.txt.
    pub fn exact_paths(&self) -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        for t in &self.list {
            if let Pattern::Exact(r) = &t.pattern {
                if !v.contains(r) {
                    v.push(r.clone());
                }
            }
        }
        v
    }

    #[cfg(test)]
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.list.iter().map(|t| t.name.as_str())
    }

    /// Position of the trap matching the path, if any.
    pub fn find(&self, path: &str) -> Option<usize> {
        let path = normalize(path);
        self.list.iter().position(|t| t.pattern.matches(&path))
    }

    pub fn visit(&self, url: &reqwest::Url, req: &Request) -> Visit {
        let key = presented_key(req.headers(), url.query());
        Visit {
            method: req.method().clone(),
            uri: req.uri().to_string(),
            path: url.path().to_string(),
            query: url.query().unwrap_or_default().into(),
            has_body: !req.body().is_end_stream(),
            headers: req.headers().clone(),
            has_canary: key.as_ref().is_some_and(|c| self.secret.is_canary(c)),
            key,
        }
    }

    /// It is already known to return 404: no need to bother the upstream.
    pub fn known_missing(&self, v: &Visit) -> bool {
        let now = Instant::now();
        v.is_any()
            && self.missing.take().remembers(&v.as_missing(), now)
            && !self.alive.take().remembers(&v.as_alive(), now)
    }

    /// What the upstream answered decides: there is a decoy only where there is nothing.
    pub fn hits_decoy(&self, v: &Visit, status: StatusCode) -> bool {
        let now = Instant::now();
        if status.is_server_error() {
            return false;
        }
        if matches!(status, StatusCode::NOT_FOUND | StatusCode::GONE) {
            if self.alive.take().remembers(&v.as_alive(), now) {
                return false;
            }
            if v.is_any() {
                self.missing.take().record(v.as_missing(), now);
            }
            return true;
        }
        // The path really exists only if the upstream confirms it with a status about the
        // resource (2xx/3xx) or an access barrier (401/403). A 4xx about the *request*
        // (400, 405, 413, 414, 416, 429, 431...) says nothing about whether the path exists: it does not
        // poison the decoy (it would mark it alive for 24 h with a single crafted request), it only
        // keeps it from being served this time.
        if status.is_success()
            || status.is_redirection()
            || matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
        {
            self.alive.take().record(v.as_alive(), now);
        }
        false
    }

    /// It is the fake gateway and there is no record that the site has a real API there.
    pub fn has_prompt(&self, trap: usize, v: &Visit) -> bool {
        self.list[trap].decoy == Decoy::Gateway
            && !self.alive.take().remembers(&v.as_alive(), Instant::now())
    }

    pub fn respond(&self, trap: usize, v: &Visit, origin: &Origin, copy: Option<Capture>) -> Response {
        let t = &self.list[trap];
        let canary = t.decoy.has_canary().then(|| {
            let ip = (!origin.dubious && self.log.keeps_ips()).then_some(origin.ip);
            self.issued.for_ip(&self.secret, ip, Instant::now())
        });
        let mut r = self.prepare(t.decoy, v, canary.as_deref().unwrap_or_default());

        let text = |n: &str| join(&v.headers, n).map(|v| truncate(&v));
        let mut event = Event {
            time: chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, false),
            ip: origin.ip.to_string(),
            ip_source: origin.source,
            ip_verified: origin.verified,
            ip_connection: origin.connection.to_string(),
            cf_connecting_ip: text("cf-connecting-ip"),
            x_real_ip: text("x-real-ip"),
            x_forwarded_for: text("x-forwarded-for"),
            method: truncate(v.method.as_str()),
            host: text("host").unwrap_or_default(),
            x_forwarded_host: text("x-forwarded-host"),
            path: truncate(&without_values(&v.uri)),
            user_agent: text("user-agent").unwrap_or_default(),
            trap: t.name.clone(),
            // With HEAD the body does not travel: no one took the key.
            canary: canary.filter(|_| v.method != Method::HEAD && !r.body.is_empty()),
            presented_key: v
                .key
                .as_ref()
                .map(|c| if v.has_canary { c.clone() } else { mask(c) }),
            canary_used: v.has_canary,
            status: r.status.as_u16(),
            prompt: None,
            position: 0,
        };
        if let Some(c) = copy {
            c.save(&mut event);
        }
        self.log.record(&mut event);
        if event.canary_used {
            self.alert.clone().canary_used(event, self.log.clone());
        }

        let len = r.body.len();
        let slot = t
            .tarpit
            .then(|| self.slots.clone().try_acquire_owned().ok())
            .flatten();
        let body = match slot {
            Some(p) => self.drip_body(r.body.into(), p),
            None => Body::from(r.body),
        };
        if !r.kind.is_empty() {
            r.headers.push(("content-type", r.kind.into()));
        }
        if r.status != StatusCode::NOT_MODIFIED {
            r.headers.push(("content-length", len.to_string()));
        }
        let mut resp = Response::new(body);
        *resp.status_mut() = r.status;
        for (n, v) in r.headers {
            if let Ok(v) = HeaderValue::from_str(&v) {
                resp.headers_mut().insert(n, v);
            }
        }
        resp
    }

    fn prepare(&self, decoy: Decoy, v: &Visit, canary: &str) -> Reply {
        let base = public_base(&v.headers);
        let api = match self.gateway {
            Some(p) => format!("{base}{p}"),
            None => "https://llm.internal/v1".into(),
        };
        decoy.respond(&Context {
            secret: &self.secret,
            canary,
            base: &base,
            api: &api,
            path: &normalize(&v.path),
            is_post: v.method == Method::POST,
            key: v.key.as_deref(),
            headers: &v.headers,
            has_canary: v.has_canary,
            credulous: self.credulous,
            now: chrono::Utc::now(),
            random: rand::random(),
        })
    }

    /// Rebuilds the response of an already-logged hit, with the key that bot took. It is neither
    /// logged nor alerted. `None`: that trap no longer exists.
    pub fn replay(&self, e: &Event) -> Option<(Reply, Option<Value>)> {
        let t = self.list.iter().find(|t| t.name == e.trap)?;
        let full = if e.path.starts_with('/') { format!("http://web{}", e.path) } else { e.path.clone() };
        let path = reqwest::Url::parse(&full).ok()?.path().to_string();
        // Of a foreign key only the ends are stored: it is padded so OpenAI would mask it the same way.
        let key = e.presented_key.as_ref().map(|c| match c.split_once('…') {
            Some((ini, end)) if !e.canary_used && !end.is_empty() => format!("{ini}…………{}{end}", "*".repeat(9)),
            _ => c.clone(),
        });
        // The scheme is not stored: from the outside it is https.
        let local = ["localhost", "127.0.0.1"].iter().any(|h| e.host.split(':').next() == Some(h));
        let v = Visit {
            method: e.method.parse().unwrap_or_default(),
            uri: e.path.clone(),
            path,
            query: Vec::new(),
            has_body: false,
            headers: headers(&e.host, if local { "http" } else { "https" }),
            key,
            has_canary: e.canary_used,
        };
        let r = self.prepare(t.decoy, &v, e.canary.as_deref().unwrap_or_default());
        Some((r, t.tarpit.then(|| self.drip())))
    }

    fn drip(&self) -> Value {
        let c = &self.tarpit;
        json!({ "chunk": c.chunk_bytes.max(1), "pause_ms": c.pause_ms, "max_seconds": c.max_seconds })
    }

    /// What a bot would receive, for the panel: neither logged nor alerted, and the canary belongs to no one.
    /// With no active trap, what it would give with its family on. `None`: it is not in the catalog.
    pub fn preview(
        &self,
        trap: Option<usize>,
        method: &str,
        path: &str,
        host: &str,
        with_canary: bool,
    ) -> Option<(Reply, Option<Value>)> {
        let (decoy, drip_body) = match trap {
            Some(i) => (self.list[i].decoy, self.list[i].tarpit),
            None => catalog::decoy_of(path)?,
        };
        let canary = self.secret.new_canary();
        let v = Visit {
            method: method.parse().unwrap_or_default(),
            uri: path.into(),
            path: path.into(),
            query: Vec::new(),
            has_body: false,
            headers: headers(host, "https"),
            key: with_canary.then(|| canary.clone()),
            has_canary: with_canary,
        };
        Some((self.prepare(decoy, &v, &canary), drip_body.then(|| self.drip())))
    }

    /// Releases the body in little chunks; the slot frees up when it finishes or if the client leaves.
    fn drip_body(&self, body: Bytes, slot: OwnedSemaphorePermit) -> Body {
        let chunk = self.tarpit.chunk_bytes.max(1);
        let pause = Duration::from_millis(self.tarpit.pause_ms);
        let end = Instant::now() + Duration::from_secs(self.tarpit.max_seconds);
        Body::from_stream(stream::unfold(
            (body, slot),
            move |(mut rest, slot)| async move {
                if rest.is_empty() {
                    return None;
                }
                tokio::time::sleep(pause).await;
                let n = if Instant::now() >= end { rest.len() } else { chunk.min(rest.len()) };
                let out = rest.split_to(n);
                Some((Ok::<_, std::io::Error>(out), (rest, slot)))
            },
        ))
    }
}

fn headers(host: &str, scheme: &'static str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Ok(h) = HeaderValue::from_str(host) {
        headers.insert(header::HOST, h);
    }
    headers.insert("x-forwarded-proto", HeaderValue::from_static(scheme));
    headers
}

/// The site as the visitor requested it, so the decoy points them to the fake gateway.
fn public_base(headers: &HeaderMap) -> String {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|h| h.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c)))
        .unwrap_or("app.internal");
    let https = join(headers, "x-forwarded-proto").is_some_and(|p| p.starts_with("https"));
    format!("{}://{host}", if https { "https" } else { "http" })
}

/// The query without the values, which may be someone's data: the parameter names remain.
fn without_values(uri: &str) -> String {
    let Some((path, query)) = uri.split_once('?') else { return uri.into() };
    let name = |n: &str| n.len() <= 40 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.[]".contains(&b));
    let parts: Vec<String> = query
        .split('&')
        .map(|p| match p.split_once('=') {
            Some((n, "")) if name(n) => format!("{n}="),
            Some((n, _)) if name(n) => format!("{n}=…"),
            _ if p.is_empty() => String::new(),
            _ => "…".into(),
        })
        .collect();
    format!("{path}?{}", parts.join("&"))
}

fn truncate(s: &str) -> String {
    s.chars().take(512).collect()
}

/// The three usual headers for sending an API key, and, failing that, the query
/// (`?api_key=…` or `?key=…`): some clients put the key in the URL (G12).
fn presented_key(headers: &HeaderMap, query: Option<&str>) -> Option<String> {
    let value = |n: &str| headers.get(n)?.to_str().ok().map(str::trim);
    let bearer = value("authorization").and_then(|v| {
        let (kind, key) = v.split_once(' ')?;
        kind.eq_ignore_ascii_case("bearer").then(|| key.trim())
    });
    bearer
        .or_else(|| value("x-api-key"))
        .or_else(|| value("api-key"))
        .filter(|c| !c.is_empty())
        .map(String::from)
        .or_else(|| key_in_query(query?))
}

/// Looks for the key in the query's `api_key` or `key` parameters.
fn key_in_query(query: &str) -> Option<String> {
    query.split('&').find_map(|p| {
        let (n, v) = p.split_once('=')?;
        (matches!(n, "api_key" | "key") && !v.is_empty()).then(|| v.to_string())
    })
}

/// It may be a third party's real key: it is not stored in full.
pub fn mask(key: &str) -> String {
    let n = key.chars().count();
    if n < 16 {
        return "…".into();
    }
    let end: String = key.chars().skip(n - 4).collect();
    format!("{}…{end}", key.chars().take(3).collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_is_detected_in_the_query() {
        // Some clients send the key in the URL instead of in a header (G12).
        assert_eq!(key_in_query("api_key=sk-abc123").as_deref(), Some("sk-abc123"));
        assert_eq!(key_in_query("a=1&key=sk-xyz&b=2").as_deref(), Some("sk-xyz"));
        // Nothing to extract: no known parameter, no empty value.
        assert_eq!(key_in_query("foo=bar&baz"), None);
        assert_eq!(key_in_query("api_key="), None);
    }

    #[test]
    fn presented_key_prefers_the_header_and_otherwise_falls_back_to_the_query() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer sk-de-cabecera".parse().unwrap());
        // With a header, the header is used even if the query carries another.
        assert_eq!(presented_key(&headers, Some("api_key=sk-de-query")).as_deref(), Some("sk-de-cabecera"));
        // Without a header, the one from the query is used.
        assert_eq!(presented_key(&HeaderMap::new(), Some("api_key=sk-de-query")).as_deref(), Some("sk-de-query"));
        // With neither, nothing.
        assert_eq!(presented_key(&HeaderMap::new(), None), None);
        assert_eq!(presented_key(&HeaderMap::new(), Some("foo=bar")), None);
    }
}
