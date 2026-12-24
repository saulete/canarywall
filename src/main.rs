//! Wall: reverse proxy that serves decoys on the paths where the site has nothing.
//!
//! For each request: (1) allowed path, passes; (2) decoy path, the upstream is asked and
//! only if it returns 404 or 410 is the decoy served; (3) everything else, normal proxy.
mod settings;
mod alert;
mod canary;
mod catalog;
mod lock;
mod ratelimit;
mod store;
mod origin;
mod panel;
mod patterns;
mod prompts;
mod proxy;
mod log;
mod robots;
mod server;
mod traps;
#[cfg(test)]
mod tests;

use std::{
    future::IntoFuture,
    net::SocketAddr,
    sync::Arc,
    time::Instant,
};

use axum::{
    body::Body,
    extract::{ConnectInfo, Request, State},
    http::{header, Method, StatusCode},
    response::{Html, IntoResponse, Response},
    Router,
};
use serde::{Deserialize, Serialize};

use patterns::Pattern;

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    #[serde(serialize_with = "settings::without_key")]
    upstream: String,
    listen: SocketAddr,
    panel: SocketAddr,
    secret: String,
    allowed: Allowed,
    decoys: catalog::Families,
    trap: Vec<traps::Extra>,
    probe: traps::Probe,
    tarpit: traps::Tarpit,
    origin: origin::Config,
    proxy: proxy::Config,
    ratelimit: ratelimit::Config,
    log: log::Config,
    alert: alert::Config,
    robots: robots::Config,
    server: server::Config,
    capture: prompts::Config,
    /// Credulous mode: with the canary key, the fake gateway returns a plausible 200 instead of the 429
    /// quota error, so the attacker keeps the conversation going and lets out the whole jailbreak chain and the
    /// "brain" of its agent. Off by default: turn it on only in a decoy deployment.
    credulous: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            upstream: String::new(),
            listen: ([127, 0, 0, 1], 8080).into(),
            panel: ([127, 0, 0, 1], 8081).into(),
            secret: "canarywall.secret".into(),
            allowed: Default::default(),
            decoys: Default::default(),
            trap: Vec::new(),
            probe: Default::default(),
            tarpit: Default::default(),
            origin: Default::default(),
            proxy: Default::default(),
            ratelimit: Default::default(),
            log: Default::default(),
            alert: Default::default(),
            robots: Default::default(),
            server: Default::default(),
            capture: Default::default(),
            credulous: false,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct Allowed {
    /// Also adds those in `ALLOWED`.
    defaults: bool,
    paths: Vec<String>,
}

impl Default for Allowed {
    fn default() -> Self {
        Self { defaults: true, paths: Vec::new() }
    }
}

const ALLOWED: [&str; 7] = [
    "/robots.txt",
    "/sitemap.xml",
    "/favicon.ico",
    "/.well-known/acme-challenge/*",
    "/.well-known/security.txt",
    "/health",
    "/_health",
];

struct Wall {
    settings: settings::Settings,
    allowed: Vec<Pattern>,
    origin: origin::Config,
    ratelimit: ratelimit::Limiter,
    robots: robots::Robots,
    proxy: proxy::Proxy,
    traps: traps::Traps,
    prompts: Arc<prompts::Prompts>,
}

impl Wall {
    fn allowed(&self, path: &str) -> bool {
        self.allowed.iter().any(|p| p.matches(path))
    }
}

type Error = Box<dyn std::error::Error>;

#[tokio::main]
async fn main() {
    if let Err(e) = start().await {
        eprintln!("canarywall: {e}");
        std::process::exit(1);
    }
}

/// `var`: the environment variables.
fn config(var: impl Fn(&str) -> Option<String>) -> Result<(Config, settings::Provenance), Error> {
    let chosen = var("CANARYWALL_CONFIG");
    let file = chosen.as_deref().unwrap_or("canarywall.toml");
    let text = match std::fs::read_to_string(file) {
        Ok(t) => t,
        // With no file the defaults apply, unless a specific one was requested.
        Err(e) if chosen.is_none() && e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{file}: {e}").into()),
    };
    let mut cfg: Config = toml::from_str(&text).map_err(|e| format!("{file}: {e}"))?;
    let mut prov = settings::Provenance::new(file, &toml::from_str(&text)?);
    if let Some(u) = var("CANARYWALL_UPSTREAM") {
        prov.variable("upstream", "CANARYWALL_UPSTREAM");
        cfg.upstream = u;
    }
    if let Some(w) = var("CANARYWALL_ALERT_WEBHOOK") {
        prov.variable("alert.webhook", "CANARYWALL_ALERT_WEBHOOK");
        cfg.alert.webhook = Some(w);
    }
    if let Some(d) = var("CANARYWALL_DATA_DAYS") {
        prov.variable("log.personal_data_days", "CANARYWALL_DATA_DAYS");
        cfg.log.personal_data_days =
            d.parse().map_err(|e| format!("CANARYWALL_DATA_DAYS: {e}"))?;
    }
    if let Some(c) = var("CANARYWALL_CAPTURE_PROMPTS") {
        prov.variable("capture.prompts", "CANARYWALL_CAPTURE_PROMPTS");
        cfg.capture.prompts = c.trim().parse().map_err(|_| "CANARYWALL_CAPTURE_PROMPTS: true or false")?;
    }
    cfg.capture.validate()?;
    // Many platforms say in PORT where to listen; the IP is still the one from the config.
    if let Some(p) = var("PORT") {
        prov.variable("listen", "PORT");
        cfg.listen.set_port(p.parse().map_err(|e| format!("PORT: {e}"))?);
    }
    if cfg.upstream.is_empty() {
        return Err("missing `upstream` (or CANARYWALL_UPSTREAM): the URL of the site behind it".into());
    }
    if !cfg.panel.ip().is_loopback() {
        return Err("`panel` must listen on loopback".into());
    }
    // This one is read by `canary::Secret::load`.
    if var("CANARYWALL_SECRET").is_some() {
        prov.variable("secret", "CANARYWALL_SECRET");
    }
    if let Some(s) = var("CANARYWALL_ORIGIN_SECRET") {
        prov.variable("origin.secret", "CANARYWALL_ORIGIN_SECRET");
        cfg.origin.secret = Some(s);
    }
    cfg.origin.validate()?;
    if cfg.origin.secret.is_none() && !cfg.ratelimit.verified_bot_header.is_empty() {
        eprintln!("IP rate limit: without CANARYWALL_ORIGIN_SECRET, verified bots are not exempted.");
    }
    Ok((cfg, prov))
}

fn allowed(p: &Allowed) -> Result<Vec<Pattern>, String> {
    let builtin = ALLOWED.iter().copied().filter(|_| p.defaults);
    p.paths.iter().map(String::as_str).chain(builtin).map(Pattern::new).collect()
}

/// The whole wall, not listening yet.
fn build(cfg: Config, provenance: settings::Provenance) -> Result<(Arc<Wall>, Arc<log::Log>), Error> {
    let settings = settings::Settings::new(&cfg, provenance);
    let allowed = allowed(&cfg.allowed)?;
    let is_allowed = |r: &str| allowed.iter().any(|p| p.matches(r));

    let client = proxy::client()?;
    let secret = canary::Secret::load(&cfg.secret)?;
    let days = cfg.log.personal_data_days;
    let prompts = Arc::new(prompts::Prompts::new(cfg.capture, days, secret.clone()));
    let log = Arc::new(log::Log::new(cfg.log));
    let traps = traps::Traps::new(
        &cfg.decoys,
        cfg.trap,
        cfg.probe,
        cfg.tarpit,
        secret,
        log.clone(),
        alert::Alert::new(cfg.alert, client.clone()),
    )?
    .with_gateway(is_allowed)
    .with_credulous(cfg.credulous);
    let in_robots = traps.exact_paths().into_iter().filter(|r| !is_allowed(r)).collect();
    let wall = Arc::new(Wall {
        settings,
        robots: robots::Robots::new(cfg.robots, in_robots),
        allowed,
        origin: cfg.origin,
        ratelimit: ratelimit::Limiter::new(cfg.ratelimit),
        proxy: proxy::Proxy::new(&cfg.upstream, cfg.proxy, client)?,
        traps,
        prompts,
    });
    Ok((wall, log))
}

async fn start() -> Result<(), Error> {
    let (mut cfg, provenance) = config(|v| std::env::var(v).ok())?;
    let (listen, panel, upstream) = (cfg.listen, cfg.panel, cfg.upstream.clone());
    let server = std::mem::take(&mut cfg.server);
    let (wall, log) = build(cfg, provenance)?;

    let l_public = tokio::net::TcpListener::bind(listen).await?;
    let l_panel = tokio::net::TcpListener::bind(panel).await?;
    eprintln!("canarywall on http://{listen} -> {upstream}");
    eprintln!("panel on http://{panel}/panel");

    let m = wall.clone();
    tokio::spawn(async move { m.proxy.probe_fingerprint().await });
    let r = log.clone();
    tokio::spawn(async move { r.expire().await });
    tokio::spawn(wall.prompts.clone().expire());

    tokio::spawn(axum::serve(l_panel, panel::paths(wall.clone(), log)).into_future());
    server::serve(l_public, public_router(wall), &server, shutdown()).await;
    Ok(())
}

fn public_router(wall: Arc<Wall>) -> Router {
    Router::new().fallback(handle).with_state(wall)
}

/// Ctrl-C or the SIGTERM the platform sends on each deploy.
async fn shutdown() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! { _ = ctrl_c => {}, _ = term.recv() => {} }
            return;
        }
    }
    ctrl_c.await
}

async fn handle(
    State(wall): State<Arc<Wall>>,
    ConnectInfo(connection): ConnectInfo<SocketAddr>,
    mut req: Request<Body>,
) -> Response {
    let connection = connection.ip().to_canonical();
    let origin = wall.origin.resolve(req.headers(), connection);
    // Neither the site nor the log have any reason to see the proxy secret.
    req.headers_mut().remove(&wall.origin.secret_header);
    let pq = req.uri().path_and_query().map_or("/", |p| p.as_str());
    // The already-normalized URL (no ../) decides what to do and is the same the upstream sees.
    let url = match wall.proxy.url(pq) {
        Some(u) if req.method() != Method::CONNECT => u,
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };

    let path = patterns::decode(url.path());
    if wall.allowed(&path) {
        if path == "/robots.txt" {
            return wall.robots.respond(&wall.proxy, url, &origin, req).await;
        }
        return wall.proxy.forward(url, &origin, req).await;
    }

    if !wall.ratelimit.allow(&origin, req.headers(), Instant::now()) {
        let mut r = (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "5")],
            Html("<html><head><title>429 Too Many Requests</title></head>\
                  <body><h1>429 Too Many Requests</h1></body></html>\n"),
        )
            .into_response();
        wall.proxy.set_fingerprint(r.headers_mut());
        return r;
    }

    let Some(trap) = wall.traps.find(url.path()) else {
        return wall.proxy.forward(url, &origin, req).await;
    };
    let visit = wall.traps.visit(&url, &req);
    // Before forwarding it: afterwards, the body has already gone to the site. If the path exists, the capture is dropped.
    let (req, copy) = if wall.traps.has_prompt(trap, &visit) {
        wall.prompts.read(req).await
    } else {
        (req, None)
    };
    // The probe is the request itself: if the path exists, the visitor gets its response as-is.
    // A canary of ours is not probed: no legitimate party has one.
    if !visit.has_canary && !wall.traps.known_missing(&visit) {
        let resp = wall.proxy.forward(url, &origin, req).await;
        if !wall.traps.hits_decoy(&visit, resp.status()) {
            return resp;
        }
    }
    let mut resp = wall.traps.respond(trap, &visit, &origin, copy);
    wall.proxy.set_fingerprint(resp.headers_mut());
    resp
}
