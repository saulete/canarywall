//! Muro: proxy inverso que sirve cebos en las rutas donde la web no tiene nada.
//!
//! Por cada petición: (1) ruta permitida, pasa; (2) ruta de cebo, se pregunta al upstream y
//! solo si da 404 o 410 sale el cebo; (3) lo demás, proxy normal.
mod ajustes;
mod alerta;
mod canario;
mod catalogo;
mod cerrojo;
mod limite;
mod memoria;
mod origen;
mod panel;
mod patrones;
mod prompts;
mod proxy;
mod registro;
mod robots;
mod servidor;
mod trampas;
#[cfg(test)]
mod pruebas;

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

use patrones::Patron;

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    #[serde(serialize_with = "ajustes::sin_clave")]
    upstream: String,
    escucha: SocketAddr,
    panel: SocketAddr,
    secreto: String,
    permitidas: Permitidas,
    cebos: catalogo::Familias,
    trampa: Vec<trampas::Extra>,
    sondeo: trampas::Sondeo,
    tarpit: trampas::Tarpit,
    origen: origen::Config,
    proxy: proxy::Config,
    limite: limite::Config,
    registro: registro::Config,
    alerta: alerta::Config,
    robots: robots::Config,
    servidor: servidor::Config,
    captura: prompts::Config,
    /// Modo crédulo: con la clave-canario, el falso gateway devuelve un 200 plausible en vez del 429
    /// de cuota, para que el atacante siga la conversación y suelte toda la cadena de jailbreak y el
    /// "cerebro" de su agente. Apagado por defecto: enciéndelo solo en un despliegue-señuelo.
    credulo: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            upstream: String::new(),
            escucha: ([127, 0, 0, 1], 8080).into(),
            panel: ([127, 0, 0, 1], 8081).into(),
            secreto: "canarywall.secreto".into(),
            permitidas: Default::default(),
            cebos: Default::default(),
            trampa: Vec::new(),
            sondeo: Default::default(),
            tarpit: Default::default(),
            origen: Default::default(),
            proxy: Default::default(),
            limite: Default::default(),
            registro: Default::default(),
            alerta: Default::default(),
            robots: Default::default(),
            servidor: Default::default(),
            captura: Default::default(),
            credulo: false,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct Permitidas {
    /// Añade también las de `PERMITIDAS`.
    por_defecto: bool,
    rutas: Vec<String>,
}

impl Default for Permitidas {
    fn default() -> Self {
        Self { por_defecto: true, rutas: Vec::new() }
    }
}

const PERMITIDAS: [&str; 7] = [
    "/robots.txt",
    "/sitemap.xml",
    "/favicon.ico",
    "/.well-known/acme-challenge/*",
    "/.well-known/security.txt",
    "/health",
    "/_health",
];

struct Muro {
    ajustes: ajustes::Ajustes,
    permitidas: Vec<Patron>,
    origen: origen::Config,
    limite: limite::Limite,
    robots: robots::Robots,
    proxy: proxy::Proxy,
    trampas: trampas::Trampas,
    prompts: Arc<prompts::Prompts>,
}

impl Muro {
    fn permitida(&self, ruta: &str) -> bool {
        self.permitidas.iter().any(|p| p.casa(ruta))
    }
}

type Error = Box<dyn std::error::Error>;

#[tokio::main]
async fn main() {
    if let Err(e) = arranca().await {
        eprintln!("canarywall: {e}");
        std::process::exit(1);
    }
}

/// `var`: las variables de entorno.
fn config(var: impl Fn(&str) -> Option<String>) -> Result<(Config, ajustes::Procedencia), Error> {
    let elegido = var("CANARYWALL_CONFIG");
    let fichero = elegido.as_deref().unwrap_or("canarywall.toml");
    let texto = match std::fs::read_to_string(fichero) {
        Ok(t) => t,
        // Sin fichero valen los valores por defecto, salvo que se pidiera uno concreto.
        Err(e) if elegido.is_none() && e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{fichero}: {e}").into()),
    };
    let mut cfg: Config = toml::from_str(&texto).map_err(|e| format!("{fichero}: {e}"))?;
    let mut de = ajustes::Procedencia::new(fichero, &toml::from_str(&texto)?);
    if let Some(u) = var("CANARYWALL_UPSTREAM") {
        de.variable("upstream", "CANARYWALL_UPSTREAM");
        cfg.upstream = u;
    }
    if let Some(w) = var("CANARYWALL_ALERTA_WEBHOOK") {
        de.variable("alerta.webhook", "CANARYWALL_ALERTA_WEBHOOK");
        cfg.alerta.webhook = Some(w);
    }
    if let Some(d) = var("CANARYWALL_DIAS_DATOS") {
        de.variable("registro.dias_datos_personales", "CANARYWALL_DIAS_DATOS");
        cfg.registro.dias_datos_personales =
            d.parse().map_err(|e| format!("CANARYWALL_DIAS_DATOS: {e}"))?;
    }
    if let Some(c) = var("CANARYWALL_CAPTURA_PROMPTS") {
        de.variable("captura.prompts", "CANARYWALL_CAPTURA_PROMPTS");
        cfg.captura.prompts = c.trim().parse().map_err(|_| "CANARYWALL_CAPTURA_PROMPTS: true o false")?;
    }
    cfg.captura.valida()?;
    // Muchas plataformas dicen en PORT dónde escuchar; la IP sigue siendo la de la config.
    if let Some(p) = var("PORT") {
        de.variable("escucha", "PORT");
        cfg.escucha.set_port(p.parse().map_err(|e| format!("PORT: {e}"))?);
    }
    if cfg.upstream.is_empty() {
        return Err("falta `upstream` (o CANARYWALL_UPSTREAM): la URL de la web que va detrás".into());
    }
    if !cfg.panel.ip().is_loopback() {
        return Err("`panel` tiene que escuchar en loopback".into());
    }
    // Este lo lee `canario::Secreto::carga`.
    if var("CANARYWALL_SECRETO").is_some() {
        de.variable("secreto", "CANARYWALL_SECRETO");
    }
    if let Some(s) = var("CANARYWALL_SECRETO_ORIGEN") {
        de.variable("origen.secreto", "CANARYWALL_SECRETO_ORIGEN");
        cfg.origen.secreto = Some(s);
    }
    cfg.origen.valida()?;
    if cfg.origen.secreto.is_none() && !cfg.limite.cabecera_bot_verificado.is_empty() {
        eprintln!("límite por IP: sin CANARYWALL_SECRETO_ORIGEN no se exime a los bots verificados.");
    }
    Ok((cfg, de))
}

fn permitidas(p: &Permitidas) -> Result<Vec<Patron>, String> {
    let de_serie = PERMITIDAS.iter().copied().filter(|_| p.por_defecto);
    p.rutas.iter().map(String::as_str).chain(de_serie).map(Patron::new).collect()
}

/// El muro entero, sin escuchar todavía.
fn monta(cfg: Config, procedencia: ajustes::Procedencia) -> Result<(Arc<Muro>, Arc<registro::Registro>), Error> {
    let ajustes = ajustes::Ajustes::new(&cfg, procedencia);
    let permitidas = permitidas(&cfg.permitidas)?;
    let permitida = |r: &str| permitidas.iter().any(|p| p.casa(r));

    let cliente = proxy::cliente()?;
    let secreto = canario::Secreto::carga(&cfg.secreto)?;
    let dias = cfg.registro.dias_datos_personales;
    let prompts = Arc::new(prompts::Prompts::new(cfg.captura, dias, secreto.clone()));
    let registro = Arc::new(registro::Registro::new(cfg.registro));
    let trampas = trampas::Trampas::new(
        &cfg.cebos,
        cfg.trampa,
        cfg.sondeo,
        cfg.tarpit,
        secreto,
        registro.clone(),
        alerta::Alerta::new(cfg.alerta, cliente.clone()),
    )?
    .con_pasarela(permitida)
    .con_credulo(cfg.credulo);
    let en_robots = trampas.exactas().into_iter().filter(|r| !permitida(r)).collect();
    let muro = Arc::new(Muro {
        ajustes,
        robots: robots::Robots::new(cfg.robots, en_robots),
        permitidas,
        origen: cfg.origen,
        limite: limite::Limite::new(cfg.limite),
        proxy: proxy::Proxy::new(&cfg.upstream, cfg.proxy, cliente)?,
        trampas,
        prompts,
    });
    Ok((muro, registro))
}

async fn arranca() -> Result<(), Error> {
    let (mut cfg, procedencia) = config(|v| std::env::var(v).ok())?;
    let (escucha, panel, upstream) = (cfg.escucha, cfg.panel, cfg.upstream.clone());
    let servidor = std::mem::take(&mut cfg.servidor);
    let (muro, registro) = monta(cfg, procedencia)?;

    let l_publico = tokio::net::TcpListener::bind(escucha).await?;
    let l_panel = tokio::net::TcpListener::bind(panel).await?;
    eprintln!("canarywall en http://{escucha} -> {upstream}");
    eprintln!("panel en http://{panel}/panel");

    let m = muro.clone();
    tokio::spawn(async move { m.proxy.sondea_huella().await });
    let r = registro.clone();
    tokio::spawn(async move { r.caduca().await });
    tokio::spawn(muro.prompts.clone().caduca());

    tokio::spawn(axum::serve(l_panel, panel::rutas(muro.clone(), registro)).into_future());
    servidor::sirve(l_publico, publico(muro), &servidor, parada()).await;
    Ok(())
}

fn publico(muro: Arc<Muro>) -> Router {
    Router::new().fallback(entrada).with_state(muro)
}

/// Ctrl-C o el SIGTERM que manda la plataforma en cada despliegue.
async fn parada() {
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

async fn entrada(
    State(muro): State<Arc<Muro>>,
    ConnectInfo(conexion): ConnectInfo<SocketAddr>,
    mut req: Request<Body>,
) -> Response {
    let conexion = conexion.ip().to_canonical();
    let origen = muro.origen.resuelve(req.headers(), conexion);
    // Ni la web ni el log tienen por qué ver el secreto del proxy.
    req.headers_mut().remove(&muro.origen.cabecera_secreta);
    let pq = req.uri().path_and_query().map_or("/", |p| p.as_str());
    // La URL ya normalizada (sin ../) decide qué hacer y es la misma que ve el upstream.
    let url = match muro.proxy.url(pq) {
        Some(u) if req.method() != Method::CONNECT => u,
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };

    let ruta = patrones::decodifica(url.path());
    if muro.permitida(&ruta) {
        if ruta == "/robots.txt" {
            return muro.robots.responde(&muro.proxy, url, &origen, req).await;
        }
        return muro.proxy.reenvia(url, &origen, req).await;
    }

    if !muro.limite.deja_pasar(&origen, req.headers(), Instant::now()) {
        let mut r = (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "5")],
            Html("<html><head><title>429 Too Many Requests</title></head>\
                  <body><h1>429 Too Many Requests</h1></body></html>\n"),
        )
            .into_response();
        muro.proxy.pon_huella(r.headers_mut());
        return r;
    }

    let Some(trampa) = muro.trampas.busca(url.path()) else {
        return muro.proxy.reenvia(url, &origen, req).await;
    };
    let visita = muro.trampas.visita(&url, &req);
    // Antes de reenviarla: después, el cuerpo ya se ha ido a la web. Si la ruta existe, la copia se tira.
    let (req, copia) = if muro.trampas.lleva_prompt(trampa, &visita) {
        muro.prompts.lee(req).await
    } else {
        (req, None)
    };
    // El sondeo es la propia petición: si la ruta existe, el visitante recibe su respuesta tal
    // cual. Un canario nuestro no se pregunta: nadie legítimo lo tiene.
    if !visita.trae_canario && !muro.trampas.consta_que_falta(&visita) {
        let resp = muro.proxy.reenvia(url, &origen, req).await;
        if !muro.trampas.toca_cebo(&visita, resp.status()) {
            return resp;
        }
    }
    let mut resp = muro.trampas.responde(trampa, &visita, &origen, copia);
    muro.proxy.pon_huella(resp.headers_mut());
    resp
}
