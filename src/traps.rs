//! Rutas-trampa: cuándo toca servir un cebo y cómo.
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
    store::{fingerprint, Huella, Store},
    origin::{join, Origen},
    patterns::{normalize, Pattern},
    prompts::Copia,
    log::{Event, Log},
};

/// Una ruta que ha contestado algo distinto de 404 no lleva cebo en este tiempo, aunque luego
/// dé algún 404: es una ruta real (una API que no encuentra un elemento, una página con sesión).
pub const ALIVE: Duration = Duration::from_secs(24 * 3600);
const MAX_CACHE: usize = 10_000;
/// Con estas, una web puede contestar como si se le pidiera otra ruta u otro sitio.
const CAMBIAN_LA_RUTA: [&str; 7] = [
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-prefix",
    "forwarded",
    "x-original-url",
    "x-rewrite-url",
    "x-http-method-override",
];

/// Trampa añadida en la config, aparte del catálogo.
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
    /// Cuánto se recuerda que una ruta da 404. Una página nueva puede tardar esto en verse
    /// si su ruta coincide con un cebo.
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
    patron: Pattern,
    decoy: Decoy,
    tarpit: bool,
}

/// Lo que hace falta de la petición una vez reenviada.
pub struct Visit {
    method: Method,
    uri: String,
    path: String,
    cab: HeaderMap,
    query: Vec<u8>,
    con_cuerpo: bool,
    key: Option<String>,
    pub has_canary: bool,
}

impl Visit {
    /// Con cookie, clave o cuerpo, un 404 puede ser solo de esa petición: ni usa la caché ni la llena.
    fn is_any(&self) -> bool {
        self.key.is_none()
            && !self.con_cuerpo
            && !self.cab.contains_key(header::COOKIE)
            && !self.cab.contains_key(header::AUTHORIZATION)
    }

    fn partes(&self) -> [Vec<u8>; 3] {
        let host = self.cab.get(header::HOST).map(|h| h.as_bytes()).unwrap_or_default();
        [self.method.as_str().into(), host.to_ascii_lowercase(), self.path.clone().into()]
    }

    /// Que una ruta exista vale para toda ella, con cualquier query.
    fn como_viva(&self) -> Huella {
        fingerprint(self.partes().iter().map(Vec::as_slice))
    }

    /// Que falte solo vale para otra petición igual: si no, un 404 provocado taparía la página real.
    fn como_falta(&self) -> Huella {
        let cambian = CAMBIAN_LA_RUTA.map(|n| join(&self.cab, n).unwrap_or_default().into_bytes());
        let partes = self.partes();
        fingerprint(partes.iter().chain([&self.query]).chain(&cambian).map(Vec::as_slice))
    }
}

pub struct Traps {
    lista: Vec<Trap>,
    /// Aparte, para que llenar una de 404 no haga olvidar las rutas que existen.
    vivas: Mutex<Store>,
    faltan: Mutex<Store>,
    tarpit: Tarpit,
    plazas: Arc<Semaphore>,
    secret: Secret,
    entregas: Issued,
    /// Ruta de la pasarela falsa a la que apuntan los canarios.
    gateway: Option<&'static str>,
    /// Modo crédulo: con la clave-canario, 200 plausible en vez del 429 de cuota (apagado por defecto).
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
        let lista = extras
            .chain(catalog)
            .map(|(name, decoy, tarpit)| {
                let patron = match Pattern::new(&name)? {
                    Pattern::Exacto(r) => Pattern::Exacto(normalize(&r)),
                    Pattern::Carpeta(r) => Pattern::Carpeta(normalize(&r) + "/"),
                    re => re,
                };
                Ok(Trap { name, patron, decoy, tarpit })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(Self {
            lista,
            vivas: Mutex::new(Store::new(ALIVE, MAX_CACHE)),
            faltan: Mutex::new(Store::new(Duration::from_secs(probe.cache_seconds), MAX_CACHE)),
            plazas: Arc::new(Semaphore::new(tarpit.max_connections)),
            tarpit,
            secret,
            entregas: Issued::default(),
            gateway: None,
            credulous: false,
            log,
            alert: Arc::new(alert),
        })
    }

    /// Enciende el modo crédulo (ver `Contexto::credulo`).
    pub fn con_credulo(mut self, credulous: bool) -> Self {
        self.credulous = credulous;
        self
    }

    /// Elige a dónde apuntan los canarios: una ruta que el muro atienda de verdad.
    pub fn con_pasarela(mut self, allowed: impl Fn(&str) -> bool) -> Self {
        self.gateway = ["/llm/v1", "/litellm/v1", "/v1"].into_iter().find(|p| {
            let path = format!("{p}/chat/completions");
            let trap = self.lista.iter().find(|t| t.patron.matches(&path));
            trap.is_some_and(|t| t.decoy == Decoy::Pasarela) && !allowed(&path)
        });
        self
    }

    /// Rutas exactas, para robots.txt.
    pub fn exactas(&self) -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        for t in &self.lista {
            if let Pattern::Exacto(r) = &t.patron {
                if !v.contains(r) {
                    v.push(r.clone());
                }
            }
        }
        v
    }

    #[cfg(test)]
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.lista.iter().map(|t| t.name.as_str())
    }

    /// Posición de la trampa que casa con la ruta, si hay alguna.
    pub fn find(&self, path: &str) -> Option<usize> {
        let path = normalize(path);
        self.lista.iter().position(|t| t.patron.matches(&path))
    }

    pub fn visit(&self, url: &reqwest::Url, req: &Request) -> Visit {
        let key = presented_key(req.headers(), url.query());
        Visit {
            method: req.method().clone(),
            uri: req.uri().to_string(),
            path: url.path().to_string(),
            query: url.query().unwrap_or_default().into(),
            con_cuerpo: !req.body().is_end_stream(),
            cab: req.headers().clone(),
            has_canary: key.as_ref().is_some_and(|c| self.secret.is_canary(c)),
            key,
        }
    }

    /// Ya se sabe que da 404: no hace falta molestar al upstream.
    pub fn known_missing(&self, v: &Visit) -> bool {
        let ahora = Instant::now();
        v.is_any()
            && self.faltan.take().recuerda(&v.como_falta(), ahora)
            && !self.vivas.take().recuerda(&v.como_viva(), ahora)
    }

    /// Lo que ha contestado el upstream decide: solo hay cebo donde no hay nada.
    pub fn hits_decoy(&self, v: &Visit, status: StatusCode) -> bool {
        let ahora = Instant::now();
        if status.is_server_error() {
            return false;
        }
        if matches!(status, StatusCode::NOT_FOUND | StatusCode::GONE) {
            if self.vivas.take().recuerda(&v.como_viva(), ahora) {
                return false;
            }
            if v.is_any() {
                self.faltan.take().record(v.como_falta(), ahora);
            }
            return true;
        }
        // La ruta existe de verdad solo si el upstream lo confirma con un código sobre el
        // recurso (2xx/3xx) o una barrera de acceso (401/403). Un 4xx sobre la *petición*
        // (400, 405, 413, 414, 416, 429, 431...) no dice nada de si la ruta existe: no
        // envenena el cebo (lo marcaría vivo 24 h con una sola petición manipulada), solo
        // hace que no se sirva esta vez.
        if status.is_success()
            || status.is_redirection()
            || matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
        {
            self.vivas.take().record(v.como_viva(), ahora);
        }
        false
    }

    /// Es la pasarela falsa y no consta que la web tenga ahí una API de verdad.
    pub fn has_prompt(&self, trap: usize, v: &Visit) -> bool {
        self.lista[trap].decoy == Decoy::Pasarela
            && !self.vivas.take().recuerda(&v.como_viva(), Instant::now())
    }

    pub fn respond(&self, trap: usize, v: &Visit, origin: &Origen, copy: Option<Copia>) -> Response {
        let t = &self.lista[trap];
        let canary = t.decoy.has_canary().then(|| {
            let ip = (!origin.dudosa && self.log.guarda_ips()).then_some(origin.ip);
            self.entregas.para(&self.secret, ip, Instant::now())
        });
        let mut r = self.prepare(t.decoy, v, canary.as_deref().unwrap_or_default());

        let text = |n: &str| join(&v.cab, n).map(|v| truncate(&v));
        let mut event = Event {
            time: chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, false),
            ip: origin.ip.to_string(),
            ip_source: origin.source,
            ip_verified: origin.verificada,
            ip_connection: origin.connection.to_string(),
            cf_connecting_ip: text("cf-connecting-ip"),
            x_real_ip: text("x-real-ip"),
            x_forwarded_for: text("x-forwarded-for"),
            method: truncate(v.method.as_str()),
            host: text("host").unwrap_or_default(),
            x_forwarded_host: text("x-forwarded-host"),
            path: truncate(&sin_valores(&v.uri)),
            user_agent: text("user-agent").unwrap_or_default(),
            trap: t.name.clone(),
            // Con HEAD no viaja el cuerpo: nadie se ha llevado la clave.
            canary: canary.filter(|_| v.method != Method::HEAD && !r.body.is_empty()),
            presented_key: v
                .key
                .as_ref()
                .map(|c| if v.has_canary { c.clone() } else { enmascara(c) }),
            canary_used: v.has_canary,
            status: r.status.as_u16(),
            prompt: None,
            posicion: 0,
        };
        if let Some(c) = copy {
            c.save(&mut event);
        }
        self.log.record(&mut event);
        if event.canary_used {
            self.alert.clone().canary_used(event, self.log.clone());
        }

        let largo = r.body.len();
        let plaza = t
            .tarpit
            .then(|| self.plazas.clone().try_acquire_owned().ok())
            .flatten();
        let body = match plaza {
            Some(p) => self.gotea(r.body.into(), p),
            None => Body::from(r.body),
        };
        if !r.kind.is_empty() {
            r.headers.push(("content-type", r.kind.into()));
        }
        if r.status != StatusCode::NOT_MODIFIED {
            r.headers.push(("content-length", largo.to_string()));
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
        let base = public_base(&v.cab);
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
            es_envio: v.method == Method::POST,
            key: v.key.as_deref(),
            cab: &v.cab,
            has_canary: v.has_canary,
            credulous: self.credulous,
        })
    }

    /// Vuelve a hacer la respuesta de un toque ya registrado, con la clave que se llevó ese bot. No se
    /// registra ni avisa. `None`: ya no existe esa trampa.
    pub fn repite(&self, e: &Event) -> Option<(Reply, Option<Value>)> {
        let t = self.lista.iter().find(|t| t.name == e.trap)?;
        let entera = if e.path.starts_with('/') { format!("http://web{}", e.path) } else { e.path.clone() };
        let path = reqwest::Url::parse(&entera).ok()?.path().to_string();
        // De una clave ajena solo se guardan los extremos: se rellena para que OpenAI la enmascarase igual.
        let key = e.presented_key.as_ref().map(|c| match c.split_once('…') {
            Some((ini, fin)) if !e.canary_used && !fin.is_empty() => format!("{ini}…………{}{fin}", "*".repeat(9)),
            _ => c.clone(),
        });
        // El esquema no se guarda: de puertas afuera es https.
        let local = ["localhost", "127.0.0.1"].iter().any(|h| e.host.split(':').next() == Some(h));
        let v = Visit {
            method: e.method.parse().unwrap_or_default(),
            uri: e.path.clone(),
            path,
            query: Vec::new(),
            con_cuerpo: false,
            cab: headers(&e.host, if local { "http" } else { "https" }),
            key,
            has_canary: e.canary_used,
        };
        let r = self.prepare(t.decoy, &v, e.canary.as_deref().unwrap_or_default());
        Some((r, t.tarpit.then(|| self.drip())))
    }

    fn drip(&self) -> Value {
        let c = &self.tarpit;
        json!({ "trozo": c.chunk_bytes.max(1), "pause_ms": c.pause_ms, "max_seconds": c.max_seconds })
    }

    /// Lo que recibiría un bot, para el panel: ni se registra ni avisa, y el canario no es de nadie.
    /// Sin trampa activa, lo que daría con su familia encendida. `None`: no está en el catálogo.
    pub fn muestra(
        &self,
        trap: Option<usize>,
        method: &str,
        path: &str,
        host: &str,
        con_canario: bool,
    ) -> Option<(Reply, Option<Value>)> {
        let (decoy, gotea) = match trap {
            Some(i) => (self.lista[i].decoy, self.lista[i].tarpit),
            None => catalog::decoy_of(path)?,
        };
        let canary = self.secret.new_canary();
        let v = Visit {
            method: method.parse().unwrap_or_default(),
            uri: path.into(),
            path: path.into(),
            query: Vec::new(),
            con_cuerpo: false,
            cab: headers(host, "https"),
            key: con_canario.then(|| canary.clone()),
            has_canary: con_canario,
        };
        Some((self.prepare(decoy, &v, &canary), gotea.then(|| self.drip())))
    }

    /// Suelta el cuerpo a trocitos; la plaza se libera al acabar o si el cliente se va.
    fn gotea(&self, body: Bytes, plaza: OwnedSemaphorePermit) -> Body {
        let trozo = self.tarpit.chunk_bytes.max(1);
        let pausa = Duration::from_millis(self.tarpit.pause_ms);
        let fin = Instant::now() + Duration::from_secs(self.tarpit.max_seconds);
        Body::from_stream(stream::unfold(
            (body, plaza),
            move |(mut resto, plaza)| async move {
                if resto.is_empty() {
                    return None;
                }
                tokio::time::sleep(pausa).await;
                let n = if Instant::now() >= fin { resto.len() } else { trozo.min(resto.len()) };
                let sale = resto.split_to(n);
                Some((Ok::<_, std::io::Error>(sale), (resto, plaza)))
            },
        ))
    }
}

fn headers(host: &str, esquema: &'static str) -> HeaderMap {
    let mut cab = HeaderMap::new();
    if let Ok(h) = HeaderValue::from_str(host) {
        cab.insert(header::HOST, h);
    }
    cab.insert("x-forwarded-proto", HeaderValue::from_static(esquema));
    cab
}

/// La web tal como la pidió el visitante, para que el cebo lo lleve a la pasarela falsa.
fn public_base(cab: &HeaderMap) -> String {
    let host = cab
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|h| h.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c)))
        .unwrap_or("app.internal");
    let https = join(cab, "x-forwarded-proto").is_some_and(|p| p.starts_with("https"));
    format!("{}://{host}", if https { "https" } else { "http" })
}

/// La query sin los valores, que pueden ser datos de alguien: quedan los nombres de los parámetros.
fn sin_valores(uri: &str) -> String {
    let Some((path, query)) = uri.split_once('?') else { return uri.into() };
    let name = |n: &str| n.len() <= 40 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.[]".contains(&b));
    let partes: Vec<String> = query
        .split('&')
        .map(|p| match p.split_once('=') {
            Some((n, "")) if name(n) => format!("{n}="),
            Some((n, _)) if name(n) => format!("{n}=…"),
            _ if p.is_empty() => String::new(),
            _ => "…".into(),
        })
        .collect();
    format!("{path}?{}", partes.join("&"))
}

fn truncate(s: &str) -> String {
    s.chars().take(512).collect()
}

/// Las tres cabeceras habituales para mandar una clave de API, y, si no, la query
/// (`?api_key=…` o `?key=…`): algunos clientes meten la clave en la URL (G12).
fn presented_key(cab: &HeaderMap, query: Option<&str>) -> Option<String> {
    let value = |n: &str| cab.get(n)?.to_str().ok().map(str::trim);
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

/// Busca la clave en los parámetros `api_key` o `key` de la query.
fn key_in_query(query: &str) -> Option<String> {
    query.split('&').find_map(|p| {
        let (n, v) = p.split_once('=')?;
        (matches!(n, "api_key" | "key") && !v.is_empty()).then(|| v.to_string())
    })
}

/// Puede ser la clave real de un tercero: no se guarda entera.
pub fn enmascara(key: &str) -> String {
    let n = key.chars().count();
    if n < 16 {
        return "…".into();
    }
    let fin: String = key.chars().skip(n - 4).collect();
    format!("{}…{fin}", key.chars().take(3).collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_clave_se_detecta_en_la_query() {
        // Algunos clientes mandan la clave en la URL en vez de en una cabecera (G12).
        assert_eq!(key_in_query("api_key=sk-abc123").as_deref(), Some("sk-abc123"));
        assert_eq!(key_in_query("a=1&key=sk-xyz&b=2").as_deref(), Some("sk-xyz"));
        // Nada que sacar: ni parámetro conocido, ni valor vacío.
        assert_eq!(key_in_query("foo=bar&baz"), None);
        assert_eq!(key_in_query("api_key="), None);
    }

    #[test]
    fn clave_presentada_prefiere_la_cabecera_y_si_no_cae_a_la_query() {
        let mut cab = HeaderMap::new();
        cab.insert("authorization", "Bearer sk-de-cabecera".parse().unwrap());
        // Con cabecera, se usa la cabecera aunque la query traiga otra.
        assert_eq!(presented_key(&cab, Some("api_key=sk-de-query")).as_deref(), Some("sk-de-cabecera"));
        // Sin cabecera, se usa la de la query.
        assert_eq!(presented_key(&HeaderMap::new(), Some("api_key=sk-de-query")).as_deref(), Some("sk-de-query"));
        // Sin ninguna de las dos, nada.
        assert_eq!(presented_key(&HeaderMap::new(), None), None);
        assert_eq!(presented_key(&HeaderMap::new(), Some("foo=bar")), None);
    }
}
