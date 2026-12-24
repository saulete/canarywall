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
    alerta::Alerta,
    canario::{Entregas, Secreto},
    cerrojo::Coge,
    catalogo::{self, Cebo, Contexto, Familias, Respuesta},
    memoria::{huella, Huella, Memoria},
    origen::{junta, Origen},
    patrones::{normaliza, Patron},
    prompts::Copia,
    registro::{Evento, Registro},
};

/// Una ruta que ha contestado algo distinto de 404 no lleva cebo en este tiempo, aunque luego
/// dé algún 404: es una ruta real (una API que no encuentra un elemento, una página con sesión).
pub const VIVA: Duration = Duration::from_secs(24 * 3600);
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
    ruta: String,
    cebo: Cebo,
    #[serde(default)]
    tarpit: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sondeo {
    /// Cuánto se recuerda que una ruta da 404. Una página nueva puede tardar esto en verse
    /// si su ruta coincide con un cebo.
    cache_segundos: u64,
}

impl Default for Sondeo {
    fn default() -> Self {
        Self { cache_segundos: 300 }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tarpit {
    trozo_bytes: usize,
    pausa_ms: u64,
    max_segundos: u64,
    max_conexiones: usize,
}

impl Default for Tarpit {
    fn default() -> Self {
        Self { trozo_bytes: 24, pausa_ms: 400, max_segundos: 20, max_conexiones: 50 }
    }
}

struct Trampa {
    nombre: String,
    patron: Patron,
    cebo: Cebo,
    tarpit: bool,
}

/// Lo que hace falta de la petición una vez reenviada.
pub struct Visita {
    metodo: Method,
    uri: String,
    ruta: String,
    cab: HeaderMap,
    query: Vec<u8>,
    con_cuerpo: bool,
    clave: Option<String>,
    pub trae_canario: bool,
}

impl Visita {
    /// Con cookie, clave o cuerpo, un 404 puede ser solo de esa petición: ni usa la caché ni la llena.
    fn es_cualquiera(&self) -> bool {
        self.clave.is_none()
            && !self.con_cuerpo
            && !self.cab.contains_key(header::COOKIE)
            && !self.cab.contains_key(header::AUTHORIZATION)
    }

    fn partes(&self) -> [Vec<u8>; 3] {
        let host = self.cab.get(header::HOST).map(|h| h.as_bytes()).unwrap_or_default();
        [self.metodo.as_str().into(), host.to_ascii_lowercase(), self.ruta.clone().into()]
    }

    /// Que una ruta exista vale para toda ella, con cualquier query.
    fn como_viva(&self) -> Huella {
        huella(self.partes().iter().map(Vec::as_slice))
    }

    /// Que falte solo vale para otra petición igual: si no, un 404 provocado taparía la página real.
    fn como_falta(&self) -> Huella {
        let cambian = CAMBIAN_LA_RUTA.map(|n| junta(&self.cab, n).unwrap_or_default().into_bytes());
        let partes = self.partes();
        huella(partes.iter().chain([&self.query]).chain(&cambian).map(Vec::as_slice))
    }
}

pub struct Trampas {
    lista: Vec<Trampa>,
    /// Aparte, para que llenar una de 404 no haga olvidar las rutas que existen.
    vivas: Mutex<Memoria>,
    faltan: Mutex<Memoria>,
    tarpit: Tarpit,
    plazas: Arc<Semaphore>,
    secreto: Secreto,
    entregas: Entregas,
    /// Ruta de la pasarela falsa a la que apuntan los canarios.
    pasarela: Option<&'static str>,
    /// Modo crédulo: con la clave-canario, 200 plausible en vez del 429 de cuota (apagado por defecto).
    credulo: bool,
    registro: Arc<Registro>,
    alerta: Arc<Alerta>,
}

impl Trampas {
    pub fn new(
        familias: &Familias,
        extras: Vec<Extra>,
        sondeo: Sondeo,
        tarpit: Tarpit,
        secreto: Secreto,
        registro: Arc<Registro>,
        alerta: Alerta,
    ) -> Result<Self, String> {
        let extras = extras.into_iter().map(|e| (e.ruta, e.cebo, e.tarpit));
        let catalogo = familias.trampas().into_iter().map(|(r, c, t)| (r.to_string(), c, t));
        let lista = extras
            .chain(catalogo)
            .map(|(nombre, cebo, tarpit)| {
                let patron = match Patron::new(&nombre)? {
                    Patron::Exacto(r) => Patron::Exacto(normaliza(&r)),
                    Patron::Carpeta(r) => Patron::Carpeta(normaliza(&r) + "/"),
                    re => re,
                };
                Ok(Trampa { nombre, patron, cebo, tarpit })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(Self {
            lista,
            vivas: Mutex::new(Memoria::new(VIVA, MAX_CACHE)),
            faltan: Mutex::new(Memoria::new(Duration::from_secs(sondeo.cache_segundos), MAX_CACHE)),
            plazas: Arc::new(Semaphore::new(tarpit.max_conexiones)),
            tarpit,
            secreto,
            entregas: Entregas::default(),
            pasarela: None,
            credulo: false,
            registro,
            alerta: Arc::new(alerta),
        })
    }

    /// Enciende el modo crédulo (ver `Contexto::credulo`).
    pub fn con_credulo(mut self, credulo: bool) -> Self {
        self.credulo = credulo;
        self
    }

    /// Elige a dónde apuntan los canarios: una ruta que el muro atienda de verdad.
    pub fn con_pasarela(mut self, permitida: impl Fn(&str) -> bool) -> Self {
        self.pasarela = ["/llm/v1", "/litellm/v1", "/v1"].into_iter().find(|p| {
            let ruta = format!("{p}/chat/completions");
            let trampa = self.lista.iter().find(|t| t.patron.casa(&ruta));
            trampa.is_some_and(|t| t.cebo == Cebo::Pasarela) && !permitida(&ruta)
        });
        self
    }

    /// Rutas exactas, para robots.txt.
    pub fn exactas(&self) -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        for t in &self.lista {
            if let Patron::Exacto(r) = &t.patron {
                if !v.contains(r) {
                    v.push(r.clone());
                }
            }
        }
        v
    }

    #[cfg(test)]
    pub fn nombres(&self) -> impl Iterator<Item = &str> {
        self.lista.iter().map(|t| t.nombre.as_str())
    }

    /// Posición de la trampa que casa con la ruta, si hay alguna.
    pub fn busca(&self, ruta: &str) -> Option<usize> {
        let ruta = normaliza(ruta);
        self.lista.iter().position(|t| t.patron.casa(&ruta))
    }

    pub fn visita(&self, url: &reqwest::Url, req: &Request) -> Visita {
        let clave = clave_presentada(req.headers(), url.query());
        Visita {
            metodo: req.method().clone(),
            uri: req.uri().to_string(),
            ruta: url.path().to_string(),
            query: url.query().unwrap_or_default().into(),
            con_cuerpo: !req.body().is_end_stream(),
            cab: req.headers().clone(),
            trae_canario: clave.as_ref().is_some_and(|c| self.secreto.es_canario(c)),
            clave,
        }
    }

    /// Ya se sabe que da 404: no hace falta molestar al upstream.
    pub fn consta_que_falta(&self, v: &Visita) -> bool {
        let ahora = Instant::now();
        v.es_cualquiera()
            && self.faltan.coge().recuerda(&v.como_falta(), ahora)
            && !self.vivas.coge().recuerda(&v.como_viva(), ahora)
    }

    /// Lo que ha contestado el upstream decide: solo hay cebo donde no hay nada.
    pub fn toca_cebo(&self, v: &Visita, estado: StatusCode) -> bool {
        let ahora = Instant::now();
        if estado.is_server_error() {
            return false;
        }
        if matches!(estado, StatusCode::NOT_FOUND | StatusCode::GONE) {
            if self.vivas.coge().recuerda(&v.como_viva(), ahora) {
                return false;
            }
            if v.es_cualquiera() {
                self.faltan.coge().apunta(v.como_falta(), ahora);
            }
            return true;
        }
        // La ruta existe de verdad solo si el upstream lo confirma con un código sobre el
        // recurso (2xx/3xx) o una barrera de acceso (401/403). Un 4xx sobre la *petición*
        // (400, 405, 413, 414, 416, 429, 431...) no dice nada de si la ruta existe: no
        // envenena el cebo (lo marcaría vivo 24 h con una sola petición manipulada), solo
        // hace que no se sirva esta vez.
        if estado.is_success()
            || estado.is_redirection()
            || matches!(estado, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
        {
            self.vivas.coge().apunta(v.como_viva(), ahora);
        }
        false
    }

    /// Es la pasarela falsa y no consta que la web tenga ahí una API de verdad.
    pub fn lleva_prompt(&self, trampa: usize, v: &Visita) -> bool {
        self.lista[trampa].cebo == Cebo::Pasarela
            && !self.vivas.coge().recuerda(&v.como_viva(), Instant::now())
    }

    pub fn responde(&self, trampa: usize, v: &Visita, origen: &Origen, copia: Option<Copia>) -> Response {
        let t = &self.lista[trampa];
        let canario = t.cebo.lleva_canario().then(|| {
            let ip = (!origen.dudosa && self.registro.guarda_ips()).then_some(origen.ip);
            self.entregas.para(&self.secreto, ip, Instant::now())
        });
        let mut r = self.prepara(t.cebo, v, canario.as_deref().unwrap_or_default());

        let texto = |n: &str| junta(&v.cab, n).map(|v| recorta(&v));
        let mut evento = Evento {
            hora: chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, false),
            ip: origen.ip.to_string(),
            ip_fuente: origen.fuente,
            ip_verificada: origen.verificada,
            ip_conexion: origen.conexion.to_string(),
            cf_connecting_ip: texto("cf-connecting-ip"),
            x_real_ip: texto("x-real-ip"),
            x_forwarded_for: texto("x-forwarded-for"),
            metodo: recorta(v.metodo.as_str()),
            host: texto("host").unwrap_or_default(),
            x_forwarded_host: texto("x-forwarded-host"),
            ruta: recorta(&sin_valores(&v.uri)),
            user_agent: texto("user-agent").unwrap_or_default(),
            trampa: t.nombre.clone(),
            // Con HEAD no viaja el cuerpo: nadie se ha llevado la clave.
            canario: canario.filter(|_| v.metodo != Method::HEAD && !r.cuerpo.is_empty()),
            clave_presentada: v
                .clave
                .as_ref()
                .map(|c| if v.trae_canario { c.clone() } else { enmascara(c) }),
            canario_usado: v.trae_canario,
            estado: r.estado.as_u16(),
            prompt: None,
            posicion: 0,
        };
        if let Some(c) = copia {
            c.guarda(&mut evento);
        }
        self.registro.apunta(&mut evento);
        if evento.canario_usado {
            self.alerta.clone().canario_usado(evento, self.registro.clone());
        }

        let largo = r.cuerpo.len();
        let plaza = t
            .tarpit
            .then(|| self.plazas.clone().try_acquire_owned().ok())
            .flatten();
        let cuerpo = match plaza {
            Some(p) => self.gotea(r.cuerpo.into(), p),
            None => Body::from(r.cuerpo),
        };
        if !r.tipo.is_empty() {
            r.cabeceras.push(("content-type", r.tipo.into()));
        }
        if r.estado != StatusCode::NOT_MODIFIED {
            r.cabeceras.push(("content-length", largo.to_string()));
        }
        let mut resp = Response::new(cuerpo);
        *resp.status_mut() = r.estado;
        for (n, v) in r.cabeceras {
            if let Ok(v) = HeaderValue::from_str(&v) {
                resp.headers_mut().insert(n, v);
            }
        }
        resp
    }

    fn prepara(&self, cebo: Cebo, v: &Visita, canario: &str) -> Respuesta {
        let base = base_publica(&v.cab);
        let api = match self.pasarela {
            Some(p) => format!("{base}{p}"),
            None => "https://llm.internal/v1".into(),
        };
        cebo.responde(&Contexto {
            secreto: &self.secreto,
            canario,
            base: &base,
            api: &api,
            ruta: &normaliza(&v.ruta),
            es_envio: v.metodo == Method::POST,
            clave: v.clave.as_deref(),
            cab: &v.cab,
            trae_canario: v.trae_canario,
            credulo: self.credulo,
        })
    }

    /// Vuelve a hacer la respuesta de un toque ya registrado, con la clave que se llevó ese bot. No se
    /// registra ni avisa. `None`: ya no existe esa trampa.
    pub fn repite(&self, e: &Evento) -> Option<(Respuesta, Option<Value>)> {
        let t = self.lista.iter().find(|t| t.nombre == e.trampa)?;
        let entera = if e.ruta.starts_with('/') { format!("http://web{}", e.ruta) } else { e.ruta.clone() };
        let ruta = reqwest::Url::parse(&entera).ok()?.path().to_string();
        // De una clave ajena solo se guardan los extremos: se rellena para que OpenAI la enmascarase igual.
        let clave = e.clave_presentada.as_ref().map(|c| match c.split_once('…') {
            Some((ini, fin)) if !e.canario_usado && !fin.is_empty() => format!("{ini}…………{}{fin}", "*".repeat(9)),
            _ => c.clone(),
        });
        // El esquema no se guarda: de puertas afuera es https.
        let local = ["localhost", "127.0.0.1"].iter().any(|h| e.host.split(':').next() == Some(h));
        let v = Visita {
            metodo: e.metodo.parse().unwrap_or_default(),
            uri: e.ruta.clone(),
            ruta,
            query: Vec::new(),
            con_cuerpo: false,
            cab: cabeceras(&e.host, if local { "http" } else { "https" }),
            clave,
            trae_canario: e.canario_usado,
        };
        let r = self.prepara(t.cebo, &v, e.canario.as_deref().unwrap_or_default());
        Some((r, t.tarpit.then(|| self.goteo())))
    }

    fn goteo(&self) -> Value {
        let c = &self.tarpit;
        json!({ "trozo": c.trozo_bytes.max(1), "pausa_ms": c.pausa_ms, "max_segundos": c.max_segundos })
    }

    /// Lo que recibiría un bot, para el panel: ni se registra ni avisa, y el canario no es de nadie.
    /// Sin trampa activa, lo que daría con su familia encendida. `None`: no está en el catálogo.
    pub fn muestra(
        &self,
        trampa: Option<usize>,
        metodo: &str,
        ruta: &str,
        host: &str,
        con_canario: bool,
    ) -> Option<(Respuesta, Option<Value>)> {
        let (cebo, gotea) = match trampa {
            Some(i) => (self.lista[i].cebo, self.lista[i].tarpit),
            None => catalogo::cebo_de(ruta)?,
        };
        let canario = self.secreto.nuevo_canario();
        let v = Visita {
            metodo: metodo.parse().unwrap_or_default(),
            uri: ruta.into(),
            ruta: ruta.into(),
            query: Vec::new(),
            con_cuerpo: false,
            cab: cabeceras(host, "https"),
            clave: con_canario.then(|| canario.clone()),
            trae_canario: con_canario,
        };
        Some((self.prepara(cebo, &v, &canario), gotea.then(|| self.goteo())))
    }

    /// Suelta el cuerpo a trocitos; la plaza se libera al acabar o si el cliente se va.
    fn gotea(&self, cuerpo: Bytes, plaza: OwnedSemaphorePermit) -> Body {
        let trozo = self.tarpit.trozo_bytes.max(1);
        let pausa = Duration::from_millis(self.tarpit.pausa_ms);
        let fin = Instant::now() + Duration::from_secs(self.tarpit.max_segundos);
        Body::from_stream(stream::unfold(
            (cuerpo, plaza),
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

fn cabeceras(host: &str, esquema: &'static str) -> HeaderMap {
    let mut cab = HeaderMap::new();
    if let Ok(h) = HeaderValue::from_str(host) {
        cab.insert(header::HOST, h);
    }
    cab.insert("x-forwarded-proto", HeaderValue::from_static(esquema));
    cab
}

/// La web tal como la pidió el visitante, para que el cebo lo lleve a la pasarela falsa.
fn base_publica(cab: &HeaderMap) -> String {
    let host = cab
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|h| h.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c)))
        .unwrap_or("app.internal");
    let https = junta(cab, "x-forwarded-proto").is_some_and(|p| p.starts_with("https"));
    format!("{}://{host}", if https { "https" } else { "http" })
}

/// La query sin los valores, que pueden ser datos de alguien: quedan los nombres de los parámetros.
fn sin_valores(uri: &str) -> String {
    let Some((ruta, query)) = uri.split_once('?') else { return uri.into() };
    let nombre = |n: &str| n.len() <= 40 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.[]".contains(&b));
    let partes: Vec<String> = query
        .split('&')
        .map(|p| match p.split_once('=') {
            Some((n, "")) if nombre(n) => format!("{n}="),
            Some((n, _)) if nombre(n) => format!("{n}=…"),
            _ if p.is_empty() => String::new(),
            _ => "…".into(),
        })
        .collect();
    format!("{ruta}?{}", partes.join("&"))
}

fn recorta(s: &str) -> String {
    s.chars().take(512).collect()
}

/// Las tres cabeceras habituales para mandar una clave de API, y, si no, la query
/// (`?api_key=…` o `?key=…`): algunos clientes meten la clave en la URL (G12).
fn clave_presentada(cab: &HeaderMap, query: Option<&str>) -> Option<String> {
    let valor = |n: &str| cab.get(n)?.to_str().ok().map(str::trim);
    let bearer = valor("authorization").and_then(|v| {
        let (tipo, clave) = v.split_once(' ')?;
        tipo.eq_ignore_ascii_case("bearer").then(|| clave.trim())
    });
    bearer
        .or_else(|| valor("x-api-key"))
        .or_else(|| valor("api-key"))
        .filter(|c| !c.is_empty())
        .map(String::from)
        .or_else(|| clave_en_query(query?))
}

/// Busca la clave en los parámetros `api_key` o `key` de la query.
fn clave_en_query(query: &str) -> Option<String> {
    query.split('&').find_map(|p| {
        let (n, v) = p.split_once('=')?;
        (matches!(n, "api_key" | "key") && !v.is_empty()).then(|| v.to_string())
    })
}

/// Puede ser la clave real de un tercero: no se guarda entera.
pub fn enmascara(clave: &str) -> String {
    let n = clave.chars().count();
    if n < 16 {
        return "…".into();
    }
    let fin: String = clave.chars().skip(n - 4).collect();
    format!("{}…{fin}", clave.chars().take(3).collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_clave_se_detecta_en_la_query() {
        // Algunos clientes mandan la clave en la URL en vez de en una cabecera (G12).
        assert_eq!(clave_en_query("api_key=sk-abc123").as_deref(), Some("sk-abc123"));
        assert_eq!(clave_en_query("a=1&key=sk-xyz&b=2").as_deref(), Some("sk-xyz"));
        // Nada que sacar: ni parámetro conocido, ni valor vacío.
        assert_eq!(clave_en_query("foo=bar&baz"), None);
        assert_eq!(clave_en_query("api_key="), None);
    }

    #[test]
    fn clave_presentada_prefiere_la_cabecera_y_si_no_cae_a_la_query() {
        let mut cab = HeaderMap::new();
        cab.insert("authorization", "Bearer sk-de-cabecera".parse().unwrap());
        // Con cabecera, se usa la cabecera aunque la query traiga otra.
        assert_eq!(clave_presentada(&cab, Some("api_key=sk-de-query")).as_deref(), Some("sk-de-cabecera"));
        // Sin cabecera, se usa la de la query.
        assert_eq!(clave_presentada(&HeaderMap::new(), Some("api_key=sk-de-query")).as_deref(), Some("sk-de-query"));
        // Sin ninguna de las dos, nada.
        assert_eq!(clave_presentada(&HeaderMap::new(), None), None);
        assert_eq!(clave_presentada(&HeaderMap::new(), Some("foo=bar")), None);
    }
}
