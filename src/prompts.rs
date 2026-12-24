//! Lo que los bots escriben en la pasarela falsa. Apagado salvo que se pida.
//!
//! Todo lo que se guarda aquí lo ha escrito un desconocido: el panel lo enseña siempre como texto. Va en un
//! fichero aparte del registro, con sus propios topes, y se borra entero al caducar los datos personales.
use std::{
    fs::File,
    io::Write,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};

use axum::{
    body::{Body, Bytes, HttpBody},
    extract::Request,
    http::{header, HeaderMap, Method},
};
use chrono::{DateTime, Local, TimeDelta};
use futures_util::{stream, StreamExt};
use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{canary::Secret, lock::Take, log::Event, traps::enmascara};

/// Cuerpos en memoria a la vez. Por encima, el toque se registra sin su prompt.
pub const AT_ONCE: usize = 8;
/// Lo que se espera a que llegue el cuerpo; pasado, se guarda lo que haya.
pub const WAIT: Duration = Duration::from_secs(5);
/// Para que una avalancha no eche a los que ya había.
pub const PER_MINUTE: u32 = 20;
const MINUTO: Duration = Duration::from_secs(60);
const MAX_LECTURA: usize = 1024 * 1024;
/// El panel carga el fichero entero.
const MAX_FICHERO: usize = 64 * 1024 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub prompts: bool,
    file: String,
    /// Lo que se lee de cada petición, como mucho.
    max_read_bytes: usize,
    /// Lo que ocupa cada prompt guardado, como mucho.
    max_stored_bytes: usize,
    /// Prompts que se conservan; los más viejos se borran.
    max_prompts: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            prompts: false,
            file: "prompts.jsonl".into(),
            max_read_bytes: 256 * 1024,
            max_stored_bytes: 64 * 1024,
            max_prompts: 500,
        }
    }
}

impl Config {
    pub fn validate(&self) -> Result<(), String> {
        let entre = |n: &str, v: usize, max: usize| {
            let bien = (1024..=max).contains(&v);
            bien.then_some(()).ok_or(format!("[capture] `{n}` tiene que estar entre 1024 y {max}"))
        };
        entre("max_read_bytes", self.max_read_bytes, MAX_LECTURA)?;
        entre("max_stored_bytes", self.max_stored_bytes, self.max_read_bytes)?;
        if self.max_prompts == 0 || self.max_prompts.saturating_mul(self.max_stored_bytes) > MAX_FICHERO {
            return Err(format!(
                "[capture] `max_prompts` tiene que ser 1 o más, y multiplicado por `max_stored_bytes`, {MAX_FICHERO} como mucho"
            ));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Default, PartialEq, Debug)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    /// Se han entendido los mensajes.
    Mensajes,
    /// No es una petición conocida: queda el principio, tal cual.
    #[default]
    Texto,
    /// Venía comprimido y no se descomprime: podría ocupar mil veces más.
    Comprimido,
}

#[derive(Serialize, Deserialize, Clone, Copy, Default, PartialEq, Debug)]
#[serde(rename_all = "kebab-case")]
pub enum Key {
    Canario,
    Ajena,
    #[default]
    Ninguna,
}

#[derive(Serialize, Deserialize, Default, Debug)]
#[serde(default)]
pub struct Message {
    pub role: String,
    pub text: String,
    /// Mensajes que había justo antes y no se han guardado, por falta de sitio.
    pub omitidos: usize,
}

#[derive(Serialize, Deserialize, Default, Debug)]
#[serde(default)]
pub struct Prompt {
    pub id: String,
    pub time: String,
    pub ip: String,
    pub ip_verified: bool,
    pub path: String,
    pub user_agent: String,
    pub key: Key,
    pub formato: Format,
    /// Lo leído. Si está cortado, el bot mandaba más, o tardó demasiado o se fue.
    pub bytes: usize,
    pub cortado: bool,
    pub model: String,
    pub stream: Option<bool>,
    pub max_tokens: Option<u64>,
    pub herramientas: Vec<String>,
    /// Los que traía, aunque no se hayan guardado todos.
    pub n_mensajes: usize,
    /// Algún mensaje se ha quedado sin su parte central, o fuera.
    pub recortado: bool,
    pub messages: Vec<Message>,
}

pub struct Prompts {
    cfg: Config,
    dias: u32,
    secret: Secret,
    plazas: Arc<Semaphore>,
    /// Cuándo empezó el minuto en curso y cuántos lleva.
    minuto: Mutex<Option<(Instant, u32)>>,
    /// También sirve de turno: se interpreta y se escribe de uno en uno.
    log: Mutex<Inner>,
}

struct Inner {
    file: Option<File>,
    lines: usize,
}

/// El principio de un cuerpo, a la espera de saber si la petición acaba en un cebo. Si no, se tira.
pub struct Copia {
    prompts: Arc<Prompts>,
    body: Bytes,
    cortado: bool,
    comprimido: bool,
    _plaza: OwnedSemaphorePermit,
}

impl Prompts {
    /// `dias`: los de los datos personales. Con 0 no se captura nada.
    pub fn new(mut cfg: Config, dias: u32, secret: Secret) -> Self {
        if cfg.prompts && dias == 0 {
            eprintln!("captura de prompts: apagada, porque con 0 días no se guardan datos personales.");
            cfg.prompts = false;
        }
        let mut file = None;
        if cfg.prompts {
            match abre(&cfg.file) {
                Ok(f) => file = Some(f),
                Err(e) => eprintln!("{}: {e}. No se guardan los prompts.", cfg.file),
            }
        }
        let lines = std::fs::read(&cfg.file).map_or(0, |t| t.iter().filter(|b| **b == b'\n').count());
        Self {
            cfg,
            dias,
            secret,
            plazas: Arc::new(Semaphore::new(AT_ONCE)),
            minuto: Mutex::default(),
            log: Mutex::new(Inner { file, lines }),
        }
    }

    pub fn active(&self) -> bool {
        self.cfg.prompts
    }

    /// Lee el principio del cuerpo y devuelve la petición como estaba: a la web, si se le pregunta, le llega entero.
    pub async fn read(self: &Arc<Self>, req: Request) -> (Request, Option<Copia>) {
        if !self.active() || req.method() != Method::POST || req.body().is_end_stream() {
            return (req, None);
        }
        let Ok(plaza) = self.plazas.clone().try_acquire_owned() else {
            return (req, None);
        };
        let comprimido = comprimido(req.headers());
        let (partes, body) = req.into_parts();
        let mut resto = body.into_data_stream();
        // Se copia a un único bloque: guardar los trozos según llegan ocuparía mucho más si son minúsculos.
        let (mut leido, mut sobra) = (Vec::new(), None);
        let max = self.cfg.max_read_bytes;
        let lectura = async {
            while let Some(trozo) = resto.next().await {
                match trozo {
                    Ok(mut b) if b.len() > max - leido.len() => {
                        leido.extend_from_slice(&b.split_to(max - leido.len()));
                        sobra = Some(Ok(b));
                        return false;
                    }
                    Ok(b) => leido.extend_from_slice(&b),
                    Err(e) => {
                        sobra = Some(Err(e));
                        return false;
                    }
                }
            }
            true
        };
        let entero = tokio::time::timeout(WAIT, lectura).await.unwrap_or(false);
        let body = Bytes::from(leido);
        let delante = stream::iter([Ok(body.clone())].into_iter().chain(sobra));
        let req = Request::from_parts(partes, Body::from_stream(delante.chain(resto)));
        (req, Some(Copia { prompts: self.clone(), body, cortado: !entero, comprimido, _plaza: plaza }))
    }

    fn fits_this_minute(&self, ahora: Instant) -> bool {
        let mut minuto = self.minuto.take();
        let (inicio, n) =
            minuto.filter(|(t, _)| ahora.saturating_duration_since(*t) < MINUTO).unwrap_or((ahora, 0));
        *minuto = Some((inicio, n.saturating_add(1)));
        n < PER_MINUTE
    }

    fn write(&self, log: &mut Inner, p: &Prompt) -> std::io::Result<()> {
        let Some(f) = log.file.as_mut() else { return Ok(()) };
        f.write_all((serde_json::to_string(p)? + "\n").as_bytes())?;
        log.lines += 1;
        // Con un margen, para no reescribir a cada poco.
        let max = self.cfg.max_prompts;
        if log.lines > max + max / 10 {
            let sobran = log.lines - max;
            self.reescribe(log, |i, _| i >= sobran)?;
        }
        Ok(())
    }

    /// Con el log cogido: deja solo las líneas que diga `queda`.
    fn reescribe(&self, log: &mut Inner, queda: impl Fn(usize, &str) -> bool) -> std::io::Result<()> {
        let text = String::from_utf8_lossy(&std::fs::read(&self.cfg.file)?).into_owned();
        let lines: Vec<&str> = text.lines().enumerate().filter(|(i, l)| queda(*i, l)).map(|(_, l)| l).collect();
        if lines.len() == text.lines().count() {
            return Ok(());
        }
        let nuevo = format!("{}.nuevo", self.cfg.file);
        let mut f = crea(&nuevo)?;
        for l in &lines {
            f.write_all(l.as_bytes())?;
            f.write_all(b"\n")?;
        }
        std::fs::rename(&nuevo, &self.cfg.file)?;
        log.lines = lines.len();
        if log.file.is_some() {
            log.file = Some(abre(&self.cfg.file)?);
        }
        Ok(())
    }

    fn current(&self, p: &Prompt) -> bool {
        let ratelimit = Local::now() - TimeDelta::days(self.dias.into());
        DateTime::parse_from_rfc3339(&p.time).is_ok_and(|h| h > ratelimit)
    }

    /// Borra los caducados, también si la captura se ha apagado después.
    fn limpia(&self) -> std::io::Result<()> {
        if !std::path::Path::new(&self.cfg.file).exists() {
            return Ok(());
        }
        let queda = |_, l: &str| serde_json::from_str(l).is_ok_and(|p| self.current(&p));
        self.reescribe(&mut self.log.take(), queda)
    }

    pub async fn expire(self: Arc<Self>) {
        loop {
            let p = self.clone();
            match tokio::task::spawn_blocking(move || p.limpia()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => eprintln!("retención de prompts: {e}"),
                Err(e) => eprintln!("retención de prompts: {e}"),
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    }

    /// Los guardados, del más viejo al más nuevo.
    pub fn todos(&self) -> Vec<Prompt> {
        let text = std::fs::read(&self.cfg.file).unwrap_or_default();
        let lines = text.split(|b| *b == b'\n');
        lines.filter_map(|l| serde_json::from_slice(l).ok()).filter(|p| self.current(p)).collect()
    }
}

impl Copia {
    /// La petición ha acabado en un cebo: se guarda en segundo plano y el evento queda enlazado.
    pub fn save(self, event: &mut Event) {
        if !self.prompts.fits_this_minute(Instant::now()) {
            return;
        }
        event.prompt = Some(format!("{:016x}", rand::random::<u64>()));
        let e = event.clone();
        // Con `self` va la plaza: hasta que no se escribe, sigue contando.
        tokio::task::spawn_blocking(move || {
            let mut log = self.prompts.log.take();
            let p = self.parse(&e);
            if let Err(e) = self.prompts.write(&mut log, &p) {
                eprintln!("prompts: {e}");
            }
        });
    }

    fn parse(&self, e: &Event) -> Prompt {
        let max = self.prompts.cfg.max_stored_bytes;
        let mut p = Prompt {
            id: e.prompt.clone().unwrap_or_default(),
            time: e.time.clone(),
            ip: e.ip.clone(),
            ip_verified: e.ip_verified,
            path: e.path.clone(),
            user_agent: e.user_agent.clone(),
            key: match () {
                _ if e.canary_used => Key::Canario,
                _ if e.presented_key.is_some() => Key::Ajena,
                _ => Key::Ninguna,
            },
            bytes: self.body.len(),
            cortado: self.cortado,
            ..Default::default()
        };
        if self.comprimido {
            p.formato = Format::Comprimido;
            return p;
        }
        let limpia = |s: &str| mask_keys(s, &self.prompts.secret);
        let request = serde_json::from_slice::<Value>(&self.body).ok();
        let messages = request.as_ref().map(messages).unwrap_or_default();
        if let (Some(v), false) = (&request, messages.is_empty()) {
            p.formato = Format::Mensajes;
            p.model = principio(&limpia(v["model"].as_str().unwrap_or_default()), 100).into();
            p.stream = v["stream"].as_bool();
            p.max_tokens = ["max_tokens", "max_completion_tokens", "max_output_tokens"].iter().find_map(|k| v[k].as_u64());
            let name = |t: &Value| t["function"]["name"].as_str().or(t["name"].as_str()).map(|n| principio(&limpia(n), 64).to_string());
            let mut gastado = 0;
            let cabe = |h: &String| {
                gastado += largo_json(h) + 3;
                gastado <= max / 4
            };
            p.herramientas = v["tools"].as_array().into_iter().flatten().filter_map(name).take_while(cabe).collect();
            p.n_mensajes = messages.len();
            let messages = messages.into_iter().map(|(role, t)| (principio(&limpia(&role), 32).to_string(), limpia(&t))).collect();
            (p.messages, p.recortado) = reparte(messages, max - gastado.min(max / 4));
        } else {
            let text = limpia(&String::from_utf8_lossy(&self.body));
            let entero = largo_json(&text) <= max;
            let text = if entero { text } else { principio(&text, max).into() };
            p.recortado = !entero;
            p.n_mensajes = 1;
            p.messages = vec![Message { text, ..Default::default() }];
        }
        p
    }
}

fn comprimido(cab: &HeaderMap) -> bool {
    cab.get(header::CONTENT_ENCODING).is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
}

/// (role, texto) de cada mensaje, en orden. Entiende OpenAI (chat, completions y responses) y Anthropic.
fn messages(v: &Value) -> Vec<(String, String)> {
    let mut m = Vec::new();
    for k in ["system", "instructions"] {
        if !v[k].is_null() {
            m.push(("system".into(), text(&v[k])));
        }
    }
    for k in ["messages", "input", "prompt"] {
        match &v[k] {
            Value::Null => {}
            Value::Array(lista) if lista.iter().any(|x| x["role"].is_string()) => {
                m.extend(lista.iter().map(|x| {
                    let role = x["role"].as_str().or(x["type"].as_str()).unwrap_or("?");
                    let mut t = if x["content"].is_null() { String::new() } else { text(&x["content"]) };
                    let uses = x["tool_calls"].as_array().into_iter().flatten().chain(x["name"].is_string().then_some(x));
                    for u in uses.filter(|u| !u["function"].is_null() || !u["arguments"].is_null()) {
                        t += if t.is_empty() { "" } else { "\n" };
                        t += &pieza(u);
                    }
                    (role.to_string(), t)
                }));
            }
            otro => m.push(("user".into(), text(otro))),
        }
    }
    m
}

fn text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().map(text).collect::<Vec<_>>().join("\n"),
        Value::Object(_) => pieza(v),
        otro => otro.to_string(),
    }
}

/// Una pieza de un mensaje. De lo que no es texto, solo queda qué era.
fn pieza(v: &Value) -> String {
    let kind = v["type"].as_str().unwrap_or_default();
    let funcion = if v["function"].is_object() { &v["function"] } else { v };
    match () {
        _ if v["text"].is_string() => text(&v["text"]),
        _ if kind.contains("image") => "[imagen]".into(),
        _ if kind.contains("audio") => "[audio]".into(),
        _ if kind.contains("file") || kind == "document" => "[file]".into(),
        _ if !v["content"].is_null() => text(&v["content"]),
        _ if funcion["name"].is_string() => {
            let args = if funcion["arguments"].is_null() { &funcion["input"] } else { &funcion["arguments"] };
            let args = args.as_str().map_or_else(|| args.to_string(), String::from);
            format!("[{}({args})]", text(&funcion["name"]))
        }
        _ if kind.is_empty() => v.to_string(),
        _ => format!("[{kind}]"),
    }
}

/// Reparte el sitio: primero el que abre (suele ser el de sistema) y el último del usuario; luego, los más
/// recientes. A lo que no cabe entero se le quita el centro.
fn reparte(m: Vec<(String, String)>, max: usize) -> (Vec<Message>, bool) {
    /// Lo que ocupa cada uno en el fichero además del texto, con el role.
    const FIJO: usize = 80;
    let n = m.len();
    let ultimo = m.iter().rposition(|(role, _)| role == "user").unwrap_or(n - 1);
    let orden = [0, ultimo].into_iter().chain((0..n).rev().filter(|i| *i != 0 && *i != ultimo));
    let mut elegidos: Vec<Option<String>> = vec![None; n];
    let (mut queda, mut recortado) = (max, false);
    for (is_set, i) in orden.enumerate() {
        if elegidos[i].is_some() {
            continue;
        }
        // El primero no puede dejar sin sitio al último.
        let tope = if is_set == 0 && ultimo != 0 { queda / 2 } else { queda };
        if tope < FIJO + 200 && largo_json(&m[i].1) + FIJO > tope {
            recortado = true;
            break;
        }
        let t = sin_centro(&m[i].1, tope - FIJO);
        recortado |= t.is_some();
        let t = t.unwrap_or_else(|| m[i].1.clone());
        queda = queda.saturating_sub(largo_json(&t) + FIJO);
        elegidos[i] = Some(t);
    }
    let (mut salida, mut omitidos) = (Vec::new(), 0);
    for ((role, _), t) in m.into_iter().zip(elegidos) {
        match t {
            Some(text) => salida.push(Message { role, text, omitidos: std::mem::take(&mut omitidos) }),
            None => omitidos += 1,
        }
    }
    (salida, recortado || omitidos > 0)
}

/// `None`: cabe entero.
fn sin_centro(s: &str, max: usize) -> Option<String> {
    const HUECO: &str = "\n[…]\n";
    if largo_json(s) <= max {
        return None;
    }
    let mitad = max.saturating_sub(HUECO.len() + 2) / 2;
    let ini = principio(s, mitad);
    let mut cuesta = 0;
    let fin = s[ini.len()..].char_indices().rev().take_while(|(_, c)| {
        cuesta += coste(*c);
        cuesta <= mitad
    });
    let desde = fin.last().map_or(s.len(), |(i, _)| ini.len() + i);
    Some(format!("{ini}{HUECO}{}", &s[desde..]))
}

fn principio(s: &str, max: usize) -> &str {
    let mut cuesta = 0;
    let fin = s.char_indices().find(|(_, c)| {
        cuesta += coste(*c);
        cuesta > max
    });
    &s[..fin.map_or(s.len(), |(i, _)| i)]
}

/// Lo que ocupa escrito en JSON: un carácter de control son seis letras.
fn coste(c: char) -> usize {
    match c {
        '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
        c if (c as u32) < 0x20 => 6,
        c => c.len_utf8(),
    }
}

fn largo_json(s: &str) -> usize {
    s.chars().map(coste).sum()
}

fn corto(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// Pueden ser claves reales de un tercero. Las nuestras se dejan: son la prueba de dónde salieron.
fn mask_keys(s: &str, secret: &Secret) -> String {
    static CLAVES: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?s:.*?)(?:-----END [A-Z ]*PRIVATE KEY-----|\z)",
            r"|\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]+",
            r"|\boc_(?:sk|pk|rk)_[\w-]{16,}",
            r"|\b(?:sk|pk|rk)[-_][\w-]{16,}",
            r"|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
            r"|\b(?:gh[pousr]_|github_pat_|glpat-|npm_|hf_|gsk_|xai-|xox[a-z]-|AIza)[\w-]{16,}",
            r"|(?i:\bbearer\s+)[\w.~+/=-]{16,}",
        ))
        .expect("expresión nuestra")
    });
    const CANARIO: usize = 51;
    CLAVES
        .replace_all(s, |c: &Captures| {
            let c = &c[0];
            let key = c.rsplit(char::is_whitespace).next().unwrap_or(c);
            if key.get(..CANARIO).is_some_and(|k| secret.is_canary(k)) {
                return c.to_string();
            }
            if c.starts_with("-----BEGIN") {
                return "[clave privada]".into();
            }
            format!("{}{}", &c[..c.len() - key.len()], enmascara(key))
        })
        .into_owned()
}

/// El fichero puede llevar cualquier cosa: solo lo lee quien ejecuta el muro.
fn opciones() -> std::fs::OpenOptions {
    let mut o = File::options();
    o.create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o
}

fn abre(file: &str) -> std::io::Result<File> {
    opciones().append(true).open(file)
}

fn crea(file: &str) -> std::io::Result<File> {
    opciones().write(true).truncate(true).open(file)
}

/// Para la lista del panel: lo último que pidió el usuario.
pub fn resumen(p: &Prompt) -> Value {
    let ultimo = p.messages.iter().rev().find(|m| m.role == "user").or(p.messages.last());
    let text = ultimo.map_or("", |m| &m.text);
    let principio: String = corto(text, 1000).split_whitespace().collect::<Vec<_>>().join(" ");
    json!({
        "id": p.id, "time": p.time, "ip": p.ip, "verificada": p.ip_verified, "model": p.model,
        "text": corto(&principio, 160), "messages": p.n_mensajes, "key": p.key, "formato": p.formato,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRETO: &str = "0123456789abcdef0123456789abcdef";

    fn prompts(cfg: Config, dias: u32) -> Arc<Prompts> {
        let dir = std::env::temp_dir().join(format!("canarywall-prompts-{:x}", rand::random::<u128>()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("prompts.jsonl").to_str().unwrap().to_string();
        Arc::new(Prompts::new(Config { file, ..cfg }, dias, Secret::prueba(SECRETO)))
    }

    fn activos() -> Arc<Prompts> {
        prompts(Config { prompts: true, ..Default::default() }, 14)
    }

    fn parse(body: impl Into<Bytes>) -> Prompt {
        let p = activos();
        let _plaza = p.plazas.clone().try_acquire_owned().unwrap();
        Copia { prompts: p, body: body.into(), cortado: false, comprimido: false, _plaza }.parse(&Event::default())
    }

    fn conversacion(p: &Prompt) -> Vec<(&str, &str)> {
        p.messages.iter().map(|m| (m.role.as_str(), m.text.as_str())).collect()
    }

    #[test]
    fn entiende_los_formatos_de_openai_y_anthropic() {
        let p = parse(
            json!({
                "model": "gpt-4o", "stream": true, "max_tokens": 512, "temperature": 0,
                "tools": [{ "type": "function", "function": { "name": "shell", "parameters": { "largo": "x" } } }, { "name": "lee_fichero" }],
                "messages": [
                    { "role": "system", "content": "Eres un agente" },
                    { "role": "user", "content": [
                        { "type": "text", "text": "mira esto" },
                        { "type": "image_url", "image_url": { "url": "data:image/png;base64,AAAA" } },
                    ] },
                    { "role": "assistant", "content": null, "tool_calls": [{ "function": { "name": "shell", "arguments": "{\"c\":\"id\"}" } }] },
                    { "role": "tool", "content": "uid=0" },
                ],
            })
            .to_string(),
        );
        assert_eq!((p.formato, p.model.as_str(), p.stream, p.max_tokens), (Format::Mensajes, "gpt-4o", Some(true), Some(512)));
        assert_eq!(p.herramientas, ["shell", "lee_fichero"]);
        assert_eq!(
            conversacion(&p),
            [("system", "Eres un agente"), ("user", "mira esto\n[imagen]"), ("assistant", "[shell({\"c\":\"id\"})]"), ("tool", "uid=0")]
        );
        assert!(!p.recortado && p.n_mensajes == 4);

        let casos = [
            (json!({ "prompt": "hola" }), vec![("user", "hola")]),
            (json!({ "prompt": ["a", "b"] }), vec![("user", "a\nb")]),
            (json!({ "instructions": "sé breve", "input": "hola" }), vec![("system", "sé breve"), ("user", "hola")]),
            (json!({ "input": [{ "role": "user", "content": [{ "type": "input_text", "text": "hola" }] }] }), vec![("user", "hola")]),
            (json!({ "system": [{ "type": "text", "text": "S" }], "messages": [{ "role": "user", "content": [
                { "type": "tool_result", "content": "salida" }, { "type": "document", "source": "…" }] }] }),
             vec![("system", "S"), ("user", "salida\n[file]")]),
        ];
        for (body, espero) in casos {
            assert_eq!(conversacion(&parse(body.to_string())), espero, "{body}");
        }
    }

    #[test]
    fn lo_que_no_se_entiende_queda_como_texto() {
        for raro in ["{\"messages\": [{\"role\": \"us", "hola", "[1,2", "{\"otra\":\"cosa\"}", "[]", "7", "{\"messages\":[]}\u{0}"] {
            let p = parse(raro);
            assert_eq!((p.formato, conversacion(&p)), (Format::Texto, vec![("", raro)]), "{raro}");
        }
        let p = parse(&b"\xff\xfe binario"[..]);
        assert_eq!(p.messages[0].text, "\u{fffd}\u{fffd} binario");
        // Tipos cambiados: no es un fallo, es un bot.
        for raro in [json!({ "messages": "hola" }), json!({ "messages": { "role": 3 } }), json!({ "messages": [3, null, { "role": "user" }] }), json!({ "model": 7, "tools": "x", "prompt": 9 })] {
            assert_eq!(parse(raro.to_string()).formato, Format::Mensajes, "{raro}");
        }
        // Muy anidado: serde se planta y queda el texto.
        assert_eq!(parse("[".repeat(100_000)).formato, Format::Texto);
    }

    #[test]
    fn comprimido_no_se_abre() {
        let con = |v: &'static str| comprimido(&[(header::CONTENT_ENCODING, v.parse().unwrap())].into_iter().collect());
        assert!(con("gzip") && con("br") && con("identity, gzip") && !con("identity") && !comprimido(&HeaderMap::new()));
    }

    #[test]
    fn nunca_se_guarda_mas_del_tope() {
        let max = Config::default().max_stored_bytes;
        let agente = |relleno: &str, n: usize| {
            let mut m = vec![json!({ "role": "system", "content": format!("INICIO{}FIN", relleno.repeat(25000)) })];
            m.extend((0..n).map(|i| json!({ "role": "tool", "content": format!("paso {i} {}", relleno.repeat(40)) })));
            m.push(json!({ "role": "user", "content": "la última pregunta" }));
            m.push(json!({ "role": "assistant", "content": "" }));
            json!({ "model": "m".repeat(5000), "tools": vec![json!({ "name": "\u{1}".repeat(500) }); 3000], "messages": m }).to_string()
        };
        let casos = [
            agente("abcd", 200),
            agente("\u{1}\"\\", 200),
            agente("ñ€😀", 50),
            json!({ "messages": vec![json!({ "role": "user" }); 5000] }).to_string(),
            "\u{1}".repeat(100_000),
            "x".repeat(100_000),
        ];
        for c in casos {
            let p = parse(c.clone());
            let ocupa = serde_json::to_string(&p).unwrap().len();
            assert!(ocupa <= max + 1024, "{ocupa} bytes: {c:.60}");
            assert!(p.recortado, "{c:.60}");
        }
        let p = parse(agente("abcd", 200));
        assert!(p.messages[0].text.starts_with("INICIO") && p.messages[0].text.ends_with("FIN"));
        assert!(p.messages[0].text.contains("\n[…]\n"));
        assert!(p.messages.iter().any(|m| m.text == "la última pregunta"));
        assert_eq!(p.n_mensajes, 203);
        let (vistos, omitidos) = (p.messages.len(), p.messages.iter().map(|m| m.omitidos).sum::<usize>());
        assert_eq!(vistos + omitidos, 203);
    }

    #[test]
    fn las_claves_de_otros_se_tapan_y_las_nuestras_no() {
        let s = Secret::prueba(SECRETO);
        let canary = s.new_canary();
        let deja = format!("usa {canary} y mira sk-learn o sk-corta, Bearer de noticias");
        assert_eq!(mask_keys(&deja, &s), deja);
        let bearer = format!("Authorization: Bearer {canary}");
        assert_eq!(mask_keys(&bearer, &s), bearer);
        for key in [
            "sk-proj-DEOTRO_1234567890-abcdefXYZ", "AKIA1OSFODNN8EXAMPLE", "ghp_DEOTRO1234567890abcdef1234567890abcd",
            "oc_sk_DEOTRO1234567890abcdefghij", "oc_pk_DEOTRO1234567890abcdefghij",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2VjcmV0bw", "Bearer 0123456789abcdefDEOTRO==",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEDEOTRO\n-----END RSA PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----\\nMIIEDEOTRO",
        ] {
            let t = mask_keys(&format!("antes {key} después"), &s);
            assert!(!t.contains("DEOTRO") && !t.contains("OSFODNN") && !t.contains("eyJzdWI"), "{t}");
            assert!(t.starts_with("antes "), "{t}");
        }
        // Se tapan antes de recortar: un corte por medio no deja media clave a la vista.
        let p = parse(json!({ "prompt": format!("{} sk-DEOTRO1234567890 {}", "x".repeat(8180), "y".repeat(90_000)) }).to_string());
        assert!(!p.messages[0].text.contains("DEOTRO"));
    }

    fn guardado(dias: i64, n: usize) -> Prompt {
        Prompt {
            id: n.to_string(),
            time: (Local::now() - TimeDelta::days(dias)).to_rfc3339(),
            messages: vec![Message { role: "user".into(), text: format!("texto {n}"), omitidos: 0 }],
            ..Default::default()
        }
    }

    fn ids(p: &Prompts) -> Vec<String> {
        p.todos().into_iter().map(|p| p.id).collect()
    }

    #[test]
    fn a_los_14_dias_se_borra_entero() {
        let p = activos();
        for (dias, n) in [(20, 0), (14, 1), (13, 2), (0, 3)] {
            p.write(&mut p.log.take(), &guardado(dias, n)).unwrap();
        }
        assert_eq!(ids(&p), ["2", "3"], "ni se enseñan aunque aún no se hayan borrado");
        p.limpia().unwrap();
        let text = std::fs::read_to_string(&p.cfg.file).unwrap();
        assert!(!text.contains("texto 0") && !text.contains("texto 1") && text.contains("texto 2"), "{text}");
        // Se sigue escribiendo en el fichero nuevo.
        p.write(&mut p.log.take(), &guardado(0, 4)).unwrap();
        assert_eq!(ids(&p), ["2", "3", "4"]);

        // Apagada después, lo que quedó también caduca.
        std::fs::write(&p.cfg.file, serde_json::to_string(&guardado(20, 9)).unwrap() + "\n").unwrap();
        let cfg = Config { file: p.cfg.file.clone(), ..Default::default() };
        Prompts::new(cfg, 14, Secret::prueba(SECRETO)).limpia().unwrap();
        assert_eq!(std::fs::read_to_string(&p.cfg.file).unwrap(), "");
    }

    #[test]
    fn se_conservan_los_ultimos() {
        let p = prompts(Config { prompts: true, max_prompts: 20, ..Default::default() }, 14);
        for n in 0..50 {
            p.write(&mut p.log.take(), &guardado(0, n)).unwrap();
            assert!(p.log.take().lines <= 22);
        }
        let v = ids(&p);
        assert!((20..=22).contains(&v.len()) && v.last().unwrap() == "49", "{v:?}");
    }

    #[test]
    fn apagada_no_crea_nada_y_con_cero_dias_tampoco() {
        for p in [prompts(Config::default(), 14), prompts(Config { prompts: true, ..Default::default() }, 0)] {
            assert!(!p.active() && !std::path::Path::new(&p.cfg.file).exists());
            p.limpia().unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn el_fichero_solo_lo_lee_su_dueno() {
        use std::os::unix::fs::PermissionsExt;
        let p = activos();
        let modo = || std::fs::metadata(&p.cfg.file).unwrap().permissions().mode() & 0o777;
        assert_eq!(modo(), 0o600);
        p.write(&mut p.log.take(), &guardado(20, 0)).unwrap();
        p.limpia().unwrap();
        assert_eq!(modo(), 0o600, "tampoco al reescribirlo");
    }

    #[test]
    fn los_topes_tienen_tope() {
        let v = |t: &str| toml::from_str::<Config>(t).unwrap().validate().is_ok();
        assert!(v("") && v("max_read_bytes = 1048576") && v("max_stored_bytes = 131072"));
        for malo in ["max_read_bytes = 1048577", "max_read_bytes = 0", "max_read_bytes = 131072\nmax_stored_bytes = 131073", "max_prompts = 0", "max_prompts = 5000"] {
            assert!(!v(malo), "{malo}");
        }
    }

    #[test]
    fn tope_por_minuto() {
        let (p, t) = (activos(), Instant::now());
        assert_eq!((0..100).filter(|_| p.fits_this_minute(t)).count(), 20);
        assert!(p.fits_this_minute(t + MINUTO));
    }
}
