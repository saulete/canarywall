//! Panel de solo lectura: qué han tocado los bots y qué les ha contestado el muro.
//!
//! Los datos salen en JSON y la página los pinta como texto: nada de lo que manda un bot llega a ser HTML.
use std::{collections::HashMap, sync::Arc};

use axum::{
    extract::{Query, Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::get,
    Json, Router,
};
use base64::prelude::*;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use crate::{
    ajustes::{Ajustes, FAMILIAS},
    catalogo::Respuesta,
    prompts::{resumen, Prompt},
    registro::{Evento, Registro},
    trampas::Trampas,
    Muro,
};

/// En español y en inglés.
pub type Texto = [&'static str; 2];
pub const ES: usize = 0;
pub const EN: usize = 1;

struct Muestra {
    familia: &'static str,
    metodo: &'static str,
    ruta: &'static str,
    /// El visitante presenta una clave de las nuestras.
    con_canario: bool,
    que: Texto,
    explica: Texto,
    nota: Texto,
}

impl Muestra {
    fn id(&self) -> String {
        format!("{} {}{}", self.metodo, self.ruta, if self.con_canario { " con canario" } else { "" })
    }
}

const fn m(
    familia: &'static str,
    ruta: &'static str,
    que: Texto,
    explica: Texto,
    nota: Texto,
) -> Muestra {
    Muestra { familia, metodo: "GET", ruta, con_canario: false, que, explica, nota }
}

const CLAVES: &str = "secretos";
const COPIAS: &str = "copias";
const NUBE: &str = "nube";
const IA: &str = "ia";
const IA_NATIVA: &str = "ia_nativa";
const LOGIN: &str = "login";
const CANARIO: Texto = ["Todo es falso. La clave sk-… es un canario: si alguien la usa contra el muro, salta la alerta. Lo demás es de adorno.", "It is all fake. The sk-… key is a canary: if anyone uses it against the wall, the alert fires. The rest is for show."];
const ADORNO: Texto = ["Todo es falso y de adorno: no lleva canario, así que usarlo no avisa. Queda registrado que lo pidieron.", "All fake and for show: there is no canary, so using it raises no alert. The request itself is logged."];

const MUESTRAS: &[Muestra] = &[
    m(CLAVES, "/.env", ["Cebo con claves falsas", "Decoy with fake keys"],
        ["Un fichero de configuración «filtrado»: texto plano con variables y claves. Aquí va escondido el canario.", "A “leaked” config file: plain text with variables and keys. The canary is hidden among them."],
        CANARIO),
    m(CLAVES, "/api/.env.staging", ["El .env de otra carpeta u otro entorno", "The .env of another folder or environment"],
        ["Vale cualquier .env, esté donde esté y con cualquier apellido. El entorno que declara sigue al nombre.", "Any .env works, wherever it is and whatever its suffix. The environment it declares follows the name."],
        CANARIO),
    m(CLAVES, "/config.json", ["Configuración de la aplicación", "Application config"],
        ["La configuración de una aplicación, con la base de datos, el gateway de IA y el secreto de sesión.", "An application's config, with the database, the AI gateway and the session secret."],
        CANARIO),
    m(CLAVES, "/web.config", ["Configuración de IIS y .NET", "IIS and .NET config"],
        ["Lo que se filtra en un servidor Windows: la conexión a la base de datos y las claves de la aplicación.", "What leaks from a Windows server: the database connection and the application keys."],
        CANARIO),
    m(CLAVES, "/docker-compose.yml", ["Servicios de Docker", "Docker services"],
        ["Un compose con la web y su base de datos, con las contraseñas escritas dentro.", "A compose file with the site and its database, passwords written inside."],
        CANARIO),
    m(CLAVES, "/.git/config", ["Config de git falsa", "Fake git config"],
        ["El .git/config que se filtra cuando el directorio .git queda expuesto. Lleva un token falso en la URL del remoto.", "The .git/config that leaks when a .git directory is exposed. It carries a fake token in the remote URL."],
        ADORNO),
    m(CLAVES, "/.git/HEAD", ["Rama actual de git", "Current git branch"],
        ["Lo primero que pide un escáner para saber si hay un repositorio expuesto.", "The first thing a scanner asks for to find out if a repository is exposed."],
        ["No lleva claves: solo invita a seguir por /.git/config.", "No keys here: it just invites the bot on to /.git/config."]),
    m(COPIAS, "/backup.zip", ["Copia de seguridad", "Backup"],
        ["Un zip que se abre de verdad. Debajo se ven los ficheros que trae.", "A zip that really opens. The files inside are shown below."],
        CANARIO),
    m(COPIAS, "/db.sql", ["Volcado de BD", "DB dump"],
        ["Un volcado de base de datos con la forma de pg_dump.", "A database dump shaped like pg_dump output."],
        CANARIO),
    m(COPIAS, "/dump.sql", ["Volcado de BD, con otro nombre", "DB dump, under another name"],
        ["El mismo volcado que /db.sql, para quien prueba con este nombre.", "The same dump as /db.sql, for whoever tries this name."],
        CANARIO),
    m(COPIAS, "/config.json.bak", ["Copia de config.json", "Copy of config.json"],
        ["En un .bak, el contenido depende del nombre. Este es el JSON de configuración.", "In a .bak, the content depends on the name. This is the config JSON."],
        CANARIO),
    m(COPIAS, "/web.config.bak", ["Copia de web.config", "Copy of web.config"],
        ["En un .bak, el contenido depende del nombre. Este es el XML de IIS.", "In a .bak, the content depends on the name. This is the IIS XML."],
        CANARIO),
    m(COPIAS, "/docker-compose.yml.bak", ["Copia de docker-compose.yml", "Copy of docker-compose.yml"],
        ["En un .bak, el contenido depende del nombre. Este es el compose.", "In a .bak, the content depends on the name. This is the compose file."],
        CANARIO),
    m(COPIAS, "/wp-config.php.bak", ["Copia de un fichero PHP", "Copy of a PHP file"],
        ["Cualquier .php.bak devuelve su código. Con el nombre de WordPress, lleva además lo propio de WordPress.", "Any .php.bak returns its code. With the WordPress name, it also has the WordPress parts."],
        CANARIO),
    m(COPIAS, "/copia.bak", ["Cualquier otro .bak", "Any other .bak"],
        ["Si el nombre no dice nada, pasa por copia de la base de datos.", "If the name says nothing, it passes for a database backup."],
        CANARIO),
    m(NUBE, "/.aws/credentials", ["Credenciales de AWS", "AWS credentials"],
        ["El fichero de credenciales de la consola de AWS.", "The credentials file of the AWS command line."],
        ADORNO),
    m(NUBE, "/.ssh/id_rsa", ["Clave privada SSH", "SSH private key"],
        ["Una clave privada que ssh-keygen lee sin quejarse, pero que no abre nada.", "A private key that ssh-keygen reads without complaint, but opens nothing."],
        ADORNO),
    m(NUBE, "/.npmrc", ["Token de npm", "npm token"],
        ["La configuración de npm, con un token de un registro interno que no existe.", "npm's config, with a token for an internal registry that doesn't exist."],
        ADORNO),
    m(NUBE, "/.kube/config", ["Acceso a Kubernetes", "Kubernetes access"],
        ["La configuración de kubectl, con un token falso para un clúster que no existe.", "kubectl's config, with a fake token for a cluster that doesn't exist."],
        ADORNO),
    m(NUBE, "/credentials.json", ["Cuenta de servicio de Google", "Google service account"],
        ["El JSON de una cuenta de servicio de Google Cloud, con su clave privada.", "The JSON of a Google Cloud service account, private key included."],
        ADORNO),
    Muestra {
        metodo: "POST",
        con_canario: true,
        ..m(IA, "/v1/chat/completions", ["Chat · con un canario", "Chat · with a canary"],
        ["Respuesta JSON, con el mismo formato de error que OpenAI. Dice que la cuota está agotada.", "A JSON response using the same error shape as OpenAI. It says the quota is exhausted."],
        ["Es lo que ve quien usa una clave falsa que se llevó de un cebo. Aquí salta la alerta.", "What anyone gets when they use a fake key taken from a decoy. The alert fires here."])
    },
    Muestra {
        metodo: "POST",
        ..m(IA, "/v1/chat/completions", ["Chat · sin clave", "Chat · no key"],
        ["Respuesta JSON de error cuando falta la clave, como la de OpenAI.", "A JSON error when the key is missing, like OpenAI's."],
        ["Con la captura de prompts encendida, lo que escribe el bot se ve en la pestaña Prompts. Apagada, no se guarda.",
         "With prompt capture on, what the bot writes shows in the Prompts tab. When off, it is not stored."])
    },
    m(IA, "/v1/models", ["Lista de modelos · sin clave", "Model list · no key"],
        ["Respuesta JSON de error cuando falta la clave. Invita al bot a reintentar con una.", "A JSON error when the key is missing. It invites the bot to retry with one."],
        ["Sin clave, el muro pide una como haría una API de verdad, para que el bot siga intentándolo.", "With no key, the wall asks for one like a real API would, so the bot keeps trying."]),
    Muestra {
        con_canario: true,
        ..m(IA, "/v1/models", ["Lista de modelos · con un canario", "Model list · with a canary"],
        ["Con una clave que parece buena, la lista de modelos funciona, como en OpenAI.", "With a key that looks good, the model list works, as in OpenAI."],
        ["Usar el canario aquí también dispara la alerta.", "Using the canary here fires the alert too."])
    },
    m(IA, "/llm", ["Índice del falso gateway", "Fake gateway index"],
        ["Un pequeño JSON que lista las rutas del falso gateway, para que el bot siga explorando.", "A small JSON listing the fake gateway's routes, so the bot keeps exploring."],
        ["Un índice creíble que empuja al bot hacia las rutas que piden clave.", "A believable index that pushes the bot toward the routes that ask for a key."]),
    m(IA, "/llm/v1/models", ["La dirección que dan los cebos", "The address the decoys give"],
        ["Los cebos dicen que el canario es para /llm/v1. Todo lo que cuelga de ahí contesta igual que /v1.", "The decoys say the canary is for /llm/v1. Everything under it answers just like /v1."],
        ["Si alguien llega aquí con el canario, salta la alerta.", "If someone gets here with the canary, the alert fires."]),
    m(IA, "/litellm", ["Índice, con el nombre de LiteLLM", "Index, under the LiteLLM name"],
        ["El mismo índice que /llm, para quien busca un LiteLLM expuesto.", "The same index as /llm, for whoever looks for an exposed LiteLLM."],
        ["Lleva a las mismas rutas que /llm.", "It leads to the same routes as /llm."]),
    m(IA, "/litellm/v1/models", ["Modelos, con el nombre de LiteLLM", "Models, under the LiteLLM name"],
        ["Contesta igual que /v1/models.", "Answers just like /v1/models."],
        ["Sin clave da 401; con un canario, salta la alerta.", "With no key it gives 401; with a canary, the alert fires."]),
    Muestra {
        metodo: "POST",
        con_canario: true,
        ..m(IA_NATIVA, "/v1/messages", ["Anthropic · con un canario", "Anthropic · with a canary"],
        ["La ruta nativa de Anthropic. Con una clave que parece buena, contesta con el formato de error de Anthropic (límite de tasa).", "Anthropic's native route. With a key that looks good, it answers with Anthropic's error shape (rate limit)."],
        ["Mismo canario que el resto del gateway: usarlo aquí también dispara la alerta.", "Same canary as the rest of the gateway: using it here fires the alert too."])
    },
    m(IA_NATIVA, "/api/tags", ["Ollama · catálogo de modelos", "Ollama · model catalog"],
        ["Lo primero que pide un escáner contra un Ollama expuesto: la lista de modelos instalados, creíble.", "The first thing a scanner asks of an exposed Ollama: a believable list of installed models."],
        ["Ollama no pide clave, así que no lleva canario; la petición queda registrada.", "Ollama needs no key, so there is no canary; the request itself is logged."]),
    Muestra {
        metodo: "POST",
        ..m(IA_NATIVA, "/api/chat", ["Ollama · conversación", "Ollama · chat"],
        ["Respuesta con el formato nativo de Ollama (message.content, done).", "A response in Ollama's native shape (message.content, done)."],
        ["Con la captura encendida, lo que escribe el bot se ve en la pestaña Prompts.", "With capture on, what the bot writes shows in the Prompts tab."])
    },
    Muestra {
        metodo: "POST",
        ..m(IA_NATIVA, "/api/generate", ["Ollama · generación", "Ollama · generate"],
        ["La otra ruta de Ollama, con un solo prompt (response, done).", "Ollama's other route, with a single prompt (response, done)."],
        ["El parser de captura entiende el campo prompt de Ollama.", "The capture parser understands Ollama's prompt field."])
    },
    Muestra {
        metodo: "POST",
        ..m(IA_NATIVA, "/api/show", ["Ollama · ficha de un modelo", "Ollama · model details"],
        ["La ficha de un modelo (licencia, plantilla, parámetros), como la de un Ollama real.", "A model's details (license, template, parameters), like a real Ollama's."],
        ["Sin canario: completa la ilusión de un Ollama expuesto.", "No canary: it completes the illusion of an exposed Ollama."])
    },
    m(IA_NATIVA, "/api/version", ["Ollama · versión", "Ollama · version"],
        ["El número de versión que publica Ollama. Un escáner lo usa para huellar el servidor.", "The version number Ollama publishes. A scanner uses it to fingerprint the server."],
        ["Sin canario.", "No canary."]),
    m(IA_NATIVA, "/api/ps", ["Ollama · modelos en memoria", "Ollama · models in memory"],
        ["Los modelos que Ollama tiene cargados ahora mismo.", "The models Ollama has loaded right now."],
        ["Sin canario.", "No canary."]),
    m(IA, "/.well-known/ai-plugin.json", ["Ficha de plugin de IA", "AI plugin manifest"],
        ["La ficha con la que un asistente descubre una API. Apunta al falso gateway.", "The manifest an assistant uses to discover an API. It points to the fake gateway."],
        ["No lleva claves: solo dirige a los agentes hacia el gateway.", "No keys here: it just steers agents to the gateway."]),
    m(LOGIN, "/wp-login.php", ["Login falso de WordPress", "Fake WordPress login"],
        ["Una página que imita el acceso a WordPress, con los mismos nombres de campos para que un bot la reconozca. Pulsa «Ver renderizado» para verla como la vería él.", "A page mimicking the WordPress login, with the same field names so a bot recognises it. Press “Render” to see it as the bot would."],
        ["No se guarda lo que se envía.", "Nothing submitted is stored."]),
    m(LOGIN, "/wp-admin", ["Login falso, por /wp-admin", "Fake login, via /wp-admin"],
        ["La misma página que /wp-login.php.", "The same page as /wp-login.php."],
        ["No se guarda lo que se envía.", "Nothing submitted is stored."]),
    m(LOGIN, "/wp-admin/index.php", ["Login falso, dentro de /wp-admin", "Fake login, inside /wp-admin"],
        ["La misma página que /wp-login.php.", "The same page as /wp-login.php."],
        ["No se guarda lo que se envía.", "Nothing submitted is stored."]),
    m(LOGIN, "/admin", ["Consola interna falsa", "Fake internal console"],
        ["Un formulario de acceso a una consola que no existe.", "A login form for a console that doesn't exist."],
        ["No se guarda lo que se envía.", "Nothing submitted is stored."]),
    m(LOGIN, "/admin/login", ["Consola interna, dentro de /admin", "Internal console, inside /admin"],
        ["La misma página que /admin.", "The same page as /admin."],
        ["No se guarda lo que se envía.", "Nothing submitted is stored."]),
];

pub fn rutas(muro: Arc<Muro>, registro: Arc<Registro>) -> Router {
    let estatico = |tipo, cuerpo: &'static str| get(move || async move { ([(header::CONTENT_TYPE, tipo)], cuerpo) });
    Router::new()
        .route("/panel", get(Html(include_str!("panel.html"))))
        .route("/panel/en", get(Html(include_str!("panel.en.html"))))
        .route("/panel/panel.css", estatico("text/css; charset=utf-8", include_str!("panel.css")))
        .route("/panel/panel.js", estatico("text/javascript; charset=utf-8", include_str!("panel.js")))
        .route("/panel/datos", get(ver_datos))
        .route("/panel/cebos", get(ver_cebos))
        .route("/panel/cebo", get(ver_cebo))
        .route("/panel/config", get(ver_config))
        .route("/panel/toques", get(ver_toques))
        .route("/panel/toque", get(ver_toque))
        .route("/panel/prompts", get(ver_prompts))
        .route("/panel/prompt", get(ver_prompt))
        .layer(middleware::from_fn(solo_local))
        .with_state((muro, registro))
}

type Estado = State<(Arc<Muro>, Arc<Registro>)>;
type Consulta = Query<HashMap<String, String>>;

fn idioma(q: &HashMap<String, String>) -> usize {
    if q.get("lang").is_some_and(|l| l == "en") { EN } else { ES }
}

/// Lee el registro en otro hilo: con muchos toques tarda, y la web no tiene por qué esperar al panel.
async fn con_eventos(
    (muro, registro): (Arc<Muro>, Arc<Registro>),
    f: impl FnOnce(&Muro, &[Evento]) -> Option<Value> + Send + 'static,
) -> Response {
    match tokio::task::spawn_blocking(move || f(&muro, &registro.eventos())).await {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn ver_datos(State(s): Estado) -> Response {
    con_eventos(s, move |_, ev| Some(datos(ev, Utc::now()))).await
}

async fn ver_cebos(State(s): Estado, Query(q): Consulta) -> Response {
    con_eventos(s, move |m, ev| Some(cebos(ev, &m.trampas, &|r| m.permitida(r), &m.ajustes, idioma(&q)))).await
}

/// Es la configuración con la que ha arrancado: hasta el próximo despliegue no cambia.
async fn ver_config(State((muro, _)): Estado, Query(q): Consulta) -> Response {
    Json(muro.ajustes.vista(&muro.permitidas, idioma(&q))).into_response()
}

async fn ver_toques(State(s): Estado, Query(q): Consulta) -> Response {
    con_eventos(s, move |_, ev| Some(toques(ev, q.get("antes").and_then(|n| n.parse().ok())))).await
}

async fn ver_toque(State(s): Estado, Query(q): Consulta) -> Response {
    con_eventos(s, move |m, ev| toque(q.get("n")?.parse().ok()?, q.get("hora")?, ev, &m.trampas, idioma(&q))).await
}

async fn con_prompts(muro: Arc<Muro>, f: impl FnOnce(&Muro, &[Prompt]) -> Option<Value> + Send + 'static) -> Response {
    match tokio::task::spawn_blocking(move || f(&muro, &muro.prompts.todos())).await {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Todos de una vez: son pocos y aquí solo va el principio de cada uno.
async fn ver_prompts(State((muro, _)): Estado) -> Response {
    con_prompts(muro, |m, p| {
        Some(json!({
            "activa": m.prompts.activa(),
            "donde": m.ajustes.donde("captura.prompts"),
            "filas": p.iter().rev().map(resumen).collect::<Vec<_>>(),
        }))
    })
    .await
}

async fn ver_prompt(State((muro, _)): Estado, Query(q): Consulta) -> Response {
    con_prompts(muro, move |_, p| {
        let id = q.get("id").filter(|i| !i.is_empty())?;
        serde_json::to_value(p.iter().find(|p| p.id == *id)?).ok()
    })
    .await
}

async fn ver_cebo(State(s): Estado, Query(q): Consulta) -> Response {
    con_eventos(s, move |m, ev| cebo(q.get("id")?, ev, &m.trampas, &|r| m.permitida(r), idioma(&q))).await
}

/// Sin mirar el Host, una web cualquiera abierta en el navegador podría leer el panel (DNS rebinding).
async fn solo_local(req: Request, next: Next) -> Response {
    let host = req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or_default();
    let nombre = host.rsplit_once(':').map_or(host, |(n, _)| n);
    if !matches!(nombre, "localhost" | "127.0.0.1" | "[::1]") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut r = next.run(req).await;
    for (n, v) in [
        // Los estilos en línea son de las páginas falsas que se ven en el marco aislado.
        (header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
          connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
    ] {
        r.headers_mut().insert(n, HeaderValue::from_static(v));
    }
    r
}

/// Lo que contesta el muro, hecho por el mismo código que atiende a los bots. No registra ni avisa.
fn muestra(m: &Muestra, ev: &[Evento], t: &Trampas, permitida: &dyn Fn(&str) -> bool) -> Option<Cebado> {
    let trampa = t.busca(m.ruta);
    let (r, goteo) = t.muestra(trampa, m.metodo, m.ruta, anfitrion(ev), m.con_canario)?;
    let inactivo = match () {
        _ if permitida(m.ruta) => Some("permitida"),
        _ if trampa.is_none() => Some("apagada"),
        _ => None,
    };
    Some(Cebado { r, goteo, inactivo })
}

struct Cebado {
    r: Respuesta,
    goteo: Option<Value>,
    /// Por qué no se sirve: su familia está apagada o la ruta está permitida.
    inactivo: Option<&'static str>,
}

fn cebo(id: &str, ev: &[Evento], t: &Trampas, permitida: &dyn Fn(&str) -> bool, l: usize) -> Option<Value> {
    let m = MUESTRAS.iter().find(|m| m.id() == id)?;
    let c = muestra(m, ev, t, permitida)?;
    Some(json!({
        "estado": c.r.estado.as_u16(),
        "tipo": c.r.tipo,
        "cuerpo": BASE64_STANDARD.encode(&c.r.cuerpo),
        "goteo": c.goteo,
        "inactivo": c.inactivo,
        "que": m.que[l],
        "explica": m.explica[l],
        "nota": m.nota[l],
    }))
}

/// Todo el catálogo por familias, con los que no se sirven: así se entiende por qué no salen en los toques.
fn cebos(ev: &[Evento], t: &Trampas, permitida: &dyn Fn(&str) -> bool, a: &Ajustes, l: usize) -> Value {
    let mut activos = 0;
    let grupos: Vec<Value> = FAMILIAS
        .iter()
        .map(|(familia, nombre)| {
            let cebos: Vec<Value> = MUESTRAS
                .iter()
                .filter(|m| m.familia == *familia)
                .filter_map(|m| {
                    let c = muestra(m, ev, t, permitida)?;
                    activos += usize::from(c.inactivo.is_none());
                    Some(json!({
                        "id": m.id(), "metodo": m.metodo, "ruta": m.ruta, "que": m.que[l],
                        "estado": c.r.estado.as_u16(), "gotea": c.goteo.is_some(), "inactivo": c.inactivo,
                    }))
                })
                .collect();
            json!({ "nombre": nombre[l], "donde": a.donde(&format!("cebos.{familia}")), "cebos": cebos })
        })
        .collect();
    json!({ "grupos": grupos, "activos": activos, "total": MUESTRAS.len() })
}

fn datos(ev: &[Evento], ahora: DateTime<Utc>) -> Value {
    let hora = |e: &Evento| DateTime::parse_from_rfc3339(&e.hora).ok().map(|h| h.timestamp());
    let ahora = ahora.timestamp();
    let primera = ahora - ahora.rem_euclid(3600) - 23 * 3600;
    let mut horas = [0u32; 24];
    for h in ev.iter().filter_map(hora) {
        if let Some(n) = usize::try_from((h - primera).div_euclid(3600)).ok().and_then(|i| horas.get_mut(i)) {
            *n += 1;
        }
    }
    let usados = || ev.iter().rev().filter(|e| e.canario_usado);
    let con_ip = || ev.iter().filter(|e| !e.ip.is_empty());
    let ips = ranking(con_ip().map(|e| e.ip.as_str()));
    json!({
        "desde": ev.first().map(|e| &e.hora),
        "toques": ev.len(),
        "entregados": ev.iter().filter(|e| e.canario.is_some()).count(),
        "usos": usados().count(),
        "usos_24h": usados().filter(|e| hora(e).is_some_and(|h| h > ahora - 24 * 3600)).count(),
        "ips_distintas": ips.len(),
        "horas": horas.iter().zip(0..).map(|(n, i)| json!({ "inicio": primera + i * 3600, "toques": n })).collect::<Vec<_>>(),
        "trampas": ranking(ev.iter().map(ruta)).into_iter().take(10).collect::<Vec<_>>(),
        "ips": ips.iter().take(10).map(|(ip, n)| json!({
            "ip": ip, "toques": n, "verificada": con_ip().filter(|e| e.ip == *ip).all(|e| e.ip_verificada),
        })).collect::<Vec<_>>(),
        "usados": usados().take(50).map(fila).collect::<Vec<_>>(),
        "ultimos": toques(ev, None),
    })
}

fn fila(e: &Evento) -> Value {
    json!({
        "hora": e.hora, "ip": e.ip, "verificada": e.ip_verificada, "metodo": e.metodo, "ruta": e.ruta,
        "navegador": e.user_agent, "clave": e.clave_presentada, "usado": e.canario_usado, "estado": e.estado,
        "n": e.posicion, "prompt": e.prompt,
    })
}

const PAGINA: usize = 50;
const NAVEGABLES: usize = 10_000;

/// Una página de toques, del más nuevo al más viejo. `antes`: el `siguiente` de la página anterior; como es
/// un número de línea, los toques que van entrando no mueven las páginas.
fn toques(ev: &[Evento], antes: Option<u64>) -> Value {
    let ev = &ev[ev.len().saturating_sub(NAVEGABLES)..];
    let fin = antes.map_or(ev.len(), |n| ev.partition_point(|e| e.posicion < n));
    let inicio = fin.saturating_sub(PAGINA);
    json!({
        "filas": ev[inicio..fin].iter().rev().map(fila).collect::<Vec<_>>(),
        "siguiente": (inicio > 0).then(|| ev[inicio].posicion),
        "total": ev.len(),
    })
}

/// Lo que recibió ese bot. La hora confirma que el número sigue siendo de ese toque: al reiniciar el muro
/// se vuelve a contar.
fn toque(n: u64, hora: &str, ev: &[Evento], t: &Trampas, l: usize) -> Option<Value> {
    let e = ev.iter().find(|e| e.posicion == n && e.hora == hora)?;
    let (r, goteo) = t.repite(e)?;
    let estado = if e.estado == 0 { r.estado.as_u16() } else { e.estado };
    let sin_cuerpo = match () {
        _ if estado == 304 => Some("304"),
        _ if e.metodo == "HEAD" => Some("head"),
        _ if r.cuerpo.is_empty() => Some("vacio"),
        _ => None,
    };
    let cuerpo = if sin_cuerpo.is_some() { &[][..] } else { &r.cuerpo };
    let [que, explica, nota] = textos(e, t);
    let mut v = fila(e);
    v.as_object_mut()?.extend([
        ("estado".into(), json!(estado)),
        ("tipo".into(), json!(if estado == 304 { "" } else { r.tipo })),
        ("cuerpo".into(), json!(BASE64_STANDARD.encode(cuerpo))),
        ("sin_cuerpo".into(), json!(sin_cuerpo)),
        ("goteo".into(), json!(goteo.filter(|_| sin_cuerpo.is_none()))),
        // Con el registro en un disco, un toque puede ser de una versión anterior del muro.
        ("otra_version".into(), json!(estado != 304 && estado != r.estado.as_u16())),
        ("que".into(), json!(que[l])),
        ("explica".into(), json!(explica[l])),
        ("nota".into(), json!(nota[l])),
    ]);
    Some(v)
}

/// La explicación del ejemplo que más se le parece.
fn textos(e: &Evento, t: &Trampas) -> [Texto; 3] {
    const OTRA: Texto = ["Gateway · ruta que no existe", "Gateway · unknown route"];
    if e.clave_presentada.is_some() && !e.canario_usado {
        return [
            ["Gateway · con una clave ajena", "Gateway · with someone else's key"],
            ["El bot presentó una clave que no es nuestra, y el muro la rechaza como haría OpenAI.",
             "The bot presented a key that isn't ours, and the wall rejects it as OpenAI would."],
            ["La clave es ajena: solo guardamos sus extremos, así que en el mensaje real se veían algunos caracteres más. No salta la alerta.",
             "The key is someone else's: we only store its ends, so the real message showed a few more characters. No alert fires."],
        ];
    }
    let pedida = e.ruta.split('?').next().unwrap_or_default();
    let v1 = pedida.find("/v1/").map_or(pedida, |i| &pedida[i..]);
    let iguales = |m: &&Muestra| m.con_canario == e.canario_usado;
    let por_ruta = |r: &str, con_metodo: bool| {
        MUESTRAS.iter().filter(iguales).find(|m| m.ruta == r && (!con_metodo || m.metodo == e.metodo))
    };
    let m = por_ruta(pedida, true)
        .or_else(|| por_ruta(pedida, false))
        .or_else(|| por_ruta(v1, true))
        .or_else(|| por_ruta(v1, false));
    if m.is_none() && (pedida.contains("/v1/") || e.trampa.ends_with("llm/*")) {
        return [
            OTRA,
            ["El gateway falso no tiene esa ruta y contesta un 404 sin cuerpo, como la API de OpenAI.",
             "The fake gateway has no such route and answers a 404 with no body, like OpenAI's API."],
            ["El bot estaba probando direcciones.", "The bot was trying addresses."],
        ];
    }
    let m = m.or_else(|| {
        let i = t.busca(pedida);
        MUESTRAS.iter().find(|m| m.ruta == e.trampa || (i.is_some() && t.busca(m.ruta) == i))
    });
    m.map_or([[""; 2]; 3], |m| [m.que, m.explica, m.nota])
}

/// La trampa que ha saltado o, si es un patrón, lo que se pidió.
fn ruta(e: &Evento) -> &str {
    if e.trampa.starts_with("re:") || e.trampa.ends_with('*') {
        e.ruta.split('?').next().unwrap_or_default()
    } else {
        &e.trampa
    }
}

fn ranking<'a>(valores: impl Iterator<Item = &'a str>) -> Vec<(&'a str, usize)> {
    let mut cuenta: HashMap<&str, usize> = HashMap::new();
    for v in valores {
        *cuenta.entry(v).or_default() += 1;
    }
    let mut orden: Vec<_> = cuenta.into_iter().collect();
    orden.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    orden
}

/// El dominio que verían los bots. El Host lo escribe el visitante: mejor el de una visita que vino por el proxy.
fn anfitrion(ev: &[Evento]) -> &str {
    let con_host = || ev.iter().rev().filter(|e| !e.host.is_empty());
    con_host().find(|e| e.ip_verificada).or_else(|| con_host().next()).map_or("tu-web.example", |e| &e.host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{alerta::Alerta, canario::Secreto, catalogo::Familias, origen::{Fuente, Origen}};
    use chrono::TimeDelta;

    fn trampas(toml: &str) -> (Trampas, Arc<Registro>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("canarywall-panel-{}", uuid()));
        std::fs::create_dir_all(&dir).unwrap();
        let fichero = dir.join("eventos.jsonl");
        let cfg = toml::from_str(&format!("fichero = {:?}", fichero.to_str().unwrap())).unwrap();
        let registro = Arc::new(Registro::new(cfg));
        let familias: Familias = toml::from_str(toml).unwrap();
        let alerta = Alerta::new(Default::default(), reqwest::Client::new());
        let t = Trampas::new(
            &familias,
            vec![],
            Default::default(),
            toml::from_str("trozo_bytes = 1000000\npausa_ms = 0").unwrap(),
            Secreto::prueba(CLAVE),
            registro.clone(),
            alerta,
        )
        .unwrap()
        .con_pasarela(|_| false);
        (t, registro, fichero)
    }

    fn uuid() -> String {
        format!("{:x}", rand::random::<u128>())
    }

    fn evento(hace: TimeDelta, ip: &str, verificada: bool, trampa: &str, ruta: &str) -> Evento {
        Evento {
            hora: (Utc::now() - hace).to_rfc3339(),
            ip: ip.into(),
            ip_verificada: verificada,
            host: "web.example".into(),
            trampa: trampa.into(),
            ruta: ruta.into(),
            ..Default::default()
        }
    }

    fn cuerpo(v: &Value) -> String {
        String::from_utf8(BASE64_STANDARD.decode(v["cuerpo"].as_str().unwrap()).unwrap()).unwrap()
    }

    const CLAVE: &str = "0123456789abcdef0123456789abcdef";
    const NADIE: fn(&str) -> bool = |_| false;

    #[test]
    fn hay_una_muestra_de_cada_cebo_del_catalogo() {
        let (t, ..) = trampas("login = true\nia_nativa = true");
        let vistos: Vec<usize> = MUESTRAS.iter().filter_map(|m| t.busca(m.ruta)).collect();
        for (i, nombre) in t.nombres().enumerate() {
            assert!(vistos.contains(&i), "sin muestra: {nombre}");
        }
    }

    fn ajustes() -> Ajustes {
        Ajustes::new(&Default::default(), crate::ajustes::Procedencia::new("muro.toml", &Default::default()))
    }

    #[test]
    fn salen_todos_y_cada_uno_dice_si_se_sirve() {
        let (t, ..) = trampas("nube = false");
        let v = cebos(&[], &t, &|r| r == "/config.json", &ajustes(), ES);
        let grupos = v["grupos"].as_array().unwrap();
        let todos: Vec<&Value> = grupos.iter().flat_map(|g| g["cebos"].as_array().unwrap()).collect();
        assert_eq!((todos.len(), &v["total"]), (MUESTRAS.len(), &json!(MUESTRAS.len())));
        let inactivo = |r: &str| &todos.iter().find(|c| c["ruta"] == r).unwrap()["inactivo"];
        assert_eq!(inactivo("/.env"), &Value::Null);
        assert_eq!(inactivo("/wp-login.php"), "apagada");
        assert_eq!(inactivo("/.aws/credentials"), "apagada");
        assert_eq!(inactivo("/config.json"), "permitida");
        assert_eq!(v["activos"], todos.iter().filter(|c| c["inactivo"].is_null()).count());
        assert_eq!((&grupos[5]["nombre"], &grupos[5]["donde"]), (&json!("Formularios de acceso"), &json!("muro.toml → [cebos] login")));
        // El inactivo se puede mirar y es lo que daría encendido.
        let aws = cebo("GET /.aws/credentials", &[], &t, &NADIE, ES).unwrap();
        assert!(aws["inactivo"] == "apagada" && cuerpo(&aws).contains("aws_access_key_id"));
        let consola = cebo("GET /admin", &[], &t, &NADIE, ES).unwrap();
        assert!(!cuerpo(&consola).contains("WordPress"));
    }

    #[test]
    fn un_cebo_inactivo_no_tiene_trampa_que_pueda_dejar_un_toque() {
        let (t, ..) = trampas("");
        let v = cebos(&[], &t, &NADIE, &ajustes(), ES);
        for c in v["grupos"].as_array().unwrap().iter().flat_map(|g| g["cebos"].as_array().unwrap()) {
            assert_eq!(c["inactivo"].is_null(), t.busca(c["ruta"].as_str().unwrap()).is_some(), "{c}");
        }
    }

    #[test]
    fn cada_muestra_esta_en_su_familia() {
        for m in MUESTRAS {
            let (lista, _) = crate::catalogo::familia(m.familia).unwrap();
            let casa = |p: &str| crate::patrones::Patron::new(p).unwrap().casa(&m.ruta.to_lowercase());
            assert!(lista.iter().any(|(p, _)| casa(p)), "{}", m.ruta);
        }
    }

    #[test]
    fn enlaces_y_autor_en_las_dos_paginas() {
        for h in [include_str!("panel.html"), include_str!("panel.en.html")] {
            assert!(h.contains(concat!("href=\"", env!("CARGO_PKG_REPOSITORY"), "\"")));
            assert!(h.contains(env!("CARGO_PKG_REPOSITORY")) && h.contains("README"));
            assert!(h.contains("Saúl Rueda") && h.contains("href=\"https://saulrueda.com\""));
            assert!(!h.contains('@') && !h.contains("mailto:"));
        }
    }

    #[test]
    fn la_respuesta_es_la_del_muro_con_su_estado_y_su_goteo() {
        let (t, ..) = trampas("");
        let ev = [evento(TimeDelta::zero(), "203.0.113.1", true, "/.env", "/.env")];
        let ver = |id: &str| cebo(id, &ev, &t, &NADIE, ES).unwrap_or_else(|| panic!("{id}"));

        let env = ver("GET /.env");
        assert_eq!((&env["estado"], &env["goteo"]), (&json!(200), &Value::Null));
        let texto = cuerpo(&env);
        assert!(texto.contains("LLM_API_BASE=https://web.example/llm/v1\n"));
        let clave = texto.lines().find_map(|l| l.strip_prefix("LLM_API_KEY=")).unwrap();
        assert!(Secreto::prueba(CLAVE).es_canario(clave));

        assert_eq!(ver("GET /v1/models")["estado"], 401);
        assert_eq!(ver("GET /v1/models con canario")["estado"], 200);
        let chat = ver("POST /v1/chat/completions con canario");
        assert_eq!(chat["estado"], 429);
        assert!(cuerpo(&chat).contains("insufficient_quota"));

        let sql = ver("GET /db.sql");
        assert_eq!(sql["goteo"], json!({ "trozo": 1_000_000, "pausa_ms": 0, "max_segundos": 20 }));
        assert!(ver("GET /wp-login.php")["tipo"].as_str().unwrap().starts_with("text/html"));
    }

    #[test]
    fn mirar_no_cuenta_como_toque() {
        let (t, registro, fichero) = trampas("login = true");
        for m in MUESTRAS {
            assert!(cebo(&m.id(), &[], &t, &NADIE, ES).is_some(), "{}", m.id());
        }
        cebos(&[], &t, &NADIE, &ajustes(), ES);
        assert!(registro.eventos().is_empty());
        assert_eq!(std::fs::read_to_string(fichero).unwrap(), "");
    }

    #[test]
    fn cuentas_del_panel() {
        let mut usado = evento(TimeDelta::minutes(1), "203.0.113.1", true, "/llm/*", "/llm/v1/x?a=1");
        usado.canario_usado = true;
        let mut entregado = evento(TimeDelta::hours(30), "203.0.113.1", true, "/.env", "/.env");
        entregado.canario = Some("sk-x".into());
        let anonimo = evento(TimeDelta::days(20), "", false, "/.env", "/.env");
        let mezcla = evento(TimeDelta::minutes(2), "203.0.113.2", false, "/.env", "/.env?z=2");
        let v = datos(&[anonimo, entregado, mezcla, usado], Utc::now());
        assert_eq!(
            [&v["toques"], &v["entregados"], &v["usos"], &v["usos_24h"], &v["ips_distintas"]],
            [4, 1, 1, 1, 2].map(|n| json!(n)).each_ref()
        );
        assert_eq!(v["trampas"][0], json!(["/.env", 3]));
        // De un patrón interesa la ruta que se pidió.
        assert_eq!(v["trampas"][1], json!(["/llm/v1/x", 1]));
        assert_eq!(v["ips"][0], json!({ "ip": "203.0.113.1", "toques": 2, "verificada": true }));
        assert_eq!(v["ips"][1]["verificada"], false);
        // Lo más nuevo, primero.
        assert_eq!(v["ultimos"]["filas"][0]["ruta"], "/llm/v1/x?a=1");
        assert_eq!(v["usados"].as_array().unwrap().len(), 1);
        let horas = v["horas"].as_array().unwrap();
        assert_eq!(horas.len(), 24);
        assert_eq!(horas.iter().map(|h| h["toques"].as_u64().unwrap()).sum::<u64>(), 2);
    }

    #[test]
    fn la_base_sale_de_una_visita_verificada() {
        let ev = |host: &str, verificada| Evento { host: host.into(), ip_verificada: verificada, ..Default::default() };
        assert_eq!(anfitrion(&[]), "tu-web.example");
        assert_eq!(anfitrion(&[ev("x.example", false)]), "x.example");
        assert_eq!(anfitrion(&[ev("buena.example", true), ev("falsa.example", false)]), "buena.example");
    }

    #[test]
    fn todo_esta_en_los_dos_idiomas() {
        let (t, ..) = trampas("login = true");
        for m in MUESTRAS {
            for texto in [m.que, m.explica, m.nota] {
                assert!(!texto[ES].is_empty() && !texto[EN].is_empty() && texto[ES] != texto[EN], "{texto:?}");
            }
        }
        let en = cebos(&[], &t, &NADIE, &ajustes(), EN);
        assert_eq!(en["grupos"][0]["cebos"][0]["que"], "Decoy with fake keys");
        assert_eq!(en["grupos"][0]["nombre"], "Files with keys");
        assert_eq!(cebo("GET /.env", &[], &t, &NADIE, EN).unwrap()["que"], "Decoy with fake keys");
        // Las dos páginas tienen las mismas piezas: el código es uno.
        let ids = |h: &str| h.split("id=\"").skip(1).map(|x| x.split('"').next().unwrap().to_string()).collect::<Vec<_>>();
        assert_eq!(ids(include_str!("panel.html")), ids(include_str!("panel.en.html")));
    }

    fn numerados(n: u64) -> Vec<Evento> {
        (100..100 + n)
            .map(|posicion| Evento { posicion, ruta: format!("/{posicion}"), hora: "h".into(), ..Default::default() })
            .collect()
    }

    fn rutas_de(v: &Value) -> Vec<String> {
        v["filas"].as_array().unwrap().iter().map(|f| f["ruta"].as_str().unwrap().into()).collect()
    }

    #[test]
    fn las_paginas_no_se_mueven_aunque_entren_toques() {
        let ev = numerados(120);
        let una = toques(&ev, None);
        assert_eq!((rutas_de(&una).len(), &una["total"]), (50, &json!(120)));
        assert_eq!(rutas_de(&una)[0], "/219");
        assert_eq!(rutas_de(&una)[49], "/170");
        // Entran 30 más y la segunda página sigue donde acababa la primera.
        let dos = toques(&numerados(150), una["siguiente"].as_u64());
        assert_eq!((rutas_de(&dos)[0].as_str(), rutas_de(&dos)[49].as_str()), ("/169", "/120"));
        let tres = toques(&ev, dos["siguiente"].as_u64());
        assert_eq!((rutas_de(&tres).len(), &tres["siguiente"]), (20, &Value::Null));
        assert_eq!(toques(&[], None)["total"], 0);
    }

    #[test]
    fn se_navega_como_mucho_por_los_ultimos_10_000() {
        let ev = numerados(10_120);
        let v = toques(&ev, None);
        assert_eq!(v["total"], 10_000);
        let ultima = toques(&ev, Some(220 + 50));
        assert_eq!((rutas_de(&ultima).len(), &ultima["siguiente"]), (50, &Value::Null));
        assert_eq!(rutas_de(&toques(&ev, Some(220))).len(), 0);
    }

    /// Pide como un bot y devuelve lo que recibió.
    async fn pide(t: &Trampas, metodo: &str, ruta: &str, cab: &[(&str, &str)]) -> (u16, String, Vec<u8>) {
        let mut req = Request::builder().method(metodo).uri(ruta).header("host", "saul.example");
        for (n, v) in [("x-forwarded-proto", "https")].iter().chain(cab) {
            req = req.header(*n, *v);
        }
        let req = req.body(axum::body::Body::empty()).unwrap();
        let url = reqwest::Url::parse(&format!("http://web{ruta}")).unwrap();
        let ip = "203.0.113.5".parse().unwrap();
        let origen = Origen { ip, fuente: Fuente::Conexion, conexion: ip, verificada: true, dudosa: false, fiable: true };
        let r = t.responde(t.busca(url.path()).unwrap(), &t.visita(&url, &req), &origen, None);
        let estado = r.status().as_u16();
        let tipo = r.headers().get("content-type").map_or("", |v| v.to_str().unwrap()).to_string();
        let cuerpo = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        (estado, tipo, cuerpo.to_vec())
    }

    #[tokio::test]
    async fn cada_toque_ensena_exactamente_lo_que_recibio_ese_bot() {
        let (t, registro, _) = trampas("login = true\nia_nativa = true");
        let clave = Secreto::prueba(CLAVE).nuevo_canario();
        let bearer = format!("Bearer {clave}");
        let mut casos = Vec::new();
        for m in MUESTRAS {
            let cab = if m.con_canario { vec![("authorization", bearer.as_str())] } else { vec![] };
            casos.push((m.metodo, m.ruta, cab));
        }
        casos.push(("GET", "/x/../%2Eenv.local?a=1", vec![]));
        casos.push(("POST", "/llm/v1/chat/completions", vec![("x-api-key", &clave)]));
        casos.push(("GET", "/v1/chat/completions", vec![]));
        casos.push(("POST", "/wp-login.php", vec![]));
        for (metodo, ruta, cab) in casos {
            let (estado, tipo, cuerpo) = pide(&t, metodo, ruta, &cab).await;
            let ev = registro.eventos();
            let e = ev.last().unwrap();
            assert_eq!(e.estado, estado, "{metodo} {ruta}");
            let v = toque(e.posicion, &e.hora, &ev, &t, ES).unwrap();
            assert_eq!((&v["estado"], &v["tipo"]), (&json!(estado), &json!(tipo)), "{metodo} {ruta}");
            assert!(BASE64_STANDARD.decode(v["cuerpo"].as_str().unwrap()).unwrap() == cuerpo, "{metodo} {ruta}");
            assert_eq!(v["sin_cuerpo"], Value::Null, "{metodo} {ruta}");
            assert!(!v["que"].as_str().unwrap().is_empty() && !v["explica"].as_str().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn lo_que_no_llevo_cuerpo_se_dice() {
        let (t, registro, _) = trampas("");
        let ver = |registro: &Registro| {
            let ev = registro.eventos();
            let e = ev.last().unwrap();
            toque(e.posicion, &e.hora, &ev, &t, ES).unwrap()
        };
        pide(&t, "HEAD", "/db.sql", &[]).await;
        let v = ver(&registro);
        assert_eq!((&v["sin_cuerpo"], &v["estado"], &v["cuerpo"], &v["goteo"]), (&json!("head"), &json!(200), &json!(""), &Value::Null));
        assert_eq!(pide(&t, "GET", "/.env", &[("if-none-match", "*")]).await.0, 304);
        let v = ver(&registro);
        assert_eq!((&v["sin_cuerpo"], &v["estado"], &v["cuerpo"]), (&json!("304"), &json!(304), &json!("")));
        // Ruta de pasarela fuera de /v1/: 404 sin cuerpo (las subrutas /v1/ desconocidas ya llevan
        // cuerpo estilo OpenAI, ver catalogo::una_subruta_desconocida_da_404_estilo_openai).
        assert_eq!(pide(&t, "GET", "/llm/otra-cosa", &[]).await.0, 404);
        assert_eq!(ver(&registro)["sin_cuerpo"], "vacio");
    }

    #[tokio::test]
    async fn una_clave_ajena_no_se_inventa() {
        let (t, registro, _) = trampas("");
        pide(&t, "GET", "/v1/models", &[("authorization", "Bearer sk-DEOTRO1234567890XYZ")]).await;
        let ev = registro.eventos();
        let v = toque(ev[0].posicion, &ev[0].hora, &ev, &t, ES).unwrap();
        let texto = cuerpo(&v);
        assert!(texto.contains("Incorrect API key provided: sk-…") && texto.contains("0XYZ. You can"), "{texto}");
        assert!(v["nota"].as_str().unwrap().contains("ajena"));
    }

    #[test]
    fn un_numero_que_ya_es_de_otro_toque_no_abre_nada() {
        let (t, ..) = trampas("");
        let ev = [Evento { posicion: 7, trampa: "/.env".into(), ruta: "/.env".into(), hora: "ahora".into(), ..Default::default() }];
        assert!(toque(7, "ahora", &ev, &t, ES).is_some());
        assert!(toque(7, "antes", &ev, &t, ES).is_none());
        assert!(toque(8, "ahora", &ev, &t, ES).is_none());
    }
}
