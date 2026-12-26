//! Read-only panel: what the bots have touched and what the wall answered them.
//!
//! The data comes out as JSON and the page renders it as text: nothing a bot sends ever becomes HTML.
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
    settings::{Settings, FAMILIES},
    catalog::Reply,
    prompts::{summary, Prompt},
    log::{Event, Log},
    traps::Traps,
    Wall,
};

/// In Spanish and in English.
pub type Bilingual = [&'static str; 2];
pub const ES: usize = 0;
pub const EN: usize = 1;

struct Sample {
    family: &'static str,
    method: &'static str,
    path: &'static str,
    /// The visitor presents one of our keys.
    with_canary: bool,
    what: Bilingual,
    explains: Bilingual,
    note: Bilingual,
}

impl Sample {
    fn id(&self) -> String {
        format!("{} {}{}", self.method, self.path, if self.with_canary { " with canary" } else { "" })
    }
}

const fn m(
    family: &'static str,
    path: &'static str,
    what: Bilingual,
    explains: Bilingual,
    note: Bilingual,
) -> Sample {
    Sample { family, method: "GET", path, with_canary: false, what, explains, note }
}

const KEYS: &str = "secrets";
const COPIES: &str = "copies";
const CLOUD: &str = "cloud";
const AI: &str = "ai";
const AI_NATIVE: &str = "ai_native";
const LOGIN: &str = "login";
const CANARY: Bilingual = ["Todo es falso. La clave sk-… es un canario: si alguien la usa contra el muro, salta la alerta. Lo demás es de adorno.", "It is all fake. The sk-… key is a canary: if anyone uses it against the wall, the alert fires. The rest is for show."];
const DECOR: Bilingual = ["Todo es falso y de adorno: no lleva canario, así que usarlo no avisa. Queda registrado que lo pidieron.", "All fake and for show: there is no canary, so using it raises no alert. The request itself is logged."];

const SAMPLES: &[Sample] = &[
    m(KEYS, "/.env", ["Cebo con claves falsas", "Decoy with fake keys"],
        ["Un fichero de configuración «filtrado»: texto plano con variables y claves. Aquí va escondido el canario.", "A “leaked” config file: plain text with variables and keys. The canary is hidden among them."],
        CANARY),
    m(KEYS, "/api/.env.staging", ["El .env de otra carpeta u otro entorno", "The .env of another folder or environment"],
        ["Vale cualquier .env, esté donde esté y con cualquier apellido. El entorno que declara sigue al nombre.", "Any .env works, wherever it is and whatever its suffix. The environment it declares follows the name."],
        CANARY),
    m(KEYS, "/config.json", ["Configuración de la aplicación", "Application config"],
        ["La configuración de una aplicación, con la base de datos, el gateway de IA y el secreto de sesión.", "An application's config, with the database, the AI gateway and the session secret."],
        CANARY),
    m(KEYS, "/web.config", ["Configuración de IIS y .NET", "IIS and .NET config"],
        ["Lo que se filtra en un servidor Windows: la conexión a la base de datos y las claves de la aplicación.", "What leaks from a Windows server: the database connection and the application keys."],
        CANARY),
    m(KEYS, "/docker-compose.yml", ["Servicios de Docker", "Docker services"],
        ["Un compose con la web y su base de datos, con las contraseñas escritas dentro.", "A compose file with the site and its database, passwords written inside."],
        CANARY),
    m(KEYS, "/.git/config", ["Config de git falsa", "Fake git config"],
        ["El .git/config que se filtra cuando el directorio .git queda expuesto. Lleva un token falso en la URL del remoto.", "The .git/config that leaks when a .git directory is exposed. It carries a fake token in the remote URL."],
        DECOR),
    m(KEYS, "/.git/HEAD", ["Rama actual de git", "Current git branch"],
        ["Lo primero que pide un escáner para saber si hay un repositorio expuesto.", "The first thing a scanner asks for to find out if a repository is exposed."],
        ["No lleva claves: solo invita a seguir por /.git/config.", "No keys here: it just invites the bot on to /.git/config."]),
    m(KEYS, "/docker-compose.yaml", ["Servicios de Docker, con la otra extensión", "Docker services, with the other extension"],
        ["El mismo compose que /docker-compose.yml, para quien prueba con este nombre.", "The same compose as /docker-compose.yml, for whoever tries this name."],
        CANARY),
    m(KEYS, "/Dockerfile", ["Receta de la imagen", "Image recipe"],
        ["Un Dockerfile con la clave escrita en una variable, como no hay que hacer.", "A Dockerfile with the key written in a variable, the way it should not be done."],
        CANARY),
    m(KEYS, "/requirements.txt", ["Paquetes de Python", "Python packages"],
        ["Los paquetes que instala el Dockerfile. Dice a un escáner qué usa la aplicación.", "The packages the Dockerfile installs. It tells a scanner what the application uses."],
        ["No lleva claves: no habría dónde ponerlas.", "No keys here: there would be nowhere to put them."]),
    m(KEYS, "/railway.json", ["Despliegue en Railway", "Railway deployment"],
        ["Cómo se despliega la aplicación, con la clave metida en la orden de arranque.", "How the application is deployed, with the key inside the start command."],
        CANARY),
    m(KEYS, "/config.yaml", ["Configuración de LiteLLM", "LiteLLM config"],
        ["La configuración del gateway de IA: los modelos, la clave y la base de datos.", "The AI gateway's config: the models, the key and the database."],
        CANARY),
    m(KEYS, "/config.yml", ["Configuración de LiteLLM, con la otra extensión", "LiteLLM config, with the other extension"],
        ["La misma que /config.yaml, para quien prueba con este nombre.", "The same as /config.yaml, for whoever tries this name."],
        CANARY),
    m(KEYS, "/secrets.json", ["Secretos de la aplicación", "Application secrets"],
        ["Las mismas claves que el .env, en JSON.", "The same keys as the .env, as JSON."],
        CANARY),
    m(KEYS, "/api-keys.json", ["Lista de claves de API", "API key list"],
        ["Las claves de los servicios internos, con su fecha y para qué valen.", "The keys of the internal services, with their date and what they are for."],
        CANARY),
    m(KEYS, "/.git/refs/heads/main", ["Último commit de git", "Latest git commit"],
        ["Adonde lleva /.git/HEAD. Coincide con el final de /.git/logs/HEAD.", "Where /.git/HEAD leads. It matches the end of /.git/logs/HEAD."],
        DECOR),
    m(KEYS, "/.git/logs/HEAD", ["Historial de git", "Git history"],
        ["Un clon y dos actualizaciones. Acaba en el commit de la rama.", "A clone and two pulls. It ends in the branch's commit."],
        DECOR),
    m(COPIES, "/backup.zip", ["Copia de seguridad", "Backup"],
        ["Un zip que se abre de verdad. Debajo se ven los ficheros que trae.", "A zip that really opens. The files inside are shown below."],
        CANARY),
    m(COPIES, "/db.sql", ["Volcado de BD", "DB dump"],
        ["Un volcado de base de datos con la forma de pg_dump.", "A database dump shaped like pg_dump output."],
        CANARY),
    m(COPIES, "/dump.sql", ["Volcado de BD, con otro nombre", "DB dump, under another name"],
        ["El mismo volcado que /db.sql, para quien prueba con este nombre.", "The same dump as /db.sql, for whoever tries this name."],
        CANARY),
    m(COPIES, "/config.json.bak", ["Copia de config.json", "Copy of config.json"],
        ["En un .bak, el contenido depende del nombre. Este es el JSON de configuración.", "In a .bak, the content depends on the name. This is the config JSON."],
        CANARY),
    m(COPIES, "/web.config.bak", ["Copia de web.config", "Copy of web.config"],
        ["En un .bak, el contenido depende del nombre. Este es el XML de IIS.", "In a .bak, the content depends on the name. This is the IIS XML."],
        CANARY),
    m(COPIES, "/docker-compose.yml.bak", ["Copia de docker-compose.yml", "Copy of docker-compose.yml"],
        ["En un .bak, el contenido depende del nombre. Este es el compose.", "In a .bak, the content depends on the name. This is the compose file."],
        CANARY),
    m(COPIES, "/wp-config.php.bak", ["Copia de un fichero PHP", "Copy of a PHP file"],
        ["Cualquier .php.bak devuelve su código. Con el nombre de WordPress, lleva además lo propio de WordPress.", "Any .php.bak returns its code. With the WordPress name, it also has the WordPress parts."],
        CANARY),
    m(COPIES, "/copia.bak", ["Cualquier otro .bak", "Any other .bak"],
        ["Si el nombre no dice nada, pasa por copia de la base de datos.", "If the name says nothing, it passes for a database backup."],
        CANARY),
    m(CLOUD, "/.aws/credentials", ["Credenciales de AWS", "AWS credentials"],
        ["El fichero de credenciales de la consola de AWS.", "The credentials file of the AWS command line."],
        DECOR),
    m(CLOUD, "/.ssh/id_rsa", ["Clave privada SSH", "SSH private key"],
        ["Una clave privada que ssh-keygen lee sin quejarse, pero que no abre nada.", "A private key that ssh-keygen reads without complaint, but opens nothing."],
        DECOR),
    m(CLOUD, "/.npmrc", ["Token de npm", "npm token"],
        ["La configuración de npm, con un token de un registro interno que no existe.", "npm's config, with a token for an internal registry that doesn't exist."],
        DECOR),
    m(CLOUD, "/.kube/config", ["Acceso a Kubernetes", "Kubernetes access"],
        ["La configuración de kubectl, con un token falso para un clúster que no existe.", "kubectl's config, with a fake token for a cluster that doesn't exist."],
        DECOR),
    m(CLOUD, "/credentials.json", ["Cuenta de servicio de Google", "Google service account"],
        ["El JSON de una cuenta de servicio de Google Cloud, con su clave privada.", "The JSON of a Google Cloud service account, private key included."],
        DECOR),
    Sample {
        method: "POST",
        with_canary: true,
        ..m(AI, "/v1/chat/completions", ["Chat · con un canario", "Chat · with a canary"],
        ["Respuesta JSON, con el mismo formato de error que OpenAI. Dice que la cuota está agotada.", "A JSON response using the same error shape as OpenAI. It says the quota is exhausted."],
        ["Es lo que ve quien usa una clave falsa que se llevó de un cebo. Aquí salta la alerta.", "What anyone gets when they use a fake key taken from a decoy. The alert fires here."])
    },
    Sample {
        method: "POST",
        ..m(AI, "/v1/chat/completions", ["Chat · sin clave", "Chat · no key"],
        ["Respuesta JSON de error cuando falta la clave, como la de OpenAI.", "A JSON error when the key is missing, like OpenAI's."],
        ["Con la captura de prompts encendida, lo que escribe el bot se ve en la pestaña Prompts. Apagada, no se guarda.",
         "With prompt capture on, what the bot writes shows in the Prompts tab. When off, it is not stored."])
    },
    m(AI, "/v1/models", ["Lista de modelos · sin clave", "Model list · no key"],
        ["Respuesta JSON de error cuando falta la clave. Invita al bot a reintentar con una.", "A JSON error when the key is missing. It invites the bot to retry with one."],
        ["Sin clave, el muro pide una como haría una API de verdad, para que el bot siga intentándolo.", "With no key, the wall asks for one like a real API would, so the bot keeps trying."]),
    Sample {
        with_canary: true,
        ..m(AI, "/v1/models", ["Lista de modelos · con un canario", "Model list · with a canary"],
        ["Con una clave que parece buena, la lista de modelos funciona, como en OpenAI.", "With a key that looks good, the model list works, as in OpenAI."],
        ["Usar el canario aquí también dispara la alerta.", "Using the canary here fires the alert too."])
    },
    Sample {
        method: "POST",
        ..m(AI, "/v1/completions", ["Completar un texto · sin clave", "Text completion · no key"],
        ["La ruta antigua de OpenAI, que muchos programas todavía prueban.", "OpenAI's old route, which many programs still try."],
        ["Con el canario dice que la cuota está agotada, y salta la alerta.", "With the canary it says the quota is exhausted, and the alert fires."])
    },
    Sample {
        method: "POST",
        ..m(AI, "/v1/responses", ["Responses · sin clave", "Responses · no key"],
        ["La ruta nueva de OpenAI, la que usan los agentes.", "OpenAI's new route, the one agents use."],
        ["Con el canario dice que la cuota está agotada, y salta la alerta.", "With the canary it says the quota is exhausted, and the alert fires."])
    },
    Sample {
        method: "POST",
        ..m(AI, "/v1/embeddings", ["Embeddings · sin clave", "Embeddings · no key"],
        ["Convertir textos en vectores: lo pide quien busca una clave que gastar.", "Turning text into vectors: asked by whoever is after a key to spend."],
        ["Con el canario dice que la cuota está agotada, y salta la alerta.", "With the canary it says the quota is exhausted, and the alert fires."])
    },
    m(AI, "/llm", ["Índice del falso gateway", "Fake gateway index"],
        ["Un pequeño JSON que lista las rutas del falso gateway, para que el bot siga explorando.", "A small JSON listing the fake gateway's routes, so the bot keeps exploring."],
        ["Un índice creíble que empuja al bot hacia las rutas que piden clave.", "A believable index that pushes the bot toward the routes that ask for a key."]),
    m(AI, "/llm/v1/models", ["La dirección que dan los cebos", "The address the decoys give"],
        ["Los cebos dicen que el canario es para /llm/v1. Todo lo que cuelga de ahí contesta igual que /v1.", "The decoys say the canary is for /llm/v1. Everything under it answers just like /v1."],
        ["Si alguien llega aquí con el canario, salta la alerta.", "If someone gets here with the canary, the alert fires."]),
    m(AI, "/litellm", ["Índice, con el nombre de LiteLLM", "Index, under the LiteLLM name"],
        ["El mismo índice que /llm, para quien busca un LiteLLM expuesto.", "The same index as /llm, for whoever looks for an exposed LiteLLM."],
        ["Lleva a las mismas rutas que /llm.", "It leads to the same routes as /llm."]),
    m(AI, "/litellm/v1/models", ["Modelos, con el nombre de LiteLLM", "Models, under the LiteLLM name"],
        ["Contesta igual que /v1/models.", "Answers just like /v1/models."],
        ["Sin clave da 401; con un canario, salta la alerta.", "With no key it gives 401; with a canary, the alert fires."]),
    Sample {
        method: "POST",
        with_canary: true,
        ..m(AI_NATIVE, "/v1/messages", ["Anthropic · con un canario", "Anthropic · with a canary"],
        ["La ruta nativa de Anthropic. Con una clave que parece buena, contesta con el formato de error de Anthropic (límite de tasa).", "Anthropic's native route. With a key that looks good, it answers with Anthropic's error shape (rate limit)."],
        ["Mismo canario que el resto del gateway: usarlo aquí también dispara la alerta.", "Same canary as the rest of the gateway: using it here fires the alert too."])
    },
    m(AI_NATIVE, "/api/tags", ["Ollama · catálogo de modelos", "Ollama · model catalog"],
        ["Lo primero que pide un escáner contra un Ollama expuesto: la lista de modelos instalados, creíble.", "The first thing a scanner asks of an exposed Ollama: a believable list of installed models."],
        ["Ollama no pide clave, así que no lleva canario; la petición queda registrada.", "Ollama needs no key, so there is no canary; the request itself is logged."]),
    Sample {
        method: "POST",
        ..m(AI_NATIVE, "/api/chat", ["Ollama · conversación", "Ollama · chat"],
        ["Respuesta con el formato nativo de Ollama (message.content, done).", "A response in Ollama's native shape (message.content, done)."],
        ["Con la captura encendida, lo que escribe el bot se ve en la pestaña Prompts.", "With capture on, what the bot writes shows in the Prompts tab."])
    },
    Sample {
        method: "POST",
        ..m(AI_NATIVE, "/api/generate", ["Ollama · generación", "Ollama · generate"],
        ["La otra ruta de Ollama, con un solo prompt (response, done).", "Ollama's other route, with a single prompt (response, done)."],
        ["El parser de captura entiende el campo prompt de Ollama.", "The capture parser understands Ollama's prompt field."])
    },
    Sample {
        method: "POST",
        ..m(AI_NATIVE, "/api/show", ["Ollama · ficha de un modelo", "Ollama · model details"],
        ["La ficha de un modelo (licencia, plantilla, parámetros), como la de un Ollama real.", "A model's details (license, template, parameters), like a real Ollama's."],
        ["Sin canario: completa la ilusión de un Ollama expuesto.", "No canary: it completes the illusion of an exposed Ollama."])
    },
    m(AI_NATIVE, "/api/version", ["Ollama · versión", "Ollama · version"],
        ["El número de versión que publica Ollama. Un escáner lo usa para huellar el servidor.", "The version number Ollama publishes. A scanner uses it to fingerprint the server."],
        ["Sin canario.", "No canary."]),
    m(AI_NATIVE, "/api/ps", ["Ollama · modelos en memoria", "Ollama · models in memory"],
        ["Los modelos que Ollama tiene cargados ahora mismo.", "The models Ollama has loaded right now."],
        ["Sin canario.", "No canary."]),
    m(AI, "/.well-known/ai-plugin.json", ["Ficha de plugin de IA", "AI plugin manifest"],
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

pub fn paths(wall: Arc<Wall>, log: Arc<Log>) -> Router {
    let static_route = |kind, body: &'static str| get(move || async move { ([(header::CONTENT_TYPE, kind)], body) });
    Router::new()
        .route("/panel", get(Html(include_str!("panel.html"))))
        .route("/panel/en", get(Html(include_str!("panel.en.html"))))
        .route("/panel/panel.css", static_route("text/css; charset=utf-8", include_str!("panel.css")))
        .route("/panel/panel.js", static_route("text/javascript; charset=utf-8", include_str!("panel.js")))
        .route("/panel/data", get(view_data))
        .route("/panel/decoys", get(view_decoys))
        .route("/panel/decoy", get(view_decoy))
        .route("/panel/config", get(view_config))
        .route("/panel/hits", get(view_hits))
        .route("/panel/hit", get(view_hit))
        .route("/panel/prompts", get(view_prompts))
        .route("/panel/prompt", get(view_prompt))
        .layer(middleware::from_fn(only_local))
        .with_state((wall, log))
}

type Status = State<(Arc<Wall>, Arc<Log>)>;
type Params = Query<HashMap<String, String>>;

fn lang_of(q: &HashMap<String, String>) -> usize {
    if q.get("lang").is_some_and(|l| l == "en") { EN } else { ES }
}

/// Reads the log on another thread: with many hits it is slow, and the site need not wait for the panel.
async fn with_events(
    (wall, log): (Arc<Wall>, Arc<Log>),
    f: impl FnOnce(&Wall, &[Event]) -> Option<Value> + Send + 'static,
) -> Response {
    match tokio::task::spawn_blocking(move || f(&wall, &log.events())).await {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn view_data(State(s): Status) -> Response {
    with_events(s, move |_, ev| Some(data(ev, Utc::now()))).await
}

async fn view_decoys(State(s): Status, Query(q): Params) -> Response {
    with_events(s, move |m, ev| Some(decoys(ev, &m.traps, &|r| m.allowed(r), &m.settings, lang_of(&q)))).await
}

/// It is the configuration it started with: it does not change until the next deploy.
async fn view_config(State((wall, _)): Status, Query(q): Params) -> Response {
    Json(wall.settings.view(&wall.allowed, lang_of(&q))).into_response()
}

async fn view_hits(State(s): Status, Query(q): Params) -> Response {
    with_events(s, move |_, ev| Some(hits(ev, q.get("before").and_then(|n| n.parse().ok())))).await
}

async fn view_hit(State(s): Status, Query(q): Params) -> Response {
    with_events(s, move |m, ev| hit(q.get("n")?.parse().ok()?, q.get("time")?, ev, &m.traps, lang_of(&q))).await
}

async fn with_prompts(wall: Arc<Wall>, f: impl FnOnce(&Wall, &[Prompt]) -> Option<Value> + Send + 'static) -> Response {
    match tokio::task::spawn_blocking(move || f(&wall, &wall.prompts.all())).await {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// All at once: there are few and only the start of each goes here.
async fn view_prompts(State((wall, _)): Status) -> Response {
    with_prompts(wall, |m, p| {
        Some(json!({
            "active": m.prompts.active(),
            "where": m.settings.whence("capture.prompts"),
            "rows": p.iter().rev().map(summary).collect::<Vec<_>>(),
        }))
    })
    .await
}

async fn view_prompt(State((wall, _)): Status, Query(q): Params) -> Response {
    with_prompts(wall, move |_, p| {
        let id = q.get("id").filter(|i| !i.is_empty())?;
        serde_json::to_value(p.iter().find(|p| p.id == *id)?).ok()
    })
    .await
}

async fn view_decoy(State(s): Status, Query(q): Params) -> Response {
    with_events(s, move |m, ev| decoy(q.get("id")?, ev, &m.traps, &|r| m.allowed(r), lang_of(&q))).await
}

/// Without checking the Host, any site open in the browser could read the panel (DNS rebinding).
async fn only_local(req: Request, next: Next) -> Response {
    let host = req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or_default();
    let name = host.rsplit_once(':').map_or(host, |(n, _)| n);
    if !matches!(name, "localhost" | "127.0.0.1" | "[::1]") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut r = next.run(req).await;
    for (n, v) in [
        // The inline styles belong to the fake pages shown in the isolated frame.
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

/// What the wall answers, built by the same code that serves the bots. It neither logs nor alerts.
fn preview(m: &Sample, ev: &[Event], t: &Traps, allowed: &dyn Fn(&str) -> bool) -> Option<Baited> {
    let trap = t.find(m.path);
    let (r, drip) = t.preview(trap, m.method, m.path, host(ev), m.with_canary)?;
    let inactive = match () {
        _ if allowed(m.path) => Some("allowed"),
        _ if trap.is_none() => Some("off"),
        _ => None,
    };
    Some(Baited { r, drip, inactive })
}

struct Baited {
    r: Reply,
    drip: Option<Value>,
    /// Why it is not served: its family is off or the path is allowed.
    inactive: Option<&'static str>,
}

fn decoy(id: &str, ev: &[Event], t: &Traps, allowed: &dyn Fn(&str) -> bool, l: usize) -> Option<Value> {
    let m = SAMPLES.iter().find(|m| m.id() == id)?;
    let c = preview(m, ev, t, allowed)?;
    Some(json!({
        "status": c.r.status.as_u16(),
        "kind": c.r.kind,
        "body": BASE64_STANDARD.encode(&c.r.body),
        "drip": c.drip,
        "inactive": c.inactive,
        "what": m.what[l],
        "explains": m.explains[l],
        "note": m.note[l],
    }))
}

/// The whole catalog by family, including the ones not served: so it is clear why they do not show up in the hits.
fn decoys(ev: &[Event], t: &Traps, allowed: &dyn Fn(&str) -> bool, a: &Settings, l: usize) -> Value {
    let mut active = 0;
    let groups: Vec<Value> = FAMILIES
        .iter()
        .map(|(family, name)| {
            let decoys: Vec<Value> = SAMPLES
                .iter()
                .filter(|m| m.family == *family)
                .filter_map(|m| {
                    let c = preview(m, ev, t, allowed)?;
                    active += usize::from(c.inactive.is_none());
                    Some(json!({
                        "id": m.id(), "method": m.method, "path": m.path, "what": m.what[l],
                        "status": c.r.status.as_u16(), "drips": c.drip.is_some(), "inactive": c.inactive,
                    }))
                })
                .collect();
            json!({ "name": name[l], "where": a.whence(&format!("decoys.{family}")), "decoys": decoys })
        })
        .collect();
    json!({ "groups": groups, "active": active, "total": SAMPLES.len() })
}

fn data(ev: &[Event], now: DateTime<Utc>) -> Value {
    let time = |e: &Event| DateTime::parse_from_rfc3339(&e.time).ok().map(|h| h.timestamp());
    let now = now.timestamp();
    let first = now - now.rem_euclid(3600) - 23 * 3600;
    let mut horas = [0u32; 24];
    for h in ev.iter().filter_map(time) {
        if let Some(n) = usize::try_from((h - first).div_euclid(3600)).ok().and_then(|i| horas.get_mut(i)) {
            *n += 1;
        }
    }
    let recent_used = || ev.iter().rev().filter(|e| e.canary_used);
    let with_ip = || ev.iter().filter(|e| !e.ip.is_empty());
    let ips = ranking(with_ip().map(|e| e.ip.as_str()));
    json!({
        "since": ev.first().map(|e| &e.time),
        "hits": ev.len(),
        "delivered": ev.iter().filter(|e| e.canary.is_some()).count(),
        "uses": recent_used().count(),
        "uses_24h": recent_used().filter(|e| time(e).is_some_and(|h| h > now - 24 * 3600)).count(),
        "distinct_ips": ips.len(),
        "hours": horas.iter().zip(0..).map(|(n, i)| json!({ "start": first + i * 3600, "hits": n })).collect::<Vec<_>>(),
        "traps": ranking(ev.iter().map(path)).into_iter().take(10).collect::<Vec<_>>(),
        "ips": ips.iter().take(10).map(|(ip, n)| json!({
            "ip": ip, "hits": n, "verified": with_ip().filter(|e| e.ip == *ip).all(|e| e.ip_verified),
        })).collect::<Vec<_>>(),
        "used": recent_used().take(50).map(row).collect::<Vec<_>>(),
        "latest": hits(ev, None),
    })
}

fn row(e: &Event) -> Value {
    json!({
        "time": e.time, "ip": e.ip, "verified": e.ip_verified, "method": e.method, "path": e.path,
        "browser": e.user_agent, "key": e.presented_key, "used": e.canary_used, "status": e.status,
        "n": e.position, "prompt": e.prompt,
    })
}

const PAGE: usize = 50;
const BROWSABLE: usize = 10_000;

/// A page of hits, newest to oldest. `before`: the `next` of the previous page; since it is
/// a line number, incoming hits do not move the pages.
fn hits(ev: &[Event], before: Option<u64>) -> Value {
    let ev = &ev[ev.len().saturating_sub(BROWSABLE)..];
    let end = before.map_or(ev.len(), |n| ev.partition_point(|e| e.position < n));
    let start = end.saturating_sub(PAGE);
    json!({
        "rows": ev[start..end].iter().rev().map(row).collect::<Vec<_>>(),
        "next": (start > 0).then(|| ev[start].position),
        "total": ev.len(),
    })
}

/// What that bot received. The time confirms the number still belongs to that hit: on restarting the wall
/// it is counted again.
fn hit(n: u64, time: &str, ev: &[Event], t: &Traps, l: usize) -> Option<Value> {
    let e = ev.iter().find(|e| e.position == n && e.time == time)?;
    let (r, drip) = t.replay(e)?;
    let status = if e.status == 0 { r.status.as_u16() } else { e.status };
    let no_body = match () {
        _ if status == 304 => Some("304"),
        _ if e.method == "HEAD" => Some("head"),
        _ if r.body.is_empty() => Some("empty"),
        _ => None,
    };
    let body = if no_body.is_some() { &[][..] } else { &r.body };
    let [what, explains, note] = texts(e, t);
    let mut v = row(e);
    v.as_object_mut()?.extend([
        ("status".into(), json!(status)),
        ("kind".into(), json!(if status == 304 { "" } else { r.kind })),
        ("body".into(), json!(BASE64_STANDARD.encode(body))),
        ("no_body".into(), json!(no_body)),
        ("drip".into(), json!(drip.filter(|_| no_body.is_none()))),
        // With the log on disk, a hit may be from an earlier version of the wall.
        ("other_version".into(), json!(status != 304 && status != r.status.as_u16())),
        ("what".into(), json!(what[l])),
        ("explains".into(), json!(explains[l])),
        ("note".into(), json!(note[l])),
    ]);
    Some(v)
}

/// The explanation of the closest matching example.
fn texts(e: &Event, t: &Traps) -> [Bilingual; 3] {
    const OTHER: Bilingual = ["Gateway · ruta que no existe", "Gateway · unknown route"];
    if e.presented_key.is_some() && !e.canary_used {
        return [
            ["Gateway · con una clave ajena", "Gateway · with someone else's key"],
            ["El bot presentó una clave que no es nuestra, y el muro la rechaza como haría OpenAI.",
             "The bot presented a key that isn't ours, and the wall rejects it as OpenAI would."],
            ["La clave es ajena: solo guardamos sus extremos, así que en el mensaje real se veían algunos caracteres más. No salta la alerta.",
             "The key is someone else's: we only store its ends, so the real message showed a few more characters. No alert fires."],
        ];
    }
    let requested = e.path.split('?').next().unwrap_or_default();
    let v1 = requested.find("/v1/").map_or(requested, |i| &requested[i..]);
    let const_eq = |m: &&Sample| m.with_canary == e.canary_used;
    let by_route = |r: &str, with_method: bool| {
        SAMPLES.iter().filter(const_eq).find(|m| m.path == r && (!with_method || m.method == e.method))
    };
    let m = by_route(requested, true)
        .or_else(|| by_route(requested, false))
        .or_else(|| by_route(v1, true))
        .or_else(|| by_route(v1, false));
    if m.is_none() && (requested.contains("/v1/") || e.trap.ends_with("llm/*")) {
        return [
            OTHER,
            ["El gateway falso no tiene esa ruta y contesta un 404 sin cuerpo, como la API de OpenAI.",
             "The fake gateway has no such route and answers a 404 with no body, like OpenAI's API."],
            ["El bot estaba probando direcciones.", "The bot was trying addresses."],
        ];
    }
    let m = m.or_else(|| {
        let i = t.find(requested);
        SAMPLES.iter().find(|m| m.path == e.trap || (i.is_some() && t.find(m.path) == i))
    });
    m.map_or([[""; 2]; 3], |m| [m.what, m.explains, m.note])
}

/// The trap that fired or, if it is a pattern, what was requested.
fn path(e: &Event) -> &str {
    if e.trap.starts_with("re:") || e.trap.ends_with('*') {
        e.path.split('?').next().unwrap_or_default()
    } else {
        &e.trap
    }
}

fn ranking<'a>(values: impl Iterator<Item = &'a str>) -> Vec<(&'a str, usize)> {
    let mut count: HashMap<&str, usize> = HashMap::new();
    for v in values {
        *count.entry(v).or_default() += 1;
    }
    let mut order: Vec<_> = count.into_iter().collect();
    order.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    order
}

/// The domain the bots would see. The Host is written by the visitor: better the one from a visit that came via the proxy.
fn host(ev: &[Event]) -> &str {
    let with_host = || ev.iter().rev().filter(|e| !e.host.is_empty());
    with_host().find(|e| e.ip_verified).or_else(|| with_host().next()).map_or("tu-web.example", |e| &e.host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{alert::Alert, canary::Secret, catalog::Families, origin::{Source, Origin}};
    use chrono::TimeDelta;

    fn traps(toml: &str) -> (Traps, Arc<Log>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("canarywall-panel-{}", uuid()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("events.jsonl");
        let cfg = toml::from_str(&format!("file = {:?}", file.to_str().unwrap())).unwrap();
        let log = Arc::new(Log::new(cfg));
        let families: Families = toml::from_str(toml).unwrap();
        let alert = Alert::new(Default::default(), reqwest::Client::new());
        let t = Traps::new(
            &families,
            vec![],
            Default::default(),
            toml::from_str("chunk_bytes = 1000000\npause_ms = 0").unwrap(),
            Secret::test_key(KEY),
            log.clone(),
            alert,
        )
        .unwrap()
        .with_gateway(|_| false);
        (t, log, file)
    }

    fn uuid() -> String {
        format!("{:x}", rand::random::<u128>())
    }

    fn event(ago: TimeDelta, ip: &str, verified: bool, trap: &str, path: &str) -> Event {
        Event {
            time: (Utc::now() - ago).to_rfc3339(),
            ip: ip.into(),
            ip_verified: verified,
            host: "web.example".into(),
            trap: trap.into(),
            path: path.into(),
            ..Default::default()
        }
    }

    fn body(v: &Value) -> String {
        String::from_utf8(BASE64_STANDARD.decode(v["body"].as_str().unwrap()).unwrap()).unwrap()
    }

    const KEY: &str = "0123456789abcdef0123456789abcdef";
    const NOBODY: fn(&str) -> bool = |_| false;

    #[test]
    fn there_is_a_sample_of_every_catalog_decoy() {
        let (t, ..) = traps("login = true\nai_native = true");
        let seen_count: Vec<usize> = SAMPLES.iter().filter_map(|m| t.find(m.path)).collect();
        for (i, name) in t.names().enumerate() {
            assert!(seen_count.contains(&i), "sin muestra: {name}");
        }
    }

    fn settings() -> Settings {
        Settings::new(&Default::default(), crate::settings::Provenance::new("muro.toml", &Default::default()))
    }

    #[test]
    fn all_show_and_each_says_whether_it_is_served() {
        let (t, ..) = traps("cloud = false");
        let v = decoys(&[], &t, &|r| r == "/config.json", &settings(), ES);
        let groups = v["groups"].as_array().unwrap();
        let all: Vec<&Value> = groups.iter().flat_map(|g| g["decoys"].as_array().unwrap()).collect();
        assert_eq!((all.len(), &v["total"]), (SAMPLES.len(), &json!(SAMPLES.len())));
        let inactive = |r: &str| &all.iter().find(|c| c["path"] == r).unwrap()["inactive"];
        assert_eq!(inactive("/.env"), &Value::Null);
        assert_eq!(inactive("/wp-login.php"), "off");
        assert_eq!(inactive("/.aws/credentials"), "off");
        assert_eq!(inactive("/config.json"), "allowed");
        assert_eq!(v["active"], all.iter().filter(|c| c["inactive"].is_null()).count());
        assert_eq!((&groups[5]["name"], &groups[5]["where"]), (&json!("Formularios de acceso"), &json!("muro.toml → [decoys] login")));
        // The inactive one can be inspected and is what it would give when on.
        let aws = decoy("GET /.aws/credentials", &[], &t, &NOBODY, ES).unwrap();
        assert!(aws["inactive"] == "off" && body(&aws).contains("aws_access_key_id"));
        let console = decoy("GET /admin", &[], &t, &NOBODY, ES).unwrap();
        assert!(!body(&console).contains("WordPress"));
    }

    #[test]
    fn an_inactive_decoy_has_no_trap_that_can_leave_a_hit() {
        let (t, ..) = traps("");
        let v = decoys(&[], &t, &NOBODY, &settings(), ES);
        for c in v["groups"].as_array().unwrap().iter().flat_map(|g| g["decoys"].as_array().unwrap()) {
            assert_eq!(c["inactive"].is_null(), t.find(c["path"].as_str().unwrap()).is_some(), "{c}");
        }
    }

    #[test]
    fn each_sample_is_in_its_family() {
        for m in SAMPLES {
            let (list, _) = canarywall_decoys::catalog::family(m.family).unwrap();
            let matches = |p: &str| canarywall_decoys::patterns::Pattern::new(p).unwrap().matches(&m.path.to_lowercase());
            assert!(list.iter().any(|(p, _)| matches(p)), "{}", m.path);
        }
    }

    #[test]
    fn links_and_author_on_both_pages() {
        for h in [include_str!("panel.html"), include_str!("panel.en.html")] {
            assert!(h.contains(concat!("href=\"", env!("CARGO_PKG_REPOSITORY"), "\"")));
            assert!(h.contains(env!("CARGO_PKG_REPOSITORY")) && h.contains("README"));
            assert!(h.contains("Saúl Rueda") && h.contains("href=\"https://saulrueda.com\""));
            assert!(!h.contains('@') && !h.contains("mailto:"));
        }
    }

    #[test]
    fn the_response_is_the_walls_with_its_status_and_drip() {
        let (t, ..) = traps("");
        let ev = [event(TimeDelta::zero(), "203.0.113.1", true, "/.env", "/.env")];
        let ver = |id: &str| decoy(id, &ev, &t, &NOBODY, ES).unwrap_or_else(|| panic!("{id}"));

        let env = ver("GET /.env");
        assert_eq!((&env["status"], &env["drip"]), (&json!(200), &Value::Null));
        let text = body(&env);
        assert!(text.contains("LLM_API_BASE=https://web.example/llm/v1\n"));
        let key = text.lines().find_map(|l| l.strip_prefix("LLM_API_KEY=")).unwrap();
        assert!(Secret::test_key(KEY).is_canary(key));

        assert_eq!(ver("GET /v1/models")["status"], 401);
        assert_eq!(ver("GET /v1/models with canary")["status"], 200);
        let chat = ver("POST /v1/chat/completions with canary");
        assert_eq!(chat["status"], 429);
        assert!(body(&chat).contains("insufficient_quota"));

        let sql = ver("GET /db.sql");
        assert_eq!(sql["drip"], json!({ "chunk": 1_000_000, "pause_ms": 0, "max_seconds": 20 }));
        assert!(ver("GET /wp-login.php")["kind"].as_str().unwrap().starts_with("text/html"));
    }

    #[test]
    fn looking_does_not_count_as_a_hit() {
        let (t, log, file) = traps("login = true");
        for m in SAMPLES {
            assert!(decoy(&m.id(), &[], &t, &NOBODY, ES).is_some(), "{}", m.id());
        }
        decoys(&[], &t, &NOBODY, &settings(), ES);
        assert!(log.events().is_empty());
        assert_eq!(std::fs::read_to_string(file).unwrap(), "");
    }

    #[test]
    fn panel_counts() {
        let mut used = event(TimeDelta::minutes(1), "203.0.113.1", true, "/llm/*", "/llm/v1/x?a=1");
        used.canary_used = true;
        let mut delivered = event(TimeDelta::hours(30), "203.0.113.1", true, "/.env", "/.env");
        delivered.canary = Some("sk-x".into());
        let anon = event(TimeDelta::days(20), "", false, "/.env", "/.env");
        let mixed = event(TimeDelta::minutes(2), "203.0.113.2", false, "/.env", "/.env?z=2");
        let v = data(&[anon, delivered, mixed, used], Utc::now());
        assert_eq!(
            [&v["hits"], &v["delivered"], &v["uses"], &v["uses_24h"], &v["distinct_ips"]],
            [4, 1, 1, 1, 2].map(|n| json!(n)).each_ref()
        );
        assert_eq!(v["traps"][0], json!(["/.env", 3]));
        // For a pattern, what matters is the path that was requested.
        assert_eq!(v["traps"][1], json!(["/llm/v1/x", 1]));
        assert_eq!(v["ips"][0], json!({ "ip": "203.0.113.1", "hits": 2, "verified": true }));
        assert_eq!(v["ips"][1]["verified"], false);
        // Newest first.
        assert_eq!(v["latest"]["rows"][0]["path"], "/llm/v1/x?a=1");
        assert_eq!(v["used"].as_array().unwrap().len(), 1);
        let horas = v["hours"].as_array().unwrap();
        assert_eq!(horas.len(), 24);
        assert_eq!(horas.iter().map(|h| h["hits"].as_u64().unwrap()).sum::<u64>(), 2);
    }

    #[test]
    fn the_base_comes_from_a_verified_visit() {
        let ev = |host: &str, verified| Event { host: host.into(), ip_verified: verified, ..Default::default() };
        assert_eq!(host(&[]), "tu-web.example");
        assert_eq!(host(&[ev("x.example", false)]), "x.example");
        assert_eq!(host(&[ev("buena.example", true), ev("falsa.example", false)]), "buena.example");
    }

    #[test]
    fn everything_is_in_both_languages() {
        let (t, ..) = traps("login = true");
        for m in SAMPLES {
            for text in [m.what, m.explains, m.note] {
                assert!(!text[ES].is_empty() && !text[EN].is_empty() && text[ES] != text[EN], "{text:?}");
            }
        }
        let en = decoys(&[], &t, &NOBODY, &settings(), EN);
        assert_eq!(en["groups"][0]["decoys"][0]["what"], "Decoy with fake keys");
        assert_eq!(en["groups"][0]["name"], "Files with keys");
        assert_eq!(decoy("GET /.env", &[], &t, &NOBODY, EN).unwrap()["what"], "Decoy with fake keys");
        // Both pages have the same pieces: the code is one.
        let ids = |h: &str| h.split("id=\"").skip(1).map(|x| x.split('"').next().unwrap().to_string()).collect::<Vec<_>>();
        assert_eq!(ids(include_str!("panel.html")), ids(include_str!("panel.en.html")));
    }

    fn numbered(n: u64) -> Vec<Event> {
        (100..100 + n)
            .map(|position| Event { position, path: format!("/{position}"), time: "h".into(), ..Default::default() })
            .collect()
    }

    fn paths_of(v: &Value) -> Vec<String> {
        v["rows"].as_array().unwrap().iter().map(|f| f["path"].as_str().unwrap().into()).collect()
    }

    #[test]
    fn the_pages_do_not_move_even_as_hits_come_in() {
        let ev = numbered(120);
        let one = hits(&ev, None);
        assert_eq!((paths_of(&one).len(), &one["total"]), (50, &json!(120)));
        assert_eq!(paths_of(&one)[0], "/219");
        assert_eq!(paths_of(&one)[49], "/170");
        // 30 more come in and the second page still picks up where the first ended.
        let two = hits(&numbered(150), one["next"].as_u64());
        assert_eq!((paths_of(&two)[0].as_str(), paths_of(&two)[49].as_str()), ("/169", "/120"));
        let three = hits(&ev, two["next"].as_u64());
        assert_eq!((paths_of(&three).len(), &three["next"]), (20, &Value::Null));
        assert_eq!(hits(&[], None)["total"], 0);
    }

    #[test]
    fn you_browse_at_most_the_last_10_000() {
        let ev = numbered(10_120);
        let v = hits(&ev, None);
        assert_eq!(v["total"], 10_000);
        let latest = hits(&ev, Some(220 + 50));
        assert_eq!((paths_of(&latest).len(), &latest["next"]), (50, &Value::Null));
        assert_eq!(paths_of(&hits(&ev, Some(220))).len(), 0);
    }

    /// Requests like a bot and returns what it received.
    async fn request(t: &Traps, method: &str, path: &str, headers: &[(&str, &str)]) -> (u16, String, Vec<u8>) {
        let mut req = Request::builder().method(method).uri(path).header("host", "saul.example");
        for (n, v) in [("x-forwarded-proto", "https")].iter().chain(headers) {
            req = req.header(*n, *v);
        }
        let req = req.body(axum::body::Body::empty()).unwrap();
        let url = reqwest::Url::parse(&format!("http://web{path}")).unwrap();
        let ip = "203.0.113.5".parse().unwrap();
        let origin = Origin { ip, source: Source::Connection, connection: ip, verified: true, dubious: false, reliable: true };
        let r = t.respond(t.find(url.path()).unwrap(), &t.visit(&url, &req), &origin, None);
        let status = r.status().as_u16();
        let kind = r.headers().get("content-type").map_or("", |v| v.to_str().unwrap()).to_string();
        let body = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        (status, kind, body.to_vec())
    }

    #[tokio::test]
    async fn each_hit_shows_exactly_what_that_bot_received() {
        let (t, log, _) = traps("login = true\nai_native = true");
        let key = Secret::test_key(KEY).new_canary();
        let bearer = format!("Bearer {key}");
        let mut cases = Vec::new();
        for m in SAMPLES {
            let headers = if m.with_canary { vec![("authorization", bearer.as_str())] } else { vec![] };
            cases.push((m.method, m.path, headers));
        }
        cases.push(("GET", "/x/../%2Eenv.local?a=1", vec![]));
        cases.push(("POST", "/llm/v1/chat/completions", vec![("x-api-key", &key)]));
        cases.push(("GET", "/v1/chat/completions", vec![]));
        cases.push(("POST", "/wp-login.php", vec![]));
        for (method, path, headers) in cases {
            let (status, kind, body) = request(&t, method, path, &headers).await;
            let ev = log.events();
            let e = ev.last().unwrap();
            assert_eq!(e.status, status, "{method} {path}");
            let v = hit(e.position, &e.time, &ev, &t, ES).unwrap();
            assert_eq!((&v["status"], &v["kind"]), (&json!(status), &json!(kind)), "{method} {path}");
            assert!(BASE64_STANDARD.decode(v["body"].as_str().unwrap()).unwrap() == body, "{method} {path}");
            assert_eq!(v["no_body"], Value::Null, "{method} {path}");
            assert!(!v["what"].as_str().unwrap().is_empty() && !v["explains"].as_str().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn what_carried_no_body_is_noted() {
        let (t, log, _) = traps("");
        let ver = |log: &Log| {
            let ev = log.events();
            let e = ev.last().unwrap();
            hit(e.position, &e.time, &ev, &t, ES).unwrap()
        };
        request(&t, "HEAD", "/db.sql", &[]).await;
        let v = ver(&log);
        assert_eq!((&v["no_body"], &v["status"], &v["body"], &v["drip"]), (&json!("head"), &json!(200), &json!(""), &Value::Null));
        assert_eq!(request(&t, "GET", "/.env", &[("if-none-match", "*")]).await.0, 304);
        let v = ver(&log);
        assert_eq!((&v["no_body"], &v["status"], &v["body"]), (&json!("304"), &json!(304), &json!("")));
        // Gateway path outside /v1/: 404 with no body (unknown /v1/ subpaths already carry
        // an OpenAI-style body, see catalog::an_unknown_subpath_gives_a_404_openai_style_with_headers).
        assert_eq!(request(&t, "GET", "/llm/otra-cosa", &[]).await.0, 404);
        assert_eq!(ver(&log)["no_body"], "empty");
    }

    #[tokio::test]
    async fn a_foreign_key_is_not_invented() {
        let (t, log, _) = traps("");
        request(&t, "GET", "/v1/models", &[("authorization", "Bearer sk-DEOTRO1234567890XYZ")]).await;
        let ev = log.events();
        let v = hit(ev[0].position, &ev[0].time, &ev, &t, ES).unwrap();
        let text = body(&v);
        assert!(text.contains("Incorrect API key provided: sk-…") && text.contains("0XYZ. You can"), "{text}");
        assert!(v["note"].as_str().unwrap().contains("ajena"));
    }

    #[test]
    fn a_number_that_already_belongs_to_another_hit_opens_nothing() {
        let (t, ..) = traps("");
        let ev = [Event { position: 7, trap: "/.env".into(), path: "/.env".into(), time: "ahora".into(), ..Default::default() }];
        assert!(hit(7, "ahora", &ev, &t, ES).is_some());
        assert!(hit(7, "before", &ev, &t, ES).is_none());
        assert!(hit(8, "ahora", &ev, &t, ES).is_none());
    }
}
