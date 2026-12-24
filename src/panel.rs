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
    catalogo::Respuesta,
    registro::{Evento, Registro},
    trampas::Trampas,
    Muro,
};

/// En español y en inglés.
type Texto = [&'static str; 2];
const ES: usize = 0;
const EN: usize = 1;

struct Muestra {
    grupo: Texto,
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
    grupo: Texto,
    ruta: &'static str,
    que: Texto,
    explica: Texto,
    nota: Texto,
) -> Muestra {
    Muestra { grupo, metodo: "GET", ruta, con_canario: false, que, explica, nota }
}

const CLAVES: Texto = ["Ficheros con claves", "Files with keys"];
const COPIAS: Texto = ["Copias y volcados", "Backups and dumps"];
const NUBE: Texto = ["Nube y servidores", "Cloud and servers"];
const IA: Texto = ["Falso gateway de IA", "Fake AI gateway"];
const LOGIN: Texto = ["Formularios de acceso", "Login forms"];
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
        ["El muro no guarda lo que el bot escribe en el chat.", "The wall doesn't store what the bot writes in the chat."])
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
    m(IA, "/.well-known/ai-plugin.json", ["Ficha de plugin de IA", "AI plugin manifest"],
        ["La ficha con la que un asistente descubre una API. Apunta al falso gateway.", "The manifest an assistant uses to discover an API. It points to the fake gateway."],
        ["No lleva claves: solo dirige a los agentes hacia el gateway.", "No keys here: it just steers agents to the gateway."]),
    m(LOGIN, WP, ["Login falso de WordPress", "Fake WordPress login"],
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

/// Se enseña aunque esté apagado, dicho bien claro.
const WP: &str = "/wp-login.php";

pub fn rutas(muro: Arc<Muro>, registro: Arc<Registro>) -> Router {
    let estatico = |tipo, cuerpo: &'static str| get(move || async move { ([(header::CONTENT_TYPE, tipo)], cuerpo) });
    Router::new()
        .route("/panel", get(Html(include_str!("panel.html"))))
        .route("/panel/en", get(Html(include_str!("panel.en.html"))))
        .route("/panel/panel.css", estatico("text/css; charset=utf-8", include_str!("panel.css")))
        .route("/panel/panel.js", estatico("text/javascript; charset=utf-8", include_str!("panel.js")))
        .route("/panel/datos", get(ver_datos))
        .route("/panel/cebo", get(ver_cebo))
        .layer(middleware::from_fn(solo_local))
        .with_state((muro, registro))
}

type Estado = State<(Arc<Muro>, Arc<Registro>)>;
type Consulta = Query<HashMap<String, String>>;

fn idioma(q: &HashMap<String, String>) -> usize {
    if q.get("lang").is_some_and(|l| l == "en") { EN } else { ES }
}

async fn ver_datos(State((muro, registro)): Estado, Query(q): Consulta) -> Json<Value> {
    Json(datos(&registro.eventos(), &muro.trampas, &|r| muro.permitida(r), Utc::now(), idioma(&q)))
}

async fn ver_cebo(State((muro, registro)): Estado, Query(q): Consulta) -> Response {
    let id = q.get("id").map_or("", String::as_str);
    match cebo(id, &registro.eventos(), &muro.trampas, &|r| muro.permitida(r), idioma(&q)) {
        Some(v) => Json(v).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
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
    let activa = t.busca(m.ruta).filter(|_| !permitida(m.ruta));
    if activa.is_none() && m.ruta != WP {
        return None;
    }
    let (r, goteo) = t.muestra(activa, m.metodo, m.ruta, anfitrion(ev), m.con_canario);
    Some(Cebado { r, goteo, apagado: activa.is_none() })
}

struct Cebado {
    r: Respuesta,
    goteo: Option<Value>,
    apagado: bool,
}

fn cebo(id: &str, ev: &[Evento], t: &Trampas, permitida: &dyn Fn(&str) -> bool, l: usize) -> Option<Value> {
    let m = MUESTRAS.iter().find(|m| m.id() == id)?;
    let c = muestra(m, ev, t, permitida)?;
    Some(json!({
        "estado": c.r.estado.as_u16(),
        "tipo": c.r.tipo,
        "cuerpo": BASE64_STANDARD.encode(&c.r.cuerpo),
        "goteo": c.goteo,
        "apagado": c.apagado,
        "que": m.que[l],
        "explica": m.explica[l],
        "nota": m.nota[l],
    }))
}

fn datos(ev: &[Evento], t: &Trampas, permitida: &dyn Fn(&str) -> bool, ahora: DateTime<Utc>, l: usize) -> Value {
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
    let cebos: Vec<Value> = MUESTRAS
        .iter()
        .filter_map(|m| {
            let c = muestra(m, ev, t, permitida)?;
            Some(json!({
                "id": m.id(), "grupo": m.grupo[l], "metodo": m.metodo, "ruta": m.ruta, "que": m.que[l],
                "estado": c.r.estado.as_u16(), "gotea": c.goteo.is_some(), "apagado": c.apagado,
            }))
        })
        .collect();
    json!({
        "desde": ev.first().map(|e| &e.hora),
        "toques": ev.len(),
        "entregados": ev.iter().filter(|e| e.canario.is_some()).count(),
        "usos": usados().count(),
        "usos_24h": usados().filter(|e| hora(e).is_some_and(|h| h > ahora - 24 * 3600)).count(),
        "ips_distintas": ips.len(),
        "horas": horas.iter().zip(0..).map(|(n, i)| json!({ "inicio": primera + i * 3600, "toques": n })).collect::<Vec<_>>(),
        "cebos": cebos,
        "trampas": ranking(ev.iter().map(ruta)).into_iter().take(10).collect::<Vec<_>>(),
        "ips": ips.iter().take(10).map(|(ip, n)| json!({
            "ip": ip, "toques": n, "verificada": con_ip().filter(|e| e.ip == *ip).all(|e| e.ip_verificada),
        })).collect::<Vec<_>>(),
        "usados": usados().take(50).map(fila).collect::<Vec<_>>(),
        "ultimos": ev.iter().rev().take(200).map(fila).collect::<Vec<_>>(),
    })
}

fn fila(e: &Evento) -> Value {
    json!({
        "hora": e.hora, "ip": e.ip, "verificada": e.ip_verificada, "metodo": e.metodo, "ruta": e.ruta,
        "navegador": e.user_agent, "clave": e.clave_presentada, "usado": e.canario_usado,
    })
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
    use crate::{alerta::Alerta, canario::Secreto, catalogo::Familias};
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
            Default::default(),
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
        let (t, ..) = trampas("login = true");
        let vistos: Vec<usize> = MUESTRAS.iter().filter_map(|m| t.busca(m.ruta)).collect();
        for (i, nombre) in t.nombres().enumerate() {
            assert!(vistos.contains(&i), "sin muestra: {nombre}");
        }
    }

    #[test]
    fn solo_salen_los_activos_y_el_login_dice_que_esta_apagado() {
        let (t, ..) = trampas("nube = false");
        let v = datos(&[], &t, &|r| r == "/config.json", Utc::now(), ES);
        let cebos = v["cebos"].as_array().unwrap();
        let hay = |r: &str| cebos.iter().find(|c| c["ruta"] == r);
        assert!(hay("/.env").is_some_and(|c| c["apagado"] == false));
        assert!(hay("/wp-login.php").is_some_and(|c| c["apagado"] == true));
        assert!(hay("/.aws/credentials").is_none() && hay("/config.json").is_none() && hay("/admin").is_none());
        assert!(cebo("/.aws/credentials", &[], &t, &NADIE, ES).is_none());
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
        assert_eq!(sql["goteo"], json!({ "trozo": 24, "pausa_ms": 400, "max_segundos": 20 }));
        assert!(ver("GET /wp-login.php")["tipo"].as_str().unwrap().starts_with("text/html"));
    }

    #[test]
    fn mirar_no_cuenta_como_toque() {
        let (t, registro, fichero) = trampas("login = true");
        for m in MUESTRAS {
            assert!(cebo(&m.id(), &[], &t, &NADIE, ES).is_some(), "{}", m.id());
        }
        datos(&[], &t, &NADIE, Utc::now(), ES);
        assert!(registro.eventos().is_empty());
        assert_eq!(std::fs::read_to_string(fichero).unwrap(), "");
    }

    #[test]
    fn cuentas_del_panel() {
        let (t, ..) = trampas("");
        let mut usado = evento(TimeDelta::minutes(1), "203.0.113.1", true, "/llm/*", "/llm/v1/x?a=1");
        usado.canario_usado = true;
        let mut entregado = evento(TimeDelta::hours(30), "203.0.113.1", true, "/.env", "/.env");
        entregado.canario = Some("sk-x".into());
        let anonimo = evento(TimeDelta::days(20), "", false, "/.env", "/.env");
        let mezcla = evento(TimeDelta::minutes(2), "203.0.113.2", false, "/.env", "/.env?z=2");
        let v = datos(&[anonimo, entregado, mezcla, usado], &t, &NADIE, Utc::now(), ES);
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
        assert_eq!(v["ultimos"][0]["ruta"], "/llm/v1/x?a=1");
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
            for texto in [m.grupo, m.que, m.explica, m.nota] {
                assert!(!texto[ES].is_empty() && !texto[EN].is_empty() && texto[ES] != texto[EN], "{texto:?}");
            }
        }
        let en = datos(&[], &t, &NADIE, Utc::now(), EN);
        assert_eq!(en["cebos"][0]["que"], "Decoy with fake keys");
        assert_eq!(cebo("GET /.env", &[], &t, &NADIE, EN).unwrap()["que"], "Decoy with fake keys");
        // Las dos páginas tienen las mismas piezas: el código es uno.
        let ids = |h: &str| h.split("id=\"").skip(1).map(|x| x.split('"').next().unwrap().to_string()).collect::<Vec<_>>();
        assert_eq!(ids(include_str!("panel.html")), ids(include_str!("panel.en.html")));
    }
}
