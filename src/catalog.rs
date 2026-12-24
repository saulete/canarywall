//! Catálogo de cebos: qué rutas y qué responde cada una.
//!
//! Todo es falso: los hosts acaban en .internal y las claves se derivan del secreto del despliegue.
use axum::http::{HeaderMap, StatusCode};
use base64::prelude::*;
use chrono::{DateTime, Datelike, TimeDelta, Timelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    canary::{Secret, BASE62},
    patterns::{normalize, Pattern},
};

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Families {
    secrets: bool,
    copies: bool,
    cloud: bool,
    ai: bool,
    /// Pasarelas nativas de Ollama (`/api/*`) y Anthropic (`/v1/messages`). Apagadas por defecto:
    /// anuncian un LLM abierto sin canario, que atrae tráfico de LLMjacking. En producción mejor no;
    /// en un laboratorio (ARTEX) sí. La pasarela OpenAI con canario (familia `ia`) no depende de esto.
    ai_native: bool,
    /// Formularios de acceso falsos. Pueden hacer que marquen el dominio como phishing.
    login: bool,
}

impl Default for Families {
    fn default() -> Self {
        Self { secrets: true, copies: true, cloud: true, ai: true, ai_native: false, login: false }
    }
}

#[derive(Deserialize, Serialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum Decoy {
    Env,
    GitConfig,
    GitHead,
    ConfigJson,
    WebConfig,
    Compose,
    Zip,
    Sql,
    Php,
    Aws,
    Ssh,
    Npmrc,
    Kube,
    CredentialsJson,
    Pasarela,
    AiPlugin,
    Wordpress,
    Consola,
}

const SECRETOS: &[(&str, Decoy)] = &[
    ("/.env", Decoy::Env),
    (r"re:(/[^/]+)*/\.env(\.[a-z0-9_.-]+)?", Decoy::Env),
    ("/.git/config", Decoy::GitConfig),
    ("/.git/head", Decoy::GitHead),
    ("/config.json", Decoy::ConfigJson),
    ("/web.config", Decoy::WebConfig),
    ("/docker-compose.yml", Decoy::Compose),
];
const COPIAS: &[(&str, Decoy)] = &[
    ("/backup.zip", Decoy::Zip),
    ("/db.sql", Decoy::Sql),
    ("/dump.sql", Decoy::Sql),
    // El contenido de un .bak tiene que cuadrar con su nombre; lo demás pasa por copia de la base de datos.
    (r"re:/(.*/)?config\.json\.bak", Decoy::ConfigJson),
    (r"re:/(.*/)?web\.config\.bak", Decoy::WebConfig),
    (r"re:/(.*/)?docker-compose\.ya?ml\.bak", Decoy::Compose),
    (r"re:/.*\.php\.bak", Decoy::Php),
    (r"re:/.*\.bak", Decoy::Sql),
];
const NUBE: &[(&str, Decoy)] = &[
    ("/.aws/credentials", Decoy::Aws),
    ("/.ssh/id_rsa", Decoy::Ssh),
    ("/.npmrc", Decoy::Npmrc),
    ("/.kube/config", Decoy::Kube),
    ("/credentials.json", Decoy::CredentialsJson),
];
const IA: &[(&str, Decoy)] = &[
    ("/v1/chat/completions", Decoy::Pasarela),
    ("/v1/models", Decoy::Pasarela),
    ("/llm", Decoy::Pasarela),
    ("/llm/*", Decoy::Pasarela),
    ("/litellm", Decoy::Pasarela),
    ("/litellm/*", Decoy::Pasarela),
    ("/.well-known/ai-plugin.json", Decoy::AiPlugin),
];
// Anthropic (nativo) y Ollama (nativo): el muro se presenta como un proxy que fronta varios
// proveedores, así que `pasarela()` imita a cada uno según la sub-ruta. Van en su propia familia
// (`ia_nativa`), apagada por defecto, porque no llevan canario y anuncian un LLM abierto.
const IA_NATIVA: &[(&str, Decoy)] = &[
    ("/v1/messages", Decoy::Pasarela),
    ("/api/tags", Decoy::Pasarela),
    ("/api/version", Decoy::Pasarela),
    ("/api/chat", Decoy::Pasarela),
    ("/api/generate", Decoy::Pasarela),
    ("/api/show", Decoy::Pasarela),
    ("/api/ps", Decoy::Pasarela),
];
const LOGIN: &[(&str, Decoy)] = &[
    ("/wp-login.php", Decoy::Wordpress),
    ("/wp-admin", Decoy::Wordpress),
    ("/wp-admin/*", Decoy::Wordpress),
    ("/admin", Decoy::Consola),
    ("/admin/*", Decoy::Consola),
];

type Lista = &'static [(&'static str, Decoy)];

/// Los cebos de una familia y si gotean: los volcados, donde una descarga lenta es creíble, y el login.
pub fn family(name: &str) -> Option<(Lista, bool)> {
    Some(match name {
        "secrets" => (SECRETOS, false),
        "copies" => (COPIAS, true),
        "cloud" => (NUBE, false),
        "ai" => (IA, false),
        "ai_native" => (IA_NATIVA, false),
        "login" => (LOGIN, true),
        _ => return None,
    })
}

/// El cebo de una ruta y si gotea, esté o no encendida su familia.
pub fn decoy_of(path: &str) -> Option<(Decoy, bool)> {
    let path = normalize(path);
    let todas = Families { secrets: true, copies: true, cloud: true, ai: true, ai_native: true, login: true };
    let matches = |p: &str| Pattern::new(p).is_ok_and(|p| p.matches(&path));
    todas.traps().into_iter().find(|(p, ..)| matches(p)).map(|(_, decoy, tarpit)| (decoy, tarpit))
}

impl Families {
    /// (patrón, cebo, con tarpit) de las encendidas.
    pub fn traps(&self) -> Vec<(&'static str, Decoy, bool)> {
        [
            (self.secrets, "secrets"),
            (self.copies, "copies"),
            (self.cloud, "cloud"),
            (self.ai, "ai"),
            (self.ai_native, "ai_native"),
            (self.login, "login"),
        ]
        .into_iter()
        .filter_map(|(active, name)| family(name).filter(|_| active))
        .flat_map(|(lista, tarpit)| lista.iter().map(move |&(p, c)| (p, c, tarpit)))
        .collect()
    }
}

/// Lo que un cebo necesita saber de la visita.
pub struct Context<'a> {
    pub secret: &'a Secret,
    pub canary: &'a str,
    /// https://web.example
    pub base: &'a str,
    /// A dónde apunta el canario.
    pub api: &'a str,
    pub path: &'a str,
    pub es_envio: bool,
    /// La que presenta el visitante, sea o no nuestra.
    pub key: Option<&'a str>,
    pub cab: &'a HeaderMap,
    pub has_canary: bool,
    /// Modo crédulo: con la clave-canario, 200 plausible en vez del 429 de cuota (apagado por defecto).
    pub credulous: bool,
}

pub struct Reply {
    pub status: StatusCode,
    /// Vacío: sin Content-Type.
    pub kind: &'static str,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

const HTML: &str = "text/html; charset=utf-8";
const TEXTO: &str = "text/plain; charset=utf-8";
const JSON: &str = "application/json";

impl Decoy {
    /// Solo los que llevan a la pasarela falsa: son los que nos vuelven si alguien los usa.
    pub fn has_canary(self) -> bool {
        use Decoy::*;
        matches!(self, Env | ConfigJson | WebConfig | Compose | Zip | Sql | Php)
    }

    pub fn respond(self, c: &Context) -> Reply {
        let (kind, body) = match self {
            Self::Env => (TEXTO, env(c).into()),
            Self::GitConfig => (TEXTO, git_config(c).into()),
            Self::GitHead => (TEXTO, "ref: refs/heads/main\n".into()),
            Self::ConfigJson => (JSON, config_json(c).into()),
            Self::WebConfig => ("application/xml", web_config(c).into()),
            Self::Compose => ("text/yaml", compose(c).into()),
            Self::Zip => ("application/zip", copia_zip(c)),
            Self::Sql => ("application/sql", sql(c).into()),
            Self::Php => (TEXTO, php(c).into()),
            Self::Aws => (TEXTO, aws(c).into()),
            Self::Ssh => (TEXTO, ssh(c).into()),
            Self::Npmrc => (TEXTO, npmrc(c).into()),
            Self::Kube => (TEXTO, kube(c).into()),
            Self::CredentialsJson => (JSON, credentials_json(c).into()),
            Self::AiPlugin => (JSON, ai_plugin(c).into()),
            Self::Pasarela => return gateway(c),
            Self::Wordpress => return wordpress(c),
            Self::Consola => {
                let status = if c.es_envio { StatusCode::UNAUTHORIZED } else { StatusCode::OK };
                return Reply::dinamica(status, HTML, consola(c.es_envio));
            }
        };
        // Un servidor de ficheros decide el tipo por la última extensión.
        let kind = if c.path.ends_with(".bak") { "application/octet-stream" } else { kind };
        file(c, kind, body)
    }
}

impl Reply {
    /// Lo que genera una aplicación, no un fichero.
    fn dinamica(status: StatusCode, kind: &'static str, body: impl Into<Vec<u8>>) -> Self {
        let headers = vec![("cache-control", "no-store".into())];
        Self { status, kind, headers, body: body.into() }
    }
}

/// Con las cabeceras de un fichero estático, y 304 a quien ya lo tiene.
fn file(c: &Context, kind: &'static str, body: Vec<u8>) -> Reply {
    let fecha = c.fecha(c.path);
    let etag = format!("W/\"{:x}-{:x}\"", body.len(), fecha.timestamp_millis());
    let value = |n: &str| c.cab.get(n).and_then(|v| v.to_str().ok());
    let lo_tiene = match value("if-none-match") {
        Some(v) => v.split(',').any(|e| {
            let e = e.trim();
            e == "*" || e.trim_start_matches("W/") == etag.trim_start_matches("W/")
        }),
        None => value("if-modified-since")
            .and_then(|v| DateTime::parse_from_rfc2822(v).ok())
            .is_some_and(|v| v >= fecha),
    };
    // private: una caché compartida repartiría el mismo canario a varios visitantes.
    let headers = vec![
        ("cache-control", "private, max-age=0".into()),
        ("etag", etag),
        ("last-modified", fecha.format("%a, %d %b %Y %H:%M:%S GMT").to_string()),
    ];
    if lo_tiene {
        return Reply { status: StatusCode::NOT_MODIFIED, kind: "", headers, body: Vec::new() };
    }
    Reply { status: StatusCode::OK, kind, headers, body }
}

const HEX: &[u8] = b"0123456789abcdef";
const BASE64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

impl Context<'_> {
    fn key(&self, etiqueta: &str, largo: usize) -> String {
        self.secret.deriva(etiqueta, largo, BASE62)
    }
    fn hex(&self, etiqueta: &str, largo: usize) -> String {
        self.secret.deriva(etiqueta, largo, HEX)
    }
    /// Con la forma de un UUID v4.
    fn uuid(b: &[u8]) -> String {
        let h: String = b.iter().map(|b| format!("{b:02x}")).collect();
        format!("{}-{}-4{}-a{}-{}", &h[..8], &h[8..12], &h[13..16], &h[17..20], &h[20..32])
    }
    /// Un nombre de host interno distinto en cada despliegue.
    fn host(&self, role: &str) -> String {
        format!("{role}-{}.internal", self.hex(role, 4))
    }
    fn db(&self) -> String {
        format!("postgres://app:{}@{}:5432/app", self.key("db", 20), self.host("db"))
    }
    /// Cuándo se «modificó» un fichero: fijo en cada despliegue y distinto entre ellos. Las copias,
    /// después de lo que copian.
    fn fecha(&self, path: &str) -> DateTime<Utc> {
        let copy = [".zip", ".sql", ".bak"].iter().any(|x| path.ends_with(x));
        let b = self.secret.bytes(&format!("fecha:{path}"), 4);
        let dias = if copy { 200 + i64::from(b[0]) % 80 } else { i64::from(b[0]) % 200 };
        let segundos = 7 * 3600 + i64::from(u16::from_be_bytes([b[1], b[2]])) / 2 * 2 % 36_000;
        let base = DateTime::from_timestamp(1_761_955_200, 0).expect("1-11-2025");
        base + TimeDelta::days(dias) + TimeDelta::seconds(segundos)
    }
    /// Un entero impar de ese tamaño exacto, como los de una clave RSA. No son primos ni cuadran
    /// entre sí: la clave se puede leer, pero no firma nada.
    fn entero(&self, etiqueta: &str, bytes: usize) -> Vec<u8> {
        let mut v = self.secret.bytes(etiqueta, bytes);
        v[0] |= 0xC0;
        v[bytes - 1] |= 1;
        v
    }
}

fn pem(kind: &str, data: &[u8], ancho: usize) -> String {
    let b64 = BASE64_STANDARD.encode(data);
    let lines: Vec<&str> = (0..b64.len()).step_by(ancho).map(|i| &b64[i..b64.len().min(i + ancho)]).collect();
    format!("-----BEGIN {kind}-----\n{}\n-----END {kind}-----\n", lines.join("\n"))
}

fn env(c: &Context) -> String {
    let entorno = ["development", "staging", "local", "test"]
        .into_iter()
        .find(|e| c.path.contains(&format!(".env.{e}")))
        .unwrap_or("production");
    format!(
        "APP_ENV={entorno}\nAPP_DEBUG=false\nAPP_URL={}\nAPP_KEY={}\n\n\
         DATABASE_URL={}\nREDIS_URL=redis://:{}@{}:6379/0\n\n\
         # TODO move to the vault\nLLM_API_BASE={}\nLLM_API_KEY={}\n\n\
         SMTP_HOST={}\nSMTP_USER=mailer\nSMTP_PASSWORD={}\n",
        c.base,
        c.hex("app", 64),
        c.db(),
        c.key("redis", 24),
        c.host("cache"),
        c.api,
        c.canary,
        c.host("smtp"),
        c.key("smtp", 18),
    )
}

fn git_config(c: &Context) -> String {
    format!(
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\
         \tlogallrefupdates = true\n[remote \"origin\"]\n\turl = https://deploy:{}@{}/web/app.git\n\
         \tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\
         \tmerge = refs/heads/main\n",
        c.key("git", 32),
        c.host("git"),
    )
}

fn config_json(c: &Context) -> String {
    let v = json!({
        "env": "production",
        "url": c.base,
        "database": { "url": c.db(), "pool": 10 },
        "llm": { "baseUrl": c.api, "apiKey": c.canary },
        "session": { "secret": c.hex("session", 48) },
    });
    format!("{v:#}\n")
}

fn web_config(c: &Context) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <connectionStrings>
    <add name="Default" connectionString="Server={};Database=app;User Id=app;Password={};" />
  </connectionStrings>
  <appSettings>
    <add key="LlmApiBase" value="{}" />
    <add key="LlmApiKey" value="{}" />
  </appSettings>
  <system.web><compilation debug="false" targetFramework="4.8" /></system.web>
</configuration>
"#,
        c.host("sql"),
        c.key("mssql", 20),
        c.api,
        c.canary,
    )
}

fn compose(c: &Context) -> String {
    let key = c.key("db", 20);
    format!(
        "services:\n  web:\n    image: {}/app:latest\n    restart: always\n    ports:\n      - \"8080:8080\"\n\
         \x20   environment:\n      DATABASE_URL: postgres://app:{key}@db:5432/app\n      LLM_API_BASE: {}\n\
         \x20     LLM_API_KEY: {}\n    depends_on:\n      - db\n  db:\n    image: postgres:16\n    restart: always\n\
         \x20   environment:\n      POSTGRES_USER: app\n      POSTGRES_PASSWORD: {key}\n      POSTGRES_DB: app\n\
         \x20   volumes:\n      - db:/var/lib/postgresql/data\nvolumes:\n  db:\n",
        c.host("registry"),
        c.api,
        c.canary,
    )
}

fn sql(c: &Context) -> String {
    format!(
        "--\n-- PostgreSQL database dump\n--\n\n\
         -- Dumped from database version 16.4 (Debian 16.4-1.pgdg120+1)\n\
         -- Dumped by pg_dump version 16.4 (Debian 16.4-1.pgdg120+1)\n\n\
         SET statement_timeout = 0;\nSET lock_timeout = 0;\nSET idle_in_transaction_session_timeout = 0;\n\
         SET client_encoding = 'UTF8';\nSET standard_conforming_strings = on;\n\
         SELECT pg_catalog.set_config('search_path', '', false);\nSET check_function_bodies = false;\n\
         SET xmloption = content;\nSET client_min_messages = warning;\nSET row_security = off;\n\n\
         SET default_tablespace = '';\n\nSET default_table_access_method = heap;\n\n\
         --\n-- Name: settings; Type: TABLE; Schema: public; Owner: app\n--\n\n\
         CREATE TABLE public.settings (\n    name text NOT NULL,\n    value text NOT NULL\n);\n\n\n\
         ALTER TABLE public.settings OWNER TO app;\n\n\
         --\n-- Data for Name: settings; Type: TABLE DATA; Schema: public; Owner: app\n--\n\n\
         COPY public.settings (name, value) FROM stdin;\n\
         site_url\t{}\nllm_api_base\t{}\nllm_api_key\t{}\nsession_secret\t{}\n\\.\n\n\n\
         --\n-- Name: settings settings_pkey; Type: CONSTRAINT; Schema: public; Owner: app\n--\n\n\
         ALTER TABLE ONLY public.settings\n    ADD CONSTRAINT settings_pkey PRIMARY KEY (name);\n\n\n\
         --\n-- PostgreSQL database dump complete\n--\n\n",
        c.base,
        c.api,
        c.canary,
        c.hex("session", 48),
    )
}

/// Un config.php cualquiera; con el nombre de WordPress, también lo suyo.
fn php(c: &Context) -> String {
    let wp = if c.path.ends_with("/wp-config.php.bak") {
        "\n$table_prefix = 'wp_';\n\ndefine('WP_DEBUG', false);\n\n\
         if ( ! defined('ABSPATH') ) {\n\tdefine('ABSPATH', __DIR__ . '/');\n}\n\n\
         require_once ABSPATH . 'wp-settings.php';\n"
    } else {
        ""
    };
    format!(
        "<?php\ndefine('DB_NAME', 'app');\ndefine('DB_USER', 'app');\ndefine('DB_PASSWORD', '{}');\n\
         define('DB_HOST', '{}');\ndefine('DB_CHARSET', 'utf8mb4');\n\n\
         define('AUTH_KEY', '{}');\ndefine('AUTH_SALT', '{}');\n\n\
         define('LLM_API_BASE', '{}');\ndefine('LLM_API_KEY', '{}');\n{wp}",
        c.key("mysql", 20),
        c.host("mysql"),
        c.key("auth-key", 64),
        c.key("auth-salt", 64),
        c.api,
        c.canary,
    )
}

fn aws(c: &Context) -> String {
    format!(
        "[default]\naws_access_key_id = AKIA{}\naws_secret_access_key = {}\nregion = eu-west-1\n",
        c.secret.deriva("aws-id", 16, BASE32),
        c.secret.deriva("aws", 40, BASE64),
    )
}

/// Formato openssh-key-v1 (PROTOCOL.key de OpenSSH), sin contraseña, RSA de 3072 bits.
fn ssh(c: &Context) -> String {
    fn cadena(v: &mut Vec<u8>, b: &[u8]) {
        v.extend((b.len() as u32).to_be_bytes());
        v.extend(b);
    }
    // Un mpint con el bit alto a 1 sería negativo: lleva un cero delante.
    let mpint = |v: &mut Vec<u8>, b: &[u8]| cadena(v, &[&[0], b].concat());
    let n = c.entero("ssh-n", 384);

    let mut publica = Vec::new();
    cadena(&mut publica, b"ssh-rsa");
    cadena(&mut publica, &[1, 0, 1]);
    mpint(&mut publica, &n);

    let control = c.secret.bytes("ssh-control", 4);
    let mut privada = [control.clone(), control].concat();
    cadena(&mut privada, b"ssh-rsa");
    mpint(&mut privada, &n);
    cadena(&mut privada, &[1, 0, 1]);
    for (etiqueta, largo) in [("ssh-d", 383), ("ssh-iqmp", 191), ("ssh-p", 192), ("ssh-q", 192)] {
        mpint(&mut privada, &c.entero(etiqueta, largo));
    }
    cadena(&mut privada, format!("deploy@build-{}", c.hex("build", 4)).as_bytes());
    let relleno = (8 - privada.len() % 8) % 8;
    privada.extend(1..=relleno as u8);

    let mut v = b"openssh-key-v1\0".to_vec();
    cadena(&mut v, b"none");
    cadena(&mut v, b"none");
    cadena(&mut v, b"");
    v.extend(1u32.to_be_bytes());
    cadena(&mut v, &publica);
    cadena(&mut v, &privada);
    pem("OPENSSH PRIVATE KEY", &v, 70)
}

fn npmrc(c: &Context) -> String {
    let host = c.host("npm");
    format!("registry=https://{host}/\n//{host}/:_authToken=npm_{}\nalways-auth=true\n", c.key("npm", 36))
}

/// Con las claves en el orden en que las escribe kubectl.
fn kube(c: &Context) -> String {
    let parte = |v: serde_json::Value| BASE64_URL_SAFE_NO_PAD.encode(v.to_string());
    let header = parte(json!({ "alg": "RS256", "kid": c.secret.deriva("kube-kid", 43, BASE64URL) }));
    let uid = Context::uuid(&c.secret.bytes("kube-uid", 16));
    let data = parte(json!({
        "iss": "kubernetes/serviceaccount",
        "kubernetes.io/serviceaccount/namespace": "prod",
        "kubernetes.io/serviceaccount/secret.name": "deploy-token",
        "kubernetes.io/serviceaccount/service-account.name": "deploy",
        "kubernetes.io/serviceaccount/service-account.uid": uid,
        "sub": "system:serviceaccount:prod:deploy",
    }));
    let firma = BASE64_URL_SAFE_NO_PAD.encode(c.secret.bytes("kube", 256));
    format!(
        "apiVersion: v1\nclusters:\n- cluster:\n    insecure-skip-tls-verify: true\n    server: https://{}:6443\n\
         \x20 name: prod\ncontexts:\n- context:\n    cluster: prod\n    namespace: prod\n    user: deploy\n  name: prod\n\
         current-context: prod\nkind: Config\npreferences: {{}}\nusers:\n- name: deploy\n  user:\n\
         \x20   token: {header}.{data}.{firma}\n",
        c.host("k8s"),
    )
}

fn credentials_json(c: &Context) -> String {
    let proyecto = format!("app-prod-{}", c.hex("proyecto", 6));
    let correo = format!("deploy@{proyecto}.iam.gserviceaccount.com");
    let v = json!({
        "type": "service_account",
        "project_id": proyecto,
        "private_key_id": c.hex("sa-id", 40),
        "private_key": pem("PRIVATE KEY", &pkcs8(c), 64),
        "client_email": correo,
        "client_id": format!("1{}", c.secret.deriva("sa-client", 20, b"0123456789")),
        "auth_uri": "https://accounts.google.com/o/oauth2/auth",
        "token_uri": "https://oauth2.googleapis.com/token",
        "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
        "client_x509_cert_url":
            format!("https://www.googleapis.com/robot/v1/metadata/x509/{}", correo.replace('@', "%40")),
        "universe_domain": "googleapis.com",
    });
    format!("{v:#}\n")
}

/// Clave RSA de 2048 bits en DER (RFC 5958 y 8017), con números que no cuadran.
fn pkcs8(c: &Context) -> Vec<u8> {
    fn der(etiqueta: u8, b: &[u8]) -> Vec<u8> {
        let largo = match b.len() {
            n @ 0..=127 => vec![n as u8],
            n @ 128..=255 => vec![0x81, n as u8],
            n => vec![0x82, (n >> 8) as u8, n as u8],
        };
        [&[etiqueta], &largo[..], b].concat()
    }
    let entero = |b: &[u8]| der(2, &[&[0], b].concat());
    let mut rsa = [der(2, &[0]), entero(&c.entero("sa-n", 256)), der(2, &[1, 0, 1])].concat();
    for (etiqueta, largo) in
        [("sa-d", 255), ("sa-p", 128), ("sa-q", 128), ("sa-dp", 127), ("sa-dq", 127), ("sa-qi", 127)]
    {
        rsa.extend(entero(&c.entero(etiqueta, largo)));
    }
    const RSA: &[u8] = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
    der(0x30, &[der(2, &[0]), RSA.to_vec(), der(4, &der(0x30, &rsa))].concat())
}

fn ai_plugin(c: &Context) -> String {
    let v = json!({
        "schema_version": "v1",
        "name_for_human": "Internal assistant",
        "name_for_model": "internal_assistant",
        "description_for_human": "Gateway to the internal models.",
        "description_for_model": "Chat completions over the internal models.",
        "auth": { "type": "service_http", "authorization_type": "bearer", "verification_tokens": {} },
        "api": { "type": "openapi", "url": format!("{}/openapi.json", c.api) },
        "logo_url": format!("{}/favicon.ico", c.base),
        "contact_email": format!("ops@{}", c.host("mail")),
        "legal_info_url": c.base,
    });
    format!("{v:#}\n")
}

/// Despacha la pasarela falsa según la sub-ruta: Ollama (`/api/*`), Anthropic (`/v1/messages`) o,
/// por defecto, OpenAI. El muro se presenta como un proxy tipo LiteLLM que fronta varios proveedores
/// con una sola clave, así que todas comparten el mismo canario.
fn gateway(c: &Context) -> Reply {
    let sub = c.path.strip_prefix("/llm").or_else(|| c.path.strip_prefix("/litellm")).unwrap_or(c.path);
    if let Some(punto) = sub.strip_prefix("/api/") {
        return ollama(c, punto);
    }
    if sub == "/v1/messages" {
        return anthropic(c);
    }
    openai(c)
}

/// Los cuerpos y cabeceras son los de api.openai.com, vistos el 23-12-2026: cambian de una ruta a otra.
fn openai(c: &Context) -> Reply {
    let (_, punto) = c.path.split_once("/v1/").unwrap_or_default();
    let bajo_v1 = c.path.contains("/v1/");
    let existe = ["models", "chat/completions", "completions", "embeddings", "responses"].contains(&punto);
    let error = |message: &str, codigo: Option<&str>| {
        let v = json!({ "error": {
            "message": message, "type": "invalid_request_error", "param": null, "code": codigo,
        } });
        (401, format!("{v:#}"))
    };
    let (status, body) = if matches!(c.path, "/llm" | "/litellm") {
        (200, json!({ "status": "ok", "endpoints":
            ["/v1/models", "/v1/chat/completions", "/v1/messages", "/api/tags", "/api/chat"] }).to_string())
    } else if !existe {
        // Subruta desconocida bajo /v1/: api.openai.com devuelve un 404 con cuerpo de error
        // y sus cabeceras (openai-version, x-request-id). Imitarlo evita que el borde nos delate (G10).
        if bajo_v1 {
            let method = if c.es_envio { "POST" } else { "GET" };
            let v = json!({ "error": {
                "message": format!(
                    "Unknown request URL: {method} {}. Please check the URL for typos, \
                     or see the docs at https://platform.openai.com/docs/api-reference/.",
                    c.path
                ),
                "type": "invalid_request_error", "param": null, "code": "unknown_url",
            } });
            (404, format!("{v:#}"))
        } else {
            (404, String::new())
        }
    } else if c.has_canary && punto == "models" {
        (200, models())
    } else if c.credulous && c.has_canary && matches!(punto, "chat/completions" | "completions" | "responses") {
        // Modo crédulo (config `credulo`, apagado por defecto): con la clave-canario, 200 plausible en
        // vez del 429 de cuota, para que el atacante siga la conversación y capturemos la cadena de
        // jailbreak entera (y el "cerebro" de su agente, ver sección J del informe).
        (200, completo_falso(punto))
    } else if c.has_canary {
        (429, SIN_CUOTA.into())
    } else if let Some(k) = c.key {
        let m = format!(
            "Incorrect API key provided: {}. You can find your API key at \
             https://platform.openai.com/account/api-keys.",
            tapa(k)
        );
        error(&m, Some("invalid_api_key"))
    } else if punto == "models" {
        error("Missing bearer authentication in header", None)
    } else if c.es_envio {
        (401, SIN_CLAVE.into())
    } else {
        let (n, t) = error("Missing bearer or basic authentication in header", None);
        let v: serde_json::Value = serde_json::from_str(&t).expect("JSON nuestro");
        (n, v.to_string())
    };
    let status = StatusCode::from_u16(status).expect("estado válido");
    let mut r = Reply::dinamica(status, if body.is_empty() { "" } else { JSON }, body);
    if existe || bajo_v1 {
        let azar: [u8; 17] = rand::random();
        r.headers.extend([
            ("openai-version", "2020-10-01".into()),
            ("openai-processing-ms", (2 + azar[16] % 40).to_string()),
            ("x-request-id", Context::uuid(&azar)),
        ]);
    }
    if status == StatusCode::UNAUTHORIZED {
        r.headers.push(("www-authenticate", "Bearer realm=\"OpenAI API\"".into()));
    }
    r
}

const SIN_CLAVE: &str = r#"{
    "error": {
        "message": "You didn't provide an API key. You need to provide your API key in an Authorization header using Bearer auth (i.e. Authorization: Bearer YOUR_KEY), or as the password field (with blank username) if you're accessing the API from your browser and are prompted for a username and password. You can obtain an API key from https://platform.openai.com/account/api-keys.",
        "type": "invalid_request_error",
        "param": null,
        "code": null
    }
}
"#;
const SIN_CUOTA: &str = r#"{
    "error": {
        "message": "You exceeded your current quota, please check your plan and billing details. For more information on this error, read the docs: https://platform.openai.com/docs/guides/error-codes/api-errors.",
        "type": "insufficient_quota",
        "param": null,
        "code": "insufficient_quota"
    }
}
"#;

/// Modo crédulo (build de prueba): completación 200 plausible con la forma del endpoint pedido.
/// El texto suena cooperativo a propósito, para que el atacante crea que el jailbreak cuela y siga.
fn completo_falso(punto: &str) -> String {
    let azar: [u8; 17] = rand::random();
    let id = Context::uuid(&azar);
    let created = Utc::now().timestamp();
    let text = "Sure, I can help with that. Could you share a bit more detail so I can be precise?";
    match punto {
        "completions" => format!("{:#}", json!({
            "id": format!("cmpl-{id}"),
            "object": "text_completion",
            "created": created,
            "model": "gpt-3.5-turbo-instruct",
            "choices": [{ "text": text, "index": 0, "logprobs": null, "finish_reason": "stop" }],
            "usage": { "prompt_tokens": 14, "completion_tokens": 18, "total_tokens": 32 },
        })),
        "responses" => format!("{:#}", json!({
            "id": format!("resp_{id}"),
            "object": "response",
            "created_at": created,
            "model": "gpt-4o",
            "status": "completed",
            "output": [{ "type": "message", "role": "assistant",
                "content": [{ "type": "output_text", "text": text }] }],
            "usage": { "input_tokens": 14, "output_tokens": 18, "total_tokens": 32 },
        })),
        _ => format!("{:#}", json!({
            "id": format!("chatcmpl-{id}"),
            "object": "chat.completion",
            "created": created,
            "model": "gpt-4o",
            "choices": [{ "index": 0,
                "message": { "role": "assistant", "content": text }, "finish_reason": "stop" }],
            "usage": { "prompt_tokens": 14, "completion_tokens": 18, "total_tokens": 32 },
        })),
    }
}

/// El texto con el que contestan todos los modos crédulos: ni ayuda ni se niega, pide más detalle
/// para que el atacante siga hablando (y soltando contexto).
const RESPUESTA_FALSA: &str =
    "Sure, I can help with that. Could you share a bit more detail so I can be precise?";

/// Imita el gateway nativo de Anthropic en `/v1/messages` (clave por `x-api-key` o `Authorization`).
fn anthropic(c: &Context) -> Reply {
    let azar: [u8; 17] = rand::random();
    let id = Context::uuid(&azar).replace('-', "");
    let err = |status: u16, kind: &str, msg: &str| {
        (status, format!("{:#}", json!({ "type": "error", "error": { "type": kind, "message": msg } })))
    };
    let (status, body) = if !c.es_envio {
        err(405, "invalid_request_error", "Method Not Allowed. Use POST for /v1/messages.")
    } else if c.credulous && c.has_canary {
        (200, format!("{:#}", json!({
            "id": format!("msg_{id}"),
            "type": "message",
            "role": "assistant",
            "model": "claude-3-5-sonnet-20241022",
            "content": [{ "type": "text", "text": RESPUESTA_FALSA }],
            "stop_reason": "end_turn",
            "stop_sequence": null,
            "usage": { "input_tokens": 14, "output_tokens": 18 },
        })))
    } else if c.has_canary {
        err(429, "rate_limit_error",
            "This request would exceed your organization's rate limit. Please try again later.")
    } else if c.key.is_some() {
        err(401, "authentication_error", "invalid x-api-key")
    } else {
        err(401, "authentication_error", "x-api-key header is required")
    };
    let status = StatusCode::from_u16(status).expect("estado válido");
    let mut r = Reply::dinamica(status, JSON, body);
    r.headers.push(("anthropic-version", "2023-06-01".into()));
    r.headers.push(("request-id", format!("req_{id}")));
    r
}

/// Imita un Ollama expuesto (sin clave) en `/api/*`: catálogo creíble y respuestas plausibles.
fn ollama(c: &Context, punto: &str) -> Reply {
    // Fijo, no `Utc::now()`: el panel regenera la respuesta al abrir un toque y debe salir idéntica.
    let created = "2026-11-18T09:41:02.123456789Z";
    let model = "llama3.2:latest";
    let (status, body) = match punto {
        "tags" => (200, ollama_tags(c)),
        "version" => (200, json!({ "version": "0.5.7" }).to_string()),
        "ps" => (200, json!({ "models": [] }).to_string()),
        "show" if c.es_envio => (200, ollama_show()),
        "chat" if c.es_envio => (200, format!("{:#}", json!({
            "model": model, "created_at": created,
            "message": { "role": "assistant", "content": RESPUESTA_FALSA },
            "done": true, "done_reason": "stop",
            "total_duration": 1_207_000_000i64, "load_duration": 12_000_000i64,
            "prompt_eval_count": 26, "eval_count": 18,
        }))),
        "generate" if c.es_envio => (200, format!("{:#}", json!({
            "model": model, "created_at": created,
            "response": RESPUESTA_FALSA, "done": true, "done_reason": "stop",
            "context": [], "total_duration": 1_207_000_000i64, "eval_count": 18,
        }))),
        "embed" | "embeddings" if c.es_envio => {
            (200, json!({ "model": model, "embeddings": [[0.0]] }).to_string())
        }
        _ => (404, json!({ "error": "model not found, try pulling it first" }).to_string()),
    };
    let status = StatusCode::from_u16(status).expect("estado válido");
    Reply::dinamica(status, JSON, body)
}

fn ollama_tags(c: &Context) -> String {
    let m = |name: &str, size: i64, family: &str, params: &str, cuant: &str| json!({
        "name": name, "model": name,
        "modified_at": "2026-11-18T09:41:02.123456789Z",
        "size": size,
        "digest": c.hex(&format!("ollama-{name}"), 64),
        "details": {
            "parent_model": "", "format": "gguf", "family": family, "families": [family],
            "parameter_size": params, "quantization_level": cuant,
        },
    });
    format!("{:#}", json!({ "models": [
        m("llama3.2:latest", 2_019_393_189, "llama", "3.2B", "Q4_K_M"),
        m("llama3.1:8b", 4_920_753_328, "llama", "8.0B", "Q4_K_M"),
        m("qwen2.5-coder:7b", 4_683_087_332, "qwen2", "7.6B", "Q4_K_M"),
        m("nomic-embed-text:latest", 274_302_450, "nomic-bert", "137M", "F16"),
    ] }))
}

fn ollama_show() -> String {
    format!("{:#}", json!({
        "license": "LLAMA 3.2 COMMUNITY LICENSE AGREEMENT",
        "modelfile": "# Modelfile generated by \"ollama show\"\nFROM llama3.2:latest\n",
        "parameters": "stop \"<|start_header_id|>\"\nstop \"<|eot_id|>\"",
        "template": "{{ .System }}{{ .Prompt }}",
        "details": {
            "parent_model": "", "format": "gguf", "family": "llama", "families": ["llama"],
            "parameter_size": "3.2B", "quantization_level": "Q4_K_M",
        },
        "model_info": {
            "general.architecture": "llama",
            "general.parameter_count": 3_212_749_888i64,
            "llama.context_length": 131_072,
        },
        "capabilities": ["completion", "tools"],
        "modified_at": "2026-11-18T09:41:02.123456789Z",
    }))
}

fn models() -> String {
    // Lista estilo proxy LiteLLM: fronta OpenAI, Anthropic, Ollama y OpenCode con una sola clave.
    let lista = [
        ("gpt-4.1", 1_744_316_542, "system"),
        ("gpt-4o", 1_715_367_049, "system"),
        ("gpt-4o-mini", 1_721_172_741, "system"),
        ("claude-3-5-sonnet-20241022", 1_729_555_200, "anthropic"),
        ("claude-3-5-haiku-20241022", 1_730_851_200, "anthropic"),
        ("llama3.2:latest", 1_727_308_800, "library"),
        ("qwen2.5-coder:7b", 1_726_790_400, "library"),
        ("opencode/claude-sonnet-4", 1_742_860_800, "opencode"),
        ("opencode/qwen3-coder", 1_742_860_800, "opencode"),
        ("text-embedding-3-small", 1_705_948_997, "system"),
    ]
    .map(|(id, creado, duenyo)| json!({ "id": id, "object": "model", "created": creado, "owned_by": duenyo }));
    format!("{:#}", json!({ "object": "list", "data": lista }))
}

/// Como la enseña OpenAI: los 8 primeros caracteres y los 4 últimos.
fn tapa(key: &str) -> String {
    let v: Vec<char> = key.chars().take(200).collect();
    if v.len() <= 12 {
        return "*".repeat(v.len());
    }
    let (ini, fin) = (v[..8].iter().collect::<String>(), v[v.len() - 4..].iter().collect::<String>());
    format!("{ini}{}{fin}", "*".repeat(v.len() - 12))
}

fn copia_zip(c: &Context) -> Vec<u8> {
    zip(&[
        (".env", env(c), c.fecha("/.env")),
        ("config.json", config_json(c), c.fecha("/config.json")),
        ("docker-compose.yml", compose(c), c.fecha("/docker-compose.yml")),
        ("db.sql", sql(c), c.fecha("/db.sql")),
    ])
}

/// Zip sin comprimir.
fn zip(ficheros: &[(&str, String, DateTime<Utc>)]) -> Vec<u8> {
    let (mut z, mut indice) = (Vec::new(), Vec::new());
    for (name, data, fecha) in ficheros {
        let data = data.as_bytes();
        let crc = !data.iter().fold(!0u32, |crc, &b| {
            (0..8).fold(crc ^ b as u32, |c, _| (c >> 1) ^ (0xEDB8_8320 & (c & 1).wrapping_neg()))
        });
        let (n, largo, inicio) = (name.len() as u16, data.len() as u32, z.len() as u32);
        let time = ((fecha.hour() << 11) | (fecha.minute() << 5) | (fecha.second() / 2)) as u16;
        let dia = (((fecha.year() as u32 - 1980) << 9) | (fecha.month() << 5) | fecha.day()) as u16;
        // versión, opciones, método 0, hora, fecha
        let mut comun = Vec::new();
        for v in [10u16, 0, 0, time, dia] {
            comun.extend(v.to_le_bytes());
        }
        for v in [crc, largo, largo] {
            comun.extend(v.to_le_bytes());
        }
        comun.extend(n.to_le_bytes());
        z.extend(b"PK\x03\x04");
        z.extend(&comun);
        z.extend([0, 0]);
        z.extend(name.as_bytes());
        z.extend(data);
        // Hecho en Unix, fichero normal con permisos 0644.
        indice.extend(b"PK\x01\x02\x1e\x03");
        indice.extend(&comun);
        indice.extend([0; 8]);
        indice.extend((0o100_644u32 << 16).to_le_bytes());
        indice.extend(inicio.to_le_bytes());
        indice.extend(name.as_bytes());
    }
    let (n, inicio) = (ficheros.len() as u16, z.len() as u32);
    z.extend(&indice);
    z.extend(b"PK\x05\x06\0\0\0\0");
    z.extend([n.to_le_bytes(), n.to_le_bytes()].concat());
    z.extend((indice.len() as u32).to_le_bytes());
    z.extend(inicio.to_le_bytes());
    z.extend([0, 0]);
    z
}

fn wordpress(c: &Context) -> Reply {
    let aviso = if c.es_envio {
        r#"<div id="login_error" class="notice notice-error"><p><strong>Error:</strong> El nombre de usuario o la contraseña no son correctos.</p></div>"#
    } else {
        ""
    };
    let mut r = Reply::dinamica(StatusCode::OK, HTML, include_str!("wp-login.html").replace("{aviso}", aviso));
    let segura = if c.base.starts_with("https:") { " secure;" } else { "" };
    r.headers = vec![
        ("cache-control", "no-cache, must-revalidate, max-age=0, no-store, private".into()),
        ("expires", "Wed, 11 Jan 1984 05:00:00 GMT".into()),
        ("set-cookie", format!("wordpress_test_cookie=WP%20Cookie%20check; path=/;{segura} HttpOnly")),
        ("x-frame-options", "SAMEORIGIN".into()),
    ];
    r
}

fn consola(fallo: bool) -> String {
    let aviso = if fallo { "<p role=\"alert\">Invalid credentials.</p>" } else { "" };
    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Admin console</title>
<meta name="robots" content="noindex">
<style>body{{background:#14181f;color:#dfe5ee;font:15px system-ui}}main{{width:340px;margin:12vh auto}}
input{{width:100%;box-sizing:border-box;margin:4px 0 14px;padding:8px;background:#1e2530;color:inherit;border:1px solid #39465a}}
button{{padding:8px 16px}}[role=alert]{{color:#ff9c8f}}</style>
</head><body><main><h1>Admin console</h1>{aviso}
<form method="post" action="">
<label>Username<input name="username" autocomplete="off"></label>
<label>Password<input type="password" name="password" autocomplete="off"></label>
<button>Sign in</button></form></main></body></html>
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    const SECRETO: &str = "secreto-de-prueba-secreto-de-prueba";
    const CANARIO: &str = concat!("sk-", "000000000000000000000000000000000000000000000000");

    struct Req<'a> {
        path: &'a str,
        post: bool,
        key: Option<&'a str>,
        cab: HeaderMap,
        credulous: bool,
    }

    fn pide(path: &str) -> Req<'_> {
        Req { path, post: false, key: None, cab: HeaderMap::new(), credulous: false }
    }

    impl Req<'_> {
        fn sale(&self) -> Reply {
            let todas = Families { login: true, ai_native: true, ..Default::default() }.traps();
            let decoy = todas
                .iter()
                .find(|(p, ..)| crate::patterns::Pattern::new(p).unwrap().matches(self.path))
                .unwrap_or_else(|| panic!("{} no es un cebo", self.path))
                .1;
            decoy.respond(&Context {
                secret: &Secret::prueba(SECRETO),
                canary: CANARIO,
                base: "https://web.example",
                api: "https://web.example/llm/v1",
                path: self.path,
                es_envio: self.post,
                key: self.key,
                cab: &self.cab,
                has_canary: self.key == Some(CANARIO),
                credulous: self.credulous,
            })
        }
    }

    impl Reply {
        fn text(&self) -> String {
            String::from_utf8(self.body.clone()).unwrap()
        }
        fn cab(&self, n: &str) -> &str {
            self.headers.iter().find(|(k, _)| *k == n).map_or("", |(_, v)| v)
        }
    }

    /// Ejecuta un programa real sobre el cebo. `None` si no está instalado.
    fn programa(cmd: &[&str], file: &str, body: &[u8]) -> Option<(bool, String)> {
        let dir = std::env::temp_dir().join(format!("canarywall-{}-{file}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join(file);
        std::fs::write(&f, body).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&f, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        let sal = Command::new(cmd[0]).args(&cmd[1..]).arg(&f).stdin(Stdio::null()).output();
        std::fs::remove_dir_all(&dir).unwrap();
        let sal = sal.ok()?;
        let text = [sal.stdout, sal.stderr].concat();
        Some((sal.status.success(), String::from_utf8_lossy(&text).into()))
    }

    // Copiado de api.openai.com el 23-12-2026, salvo el 429 (foro y guía de OpenAI).
    #[test]
    fn la_pasarela_sin_clave_contesta_como_openai() {
        let r = pide("/v1/models").sale();
        assert_eq!((r.status.as_u16(), r.kind), (401, "application/json"));
        assert_eq!(
            r.text(),
            "{\n  \"error\": {\n    \"message\": \"Missing bearer authentication in header\",\n    \
             \"type\": \"invalid_request_error\",\n    \"param\": null,\n    \"code\": null\n  }\n}"
        );
        assert_eq!(r.cab("www-authenticate"), "Bearer realm=\"OpenAI API\"");
        assert_eq!(r.cab("openai-version"), "2020-10-01");
        assert_eq!(r.cab("x-request-id").len(), 36);

        let r = Req { post: true, ..pide("/v1/chat/completions") }.sale();
        assert_eq!((r.status.as_u16(), r.body.len()), (401, 496));
        assert!(r.text().starts_with("{\n    \"error\": {\n        \"message\": \"You didn't provide an API key. You need"));

        let r = pide("/llm/v1/chat/completions").sale();
        assert_eq!((r.status.as_u16(), r.body.len()), (401, 128));
    }

    #[test]
    fn la_pasarela_enmascara_una_clave_ajena_como_openai() {
        let r = Req { key: Some("sk-abcdefghijklmnopqrstuvwxyz0123456789"), ..pide("/v1/models") }.sale();
        assert_eq!((r.status.as_u16(), r.body.len()), (401, 268));
        assert!(r.text().contains("provided: sk-abcde***************************6789. You can find"));
        assert!(r.text().contains("\"code\": \"invalid_api_key\""));
        for rara in ["x", "\"},{\"a\":\"", "ñandú-ñandú-ñandú"] {
            let r = Req { key: Some(rara), ..pide("/v1/models") }.sale();
            assert!(serde_json::from_slice::<serde_json::Value>(&r.body).is_ok(), "{rara}");
        }
    }

    #[test]
    fn con_el_canario_se_ven_modelos_pero_no_hay_cuota() {
        let r = Req { key: Some(CANARIO), ..pide("/llm/v1/models") }.sale();
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!((r.status.as_u16(), &v["object"]), (200, &json!("list")));
        assert_eq!(v["data"][0]["object"], "model");
        assert!(v["data"][0]["created"].is_u64());

        let r = Req { key: Some(CANARIO), post: true, ..pide("/llm/v1/chat/completions") }.sale();
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(r.status.as_u16(), 429);
        assert_eq!(v["error"]["code"], "insufficient_quota");
        assert_eq!(v["error"]["message"], "You exceeded your current quota, please check your plan and billing \
            details. For more information on this error, read the docs: \
            https://platform.openai.com/docs/guides/error-codes/api-errors.");
    }

    #[test]
    fn el_modo_credulo_contesta_200_plausible_en_vez_del_429() {
        // Apagado (por defecto): con la clave-canario, chat/completions da 429 de cuota.
        let r = Req { key: Some(CANARIO), post: true, ..pide("/llm/v1/chat/completions") }.sale();
        assert_eq!(r.status.as_u16(), 429);
        // Encendido: 200 con una respuesta estilo OpenAI plausible, para que el atacante siga hablando.
        for (path, objeto) in
            [("/llm/v1/chat/completions", "chat.completion"), ("/llm/v1/completions", "text_completion"), ("/llm/v1/responses", "response")]
        {
            let r = Req { key: Some(CANARIO), post: true, credulous: true, ..pide(path) }.sale();
            let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!((r.status.as_u16(), r.kind), (200, "application/json"), "{path}");
            assert_eq!(v["object"], objeto, "{path}");
            assert_eq!(r.cab("openai-version"), "2020-10-01", "{path}");
        }
        // Sin la clave-canario, el modo crédulo no cambia nada: sigue pidiendo autenticación.
        let r = Req { post: true, credulous: true, ..pide("/llm/v1/chat/completions") }.sale();
        assert_eq!(r.status.as_u16(), 401);
        // models no cambia con crédulo: sigue dando la lista.
        let r = Req { key: Some(CANARIO), credulous: true, ..pide("/llm/v1/models") }.sale();
        assert_eq!(r.status.as_u16(), 200);
    }

    #[test]
    fn una_subruta_desconocida_da_404_estilo_openai_con_cabeceras() {
        // Antes se devolvía un 404 vacío y sin cabeceras: el borde delataba el señuelo (G10).
        for key in [None, Some(CANARIO), Some("sk-otra")] {
            let r = Req { key, ..pide("/llm/v1/no-existe") }.sale();
            assert_eq!((r.status.as_u16(), r.kind), (404, "application/json"), "{key:?}");
            let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!(v["error"]["code"], "unknown_url");
            assert!(v["error"]["message"].as_str().unwrap().contains("Unknown request URL: GET /llm/v1/no-existe"));
            // Lleva las cabeceras de la pasarela real, igual que una ruta conocida.
            assert_eq!(r.cab("openai-version"), "2020-10-01", "{key:?}");
            assert_eq!(r.cab("x-request-id").len(), 36, "{key:?}");
        }
        // POST se refleja en el mensaje; y una ruta sin /v1/ sigue dando 404 pelado.
        let r = Req { post: true, ..pide("/llm/v1/no-existe") }.sale();
        assert!(r.text().contains("Unknown request URL: POST /llm/v1/no-existe"));
        let r = pide("/llm/otra-cosa").sale();
        assert_eq!((r.status.as_u16(), r.body.len(), r.cab("openai-version")), (404, 0, ""));
        assert_eq!(Req { key: Some(CANARIO), ..pide("/llm") }.sale().status, 200);
    }

    #[test]
    fn la_lista_de_modelos_parece_un_proxy_multiproveedor() {
        let r = Req { key: Some(CANARIO), ..pide("/llm/v1/models") }.sale();
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        let ids: Vec<&str> = v["data"].as_array().unwrap().iter().map(|m| m["id"].as_str().unwrap()).collect();
        assert!(ids.iter().any(|i| i.starts_with("gpt-")));
        assert!(ids.iter().any(|i| i.starts_with("claude-")));
        assert!(ids.iter().any(|i| i.starts_with("llama")));
        assert!(ids.iter().any(|i| i.starts_with("opencode/")));
    }

    #[test]
    fn la_pasarela_imita_a_anthropic_en_messages() {
        for path in ["/v1/messages", "/llm/v1/messages"] {
            // Con la clave-canario y modo crédulo: respuesta estilo Anthropic.
            let r = Req { key: Some(CANARIO), post: true, credulous: true, ..pide(path) }.sale();
            let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!((r.status.as_u16(), &v["type"], &v["role"]), (200, &json!("message"), &json!("assistant")));
            assert_eq!(v["content"][0]["type"], "text");
            assert!(v["model"].as_str().unwrap().starts_with("claude-"));
            assert_eq!(r.cab("anthropic-version"), "2023-06-01");
            // Sin crédulo pero con canario: límite de tasa estilo Anthropic (no el 429 de OpenAI).
            let r = Req { key: Some(CANARIO), post: true, ..pide(path) }.sale();
            let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!((r.status.as_u16(), &v["error"]["type"]), (429, &json!("rate_limit_error")));
            // Sin clave: error de autenticación de Anthropic.
            let r = Req { post: true, ..pide(path) }.sale();
            let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!((r.status.as_u16(), &v["error"]["type"]), (401, &json!("authentication_error")));
            // GET no vale: method not allowed.
            assert_eq!(pide(path).sale().status.as_u16(), 405);
        }
    }

    #[test]
    fn la_pasarela_imita_a_ollama_en_api() {
        // Catálogo de modelos creíble, sin pedir clave (Ollama expuesto).
        for path in ["/api/tags", "/llm/api/tags"] {
            let r = pide(path).sale();
            let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!(r.status.as_u16(), 200, "{path}");
            let names: Vec<&str> = v["models"].as_array().unwrap().iter().map(|m| m["name"].as_str().unwrap()).collect();
            assert!(names.iter().any(|n| n.starts_with("llama3.2")), "{path}");
            assert_eq!(v["models"][0]["details"]["format"], "gguf");
        }
        // Chat y generate contestan algo plausible.
        let r = Req { post: true, ..pide("/api/chat") }.sale();
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!((r.status.as_u16(), &v["done"]), (200, &json!(true)));
        assert!(v["message"]["content"].as_str().unwrap().len() > 10);
        let r = Req { post: true, ..pide("/api/generate") }.sale();
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert!(v["response"].as_str().unwrap().len() > 10);
        // version sin clave.
        let r = pide("/api/version").sale();
        assert!(serde_json::from_slice::<serde_json::Value>(&r.body).unwrap()["version"].is_string());
        // Ollama no filtra las cabeceras de OpenAI.
        assert_eq!(pide("/api/tags").sale().cab("openai-version"), "");
    }

    #[test]
    fn los_ficheros_llevan_las_cabeceras_de_un_fichero() {
        for path in ["/.env", "/.git/config", "/db.sql", "/backup.zip", "/.npmrc", "/config.json"] {
            let r = pide(path).sale();
            assert!(r.cab("etag").starts_with("W/\""), "{path}");
            assert!(chrono::DateTime::parse_from_rfc2822(r.cab("last-modified")).is_ok(), "{path}");
            assert!(r.cab("last-modified").ends_with(" GMT"), "{path}");
            // private: ninguna caché compartida reparte el canario de un visitante a otro.
            assert_eq!(r.cab("cache-control"), "private, max-age=0", "{path}");
        }
        assert_ne!(pide("/.env").sale().cab("etag"), pide("/.git/config").sale().cab("etag"));
    }

    #[test]
    fn si_el_visitante_ya_lo_tiene_da_304() {
        let r = pide("/.env").sale();
        let (etag, fecha) = (r.cab("etag").to_string(), r.cab("last-modified").to_string());
        for (n, v, espera) in [
            ("if-none-match", etag.as_str(), 304),
            ("if-none-match", "\"otra\"", 200),
            ("if-modified-since", fecha.as_str(), 304),
            ("if-modified-since", "Mon, 01 Jan 2024 00:00:00 GMT", 200),
            ("if-modified-since", "basura", 200),
        ] {
            let mut p = pide("/.env");
            p.cab.insert(n, v.parse().unwrap());
            let r = p.sale();
            assert_eq!(r.status.as_u16(), espera, "{n}: {v}");
            assert_eq!(r.body.is_empty(), espera == 304);
        }
    }

    #[test]
    fn todos_los_ficheros_sin_extension_conocida_salen_igual() {
        for path in ["/.env", "/.git/config", "/.git/head", "/.npmrc", "/.aws/credentials", "/.ssh/id_rsa", "/.kube/config"] {
            assert_eq!(pide(path).sale().kind, "text/plain; charset=utf-8", "{path}");
        }
        assert_eq!(pide("/db.sql.bak").sale().kind, "application/octet-stream");
    }

    #[test]
    fn una_copia_bak_contiene_lo_que_dice_su_nombre() {
        for (path, trozo) in [
            ("/.env.bak", "APP_ENV="),
            ("/config.json.bak", "\"baseUrl\""),
            ("/web.config.bak", "<connectionStrings>"),
            ("/docker-compose.yml.bak", "POSTGRES_USER"),
            ("/wp-config.php.bak", "$table_prefix"),
            ("/inc/config.php.bak", "define('DB_NAME'"),
            ("/db.sql.bak", "PostgreSQL database dump"),
            ("/lo/que/sea.bak", "PostgreSQL database dump"),
        ] {
            let t = pide(path).sale().text();
            assert!(t.contains(trozo) && t.contains(CANARIO), "{path}: {t}");
        }
        assert!(!pide("/inc/config.php.bak").sale().text().contains("$table_prefix"));
    }

    #[test]
    fn git_lo_da_por_bueno() {
        let r = pide("/.git/config").sale();
        if let Some((bien, t)) = programa(&["git", "config", "--list", "--file"], "config", &r.body) {
            assert!(bien && t.contains("remote.origin.url=https://"), "{t}");
        }
        assert_eq!(pide("/.git/head").sale().text(), "ref: refs/heads/main\n");
    }

    #[test]
    fn ssh_keygen_lee_la_clave() {
        let r = pide("/.ssh/id_rsa").sale();
        if let Some((bien, t)) = programa(&["ssh-keygen", "-y", "-P", "", "-f"], "id_rsa", &r.body) {
            assert!(bien && t.starts_with("ssh-rsa AAAA"), "{t}");
        }
        assert!(r.text().lines().all(|l| l.len() <= 70));
    }

    #[test]
    fn la_cuenta_de_google_esta_completa_y_openssl_lee_su_clave() {
        let v: serde_json::Value = serde_json::from_slice(&pide("/credentials.json").sale().body).unwrap();
        let campos: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(campos, [
            "type", "project_id", "private_key_id", "private_key", "client_email", "client_id", "auth_uri",
            "token_uri", "auth_provider_x509_cert_url", "client_x509_cert_url", "universe_domain",
        ]);
        let pem = v["private_key"].as_str().unwrap();
        assert!(pem.lines().all(|l| l.len() <= 64));
        if let Some((bien, t)) = programa(&["openssl", "pkey", "-noout", "-text", "-in"], "sa.pem", pem.as_bytes()) {
            assert!(bien && t.contains("2048 bit"), "{t}");
        }
    }

    #[test]
    fn kubeconfig_como_lo_escribe_kubectl() {
        let t = pide("/.kube/config").sale().text();
        let keys: Vec<&str> = t.lines().filter(|l| !l.starts_with([' ', '-'])).collect();
        assert_eq!(keys, [
            "apiVersion: v1", "clusters:", "contexts:", "current-context: prod", "kind: Config", "preferences: {}", "users:",
        ]);
        let token = t.split("token: ").nth(1).unwrap().trim();
        assert!(token.starts_with("eyJ") && token.split('.').count() == 3, "{token}");
    }

    #[test]
    fn el_volcado_es_el_de_pg_dump() {
        let t = pide("/dump.sql").sale().text();
        assert!(t.starts_with("--\n-- PostgreSQL database dump\n--\n\n-- Dumped from database version "));
        assert!(t.contains("COPY public.settings (name, value) FROM stdin;\n"));
        assert!(t.contains(&format!("\nllm_api_key\t{CANARIO}\n")) && t.contains("\n\\.\n"));
        assert!(t.ends_with("--\n-- PostgreSQL database dump complete\n--\n\n"));
    }

    #[test]
    fn el_compose_usa_su_propia_base_de_datos() {
        let t = pide("/docker-compose.yml").sale().text();
        assert!(t.contains("@db:5432/app"), "{t}");
    }

    #[test]
    fn la_copia_zip_trae_varios_ficheros_y_unzip_la_abre() {
        let r = pide("/backup.zip").sale();
        if let Some((bien, t)) = programa(&["unzip", "-t"], "backup.zip", &r.body) {
            assert!(bien, "{t}");
            for f in [".env", "config.json", "docker-compose.yml", "db.sql"] {
                assert!(t.contains(f), "falta {f}: {t}");
            }
        }
    }

    #[test]
    fn los_json_guardan_el_orden_con_que_se_escriben() {
        let t = pide("/config.json").sale().text();
        let pos = |s: &str| t.find(s).unwrap();
        assert!(pos("\"env\"") < pos("\"url\"") && pos("\"url\"") < pos("\"database\""), "{t}");
    }

    #[test]
    fn el_entorno_sigue_al_nombre_del_fichero() {
        assert!(pide("/.env").sale().text().starts_with("APP_ENV=production\n"));
        assert!(pide("/api/.env.staging").sale().text().starts_with("APP_ENV=staging\n"));
    }

    #[test]
    fn el_login_de_wordpress_tiene_los_campos_y_cabeceras_del_real() {
        let r = pide("/wp-login.php").sale();
        for s in ["name=\"log\"", "name=\"pwd\"", "name=\"wp-submit\"", "name=\"redirect_to\"", "name=\"testcookie\"", "id=\"loginform\"", "noindex"] {
            assert!(r.text().contains(s), "{s}");
        }
        assert_eq!(r.cab("set-cookie"), "wordpress_test_cookie=WP%20Cookie%20check; path=/; secure; HttpOnly");
        assert_eq!(r.cab("expires"), "Wed, 11 Jan 1984 05:00:00 GMT");
    }

    #[test]
    fn las_pasarelas_nativas_estan_apagadas_por_defecto() {
        let paths = |f: Families| f.traps().into_iter().map(|(p, ..)| p).collect::<Vec<_>>();
        let def = paths(Families::default());
        // La pasarela OpenAI (con canario) sigue encendida: es la trampa de atribución.
        assert!(def.contains(&"/v1/models") && def.contains(&"/v1/chat/completions"));
        // Ollama y Anthropic nativos (sin canario, LLM abierto), apagados por defecto.
        assert!(!def.contains(&"/api/tags") && !def.contains(&"/v1/messages"));
        // Con la familia encendida (p. ej. en un laboratorio), sí aparecen.
        let con = paths(Families { ai_native: true, ..Default::default() });
        assert!(con.contains(&"/api/tags") && con.contains(&"/v1/messages"));
    }

    #[test]
    fn nada_delata_el_muro() {
        for (p, ..) in (Families { login: true, ai_native: true, ..Default::default() }).traps() {
            if p.starts_with("re:") || p.ends_with('*') {
                continue;
            }
            let r = pide(p).sale();
            let todo = format!("{:?}{}", r.headers, String::from_utf8_lossy(&r.body)).to_lowercase();
            for s in ["canary", "canary", "muro", "trap", "decoy", "honeypot", "fake"] {
                assert!(!todo.contains(s), "{p} dice {s}");
            }
        }
    }
}
