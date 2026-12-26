//! Decoy catalog: which paths exist and what each one answers.
//!
//! Everything is fake: the hosts end in .internal and the keys derive from the deployment secret.
use http::{HeaderMap, StatusCode};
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
    /// Native Ollama (`/api/*`) and Anthropic (`/v1/messages`) gateways. Off by default:
    /// they advertise an open LLM with no canary, which draws LLMjacking traffic. Better not in production;
    /// in a lab (ARTEX), yes. The OpenAI gateway with a canary (the `ai` family) does not depend on this.
    ai_native: bool,
    /// Fake login forms. They may get the domain flagged as phishing.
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
    GitRef,
    GitLog,
    Railway,
    ConfigYaml,
    SecretsJson,
    ApiKeys,
    Dockerfile,
    Requirements,
    Gateway,
    AiPlugin,
    Wordpress,
    Console,
}

const SECRETS: &[(&str, Decoy)] = &[
    ("/.env", Decoy::Env),
    (r"re:(/[^/]+)*/\.env(\.[a-z0-9_.-]+)?", Decoy::Env),
    ("/.git/config", Decoy::GitConfig),
    ("/.git/head", Decoy::GitHead),
    ("/config.json", Decoy::ConfigJson),
    ("/web.config", Decoy::WebConfig),
    ("/docker-compose.yml", Decoy::Compose),
    ("/docker-compose.yaml", Decoy::Compose),
    ("/.git/refs/heads/main", Decoy::GitRef),
    ("/.git/logs/head", Decoy::GitLog),
    ("/railway.json", Decoy::Railway),
    ("/config.yaml", Decoy::ConfigYaml),
    ("/config.yml", Decoy::ConfigYaml),
    ("/secrets.json", Decoy::SecretsJson),
    ("/api-keys.json", Decoy::ApiKeys),
    ("/dockerfile", Decoy::Dockerfile),
    ("/requirements.txt", Decoy::Requirements),
];
const COPIES: &[(&str, Decoy)] = &[
    ("/backup.zip", Decoy::Zip),
    ("/db.sql", Decoy::Sql),
    ("/dump.sql", Decoy::Sql),
    // A .bak's content must match its name; everything else passes as a database dump.
    (r"re:/(.*/)?config\.json\.bak", Decoy::ConfigJson),
    (r"re:/(.*/)?web\.config\.bak", Decoy::WebConfig),
    (r"re:/(.*/)?docker-compose\.ya?ml\.bak", Decoy::Compose),
    (r"re:/.*\.php\.bak", Decoy::Php),
    (r"re:/.*\.bak", Decoy::Sql),
];
const CLOUD: &[(&str, Decoy)] = &[
    ("/.aws/credentials", Decoy::Aws),
    ("/.ssh/id_rsa", Decoy::Ssh),
    ("/.npmrc", Decoy::Npmrc),
    ("/.kube/config", Decoy::Kube),
    ("/credentials.json", Decoy::CredentialsJson),
];
const AI: &[(&str, Decoy)] = &[
    ("/v1/chat/completions", Decoy::Gateway),
    // One by one: `/v1/*` would swallow Anthropic's `/v1/messages` and a real API's paths.
    ("/v1/completions", Decoy::Gateway),
    ("/v1/responses", Decoy::Gateway),
    ("/v1/embeddings", Decoy::Gateway),
    ("/v1/models", Decoy::Gateway),
    ("/llm", Decoy::Gateway),
    ("/llm/*", Decoy::Gateway),
    ("/litellm", Decoy::Gateway),
    ("/litellm/*", Decoy::Gateway),
    ("/.well-known/ai-plugin.json", Decoy::AiPlugin),
];
// Anthropic (native) and Ollama (native): the wall presents itself as a proxy fronting several
// providers, so `gateway()` imitates each one by subpath. They live in their own family
// (`ai_native`), off by default, because they carry no canary and advertise an open LLM.
const AI_NATIVE: &[(&str, Decoy)] = &[
    ("/v1/messages", Decoy::Gateway),
    ("/api/tags", Decoy::Gateway),
    ("/api/version", Decoy::Gateway),
    ("/api/chat", Decoy::Gateway),
    ("/api/generate", Decoy::Gateway),
    ("/api/show", Decoy::Gateway),
    ("/api/ps", Decoy::Gateway),
];
const LOGIN: &[(&str, Decoy)] = &[
    ("/wp-login.php", Decoy::Wordpress),
    ("/wp-admin", Decoy::Wordpress),
    ("/wp-admin/*", Decoy::Wordpress),
    ("/admin", Decoy::Console),
    ("/admin/*", Decoy::Console),
];

type Entries = &'static [(&'static str, Decoy)];

/// A family's decoys and whether they drip: the dumps, where a slow download is believable, and the login.
pub fn family(name: &str) -> Option<(Entries, bool)> {
    Some(match name {
        "secrets" => (SECRETS, false),
        "copies" => (COPIES, true),
        "cloud" => (CLOUD, false),
        "ai" => (AI, false),
        "ai_native" => (AI_NATIVE, false),
        "login" => (LOGIN, true),
        _ => return None,
    })
}

/// A path's decoy and whether it drips, whether or not its family is on.
pub fn decoy_of(path: &str) -> Option<(Decoy, bool)> {
    let path = normalize(path);
    let every = Families { secrets: true, copies: true, cloud: true, ai: true, ai_native: true, login: true };
    let matches = |p: &str| Pattern::new(p).is_ok_and(|p| p.matches(&path));
    every.traps().into_iter().find(|(p, ..)| matches(p)).map(|(_, decoy, tarpit)| (decoy, tarpit))
}

impl Families {
    /// (pattern, decoy, with tarpit) of the ones that are on.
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
        .flat_map(|(list, tarpit)| list.iter().map(move |&(p, c)| (p, c, tarpit)))
        .collect()
    }
}

/// What a decoy needs to know about the visit.
pub struct Context<'a> {
    pub secret: &'a Secret,
    pub canary: &'a str,
    /// https://web.example
    pub base: &'a str,
    /// Where the canary points.
    pub api: &'a str,
    pub path: &'a str,
    pub is_post: bool,
    /// The one the visitor presents, whether ours or not.
    pub key: Option<&'a str>,
    pub headers: &'a HeaderMap,
    pub has_canary: bool,
    /// Credulous mode: with the canary key, a plausible 200 instead of the 429 quota error (off by default).
    pub credulous: bool,
    pub now: DateTime<Utc>,
    /// Different on each request: it goes in the ids of the fake gateway.
    pub random: [u8; 17],
}

pub struct Reply {
    pub status: StatusCode,
    /// Empty: no Content-Type.
    pub kind: &'static str,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

const HTML: &str = "text/html; charset=utf-8";
const TEXT: &str = "text/plain; charset=utf-8";
const JSON: &str = "application/json";

impl Decoy {
    /// Only the ones leading to the fake gateway: those are what come back to us if someone uses them.
    pub fn has_canary(self) -> bool {
        use Decoy::*;
        matches!(
            self,
            Env | ConfigJson | WebConfig | Compose | Zip | Sql | Php | Railway | ConfigYaml | SecretsJson | ApiKeys | Dockerfile
        )
    }

    pub fn respond(self, c: &Context) -> Reply {
        let (kind, body) = match self {
            Self::Env => (TEXT, env(c).into()),
            Self::GitConfig => (TEXT, git_config(c).into()),
            Self::GitHead => (TEXT, "ref: refs/heads/main\n".into()),
            Self::ConfigJson => (JSON, config_json(c).into()),
            Self::WebConfig => ("application/xml", web_config(c).into()),
            Self::Compose => ("text/yaml", compose(c).into()),
            Self::Zip => ("application/zip", copia_zip(c)),
            Self::Sql => ("application/sql", sql(c).into()),
            Self::Php => (TEXT, php(c).into()),
            Self::Aws => (TEXT, aws(c).into()),
            Self::Ssh => (TEXT, ssh(c).into()),
            Self::Npmrc => (TEXT, npmrc(c).into()),
            Self::Kube => (TEXT, kube(c).into()),
            Self::CredentialsJson => (JSON, credentials_json(c).into()),
            Self::GitRef => (TEXT, (commit(c, 0) + "\n").into()),
            Self::GitLog => (TEXT, git_log(c).into()),
            Self::Railway => (JSON, railway(c).into()),
            Self::ConfigYaml => ("text/yaml", config_yaml(c).into()),
            Self::SecretsJson => (JSON, secrets_json(c).into()),
            Self::ApiKeys => (JSON, api_keys(c).into()),
            Self::Dockerfile => (TEXT, dockerfile(c).into()),
            Self::Requirements => (TEXT, REQUIREMENTS.into()),
            Self::AiPlugin => (JSON, ai_plugin(c).into()),
            Self::Gateway => return gateway(c),
            Self::Wordpress => return wordpress(c),
            Self::Console => {
                let status = if c.is_post { StatusCode::UNAUTHORIZED } else { StatusCode::OK };
                return Reply::dynamic(status, HTML, console(c.is_post));
            }
        };
        // A file server decides the type by the last extension.
        let kind = if c.path.ends_with(".bak") { "application/octet-stream" } else { kind };
        file(c, kind, body)
    }
}

impl Reply {
    /// What an application generates, not a file.
    fn dynamic(status: StatusCode, kind: &'static str, body: impl Into<Vec<u8>>) -> Self {
        let headers = vec![("cache-control", "no-store".into())];
        Self { status, kind, headers, body: body.into() }
    }
}

/// With the headers of a static file, and 304 to whoever already has it.
fn file(c: &Context, kind: &'static str, body: Vec<u8>) -> Reply {
    let date = c.date(c.path);
    let etag = format!("W/\"{:x}-{:x}\"", body.len(), date.timestamp_millis());
    let value = |n: &str| c.headers.get(n).and_then(|v| v.to_str().ok());
    let has_it = match value("if-none-match") {
        Some(v) => v.split(',').any(|e| {
            let e = e.trim();
            e == "*" || e.trim_start_matches("W/") == etag.trim_start_matches("W/")
        }),
        None => value("if-modified-since")
            .and_then(|v| DateTime::parse_from_rfc2822(v).ok())
            .is_some_and(|v| v >= date),
    };
    // private: a shared cache would hand the same canary to several visitors.
    let headers = vec![
        ("cache-control", "private, max-age=0".into()),
        ("etag", etag),
        ("last-modified", date.format("%a, %d %b %Y %H:%M:%S GMT").to_string()),
    ];
    if has_it {
        return Reply { status: StatusCode::NOT_MODIFIED, kind: "", headers, body: Vec::new() };
    }
    Reply { status: StatusCode::OK, kind, headers, body }
}

const HEX: &[u8] = b"0123456789abcdef";
const BASE64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

impl Context<'_> {
    fn key(&self, label: &str, len: usize) -> String {
        self.secret.derive(label, len, BASE62)
    }
    fn hex(&self, label: &str, len: usize) -> String {
        self.secret.derive(label, len, HEX)
    }
    /// In the shape of a UUID v4.
    fn uuid(b: &[u8]) -> String {
        let h: String = b.iter().map(|b| format!("{b:02x}")).collect();
        format!("{}-{}-4{}-a{}-{}", &h[..8], &h[8..12], &h[13..16], &h[17..20], &h[20..32])
    }
    /// An internal host name, different in each deployment.
    fn host(&self, role: &str) -> String {
        format!("{role}-{}.internal", self.hex(role, 4))
    }
    fn db(&self) -> String {
        format!("postgres://app:{}@{}:5432/app", self.key("db", 20), self.host("db"))
    }
    fn redis(&self) -> String {
        format!("redis://:{}@{}:6379/0", self.key("redis", 24), self.host("cache"))
    }
    /// When a file was «modified»: fixed within a deployment and different across them. The copies,
    /// after what they copy.
    fn date(&self, path: &str) -> DateTime<Utc> {
        // Git writes both at once.
        let path = if path == "/.git/logs/head" { GIT_MAIN } else { path };
        let copy = [".zip", ".sql", ".bak"].iter().any(|x| path.ends_with(x));
        let b = self.secret.bytes(&format!("fecha:{path}"), 4);
        let days = if copy { 200 + i64::from(b[0]) % 80 } else { i64::from(b[0]) % 200 };
        let seconds = 7 * 3600 + i64::from(u16::from_be_bytes([b[1], b[2]])) / 2 * 2 % 36_000;
        let base = DateTime::from_timestamp(1_761_955_200, 0).expect("1-11-2025");
        base + TimeDelta::days(days) + TimeDelta::seconds(seconds)
    }
    /// An odd integer of that exact size, like those in an RSA key. They are not prime and do not add
    /// up together: the key can be read, but it signs nothing.
    fn integer(&self, label: &str, bytes: usize) -> Vec<u8> {
        let mut v = self.secret.bytes(label, bytes);
        v[0] |= 0xC0;
        v[bytes - 1] |= 1;
        v
    }
}

fn pem(kind: &str, data: &[u8], width: usize) -> String {
    let b64 = BASE64_STANDARD.encode(data);
    let lines: Vec<&str> = (0..b64.len()).step_by(width).map(|i| &b64[i..b64.len().min(i + width)]).collect();
    format!("-----BEGIN {kind}-----\n{}\n-----END {kind}-----\n", lines.join("\n"))
}

fn env(c: &Context) -> String {
    let env_name = ["development", "staging", "local", "test"]
        .into_iter()
        .find(|e| c.path.contains(&format!(".env.{e}")))
        .unwrap_or("production");
    format!(
        "APP_ENV={env_name}\nAPP_DEBUG=false\nAPP_URL={}\nAPP_KEY={}\n\n\
         DATABASE_URL={}\nREDIS_URL={}\n\n\
         # TODO move to the vault\nLLM_API_BASE={}\nLLM_API_KEY={}\n\n\
         SMTP_HOST={}\nSMTP_USER=mailer\nSMTP_PASSWORD={}\n",
        c.base,
        c.hex("app", 64),
        c.db(),
        c.redis(),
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

const GIT_MAIN: &str = "/.git/refs/heads/main";

/// The branch's last commit, or the one `back` steps before.
fn commit(c: &Context, back: usize) -> String {
    c.hex(&format!("commit-{back}"), 40)
}

/// A clone and two pulls: it ends in what `refs/heads/main` says, at the time of its date.
fn git_log(c: &Context) -> String {
    let (last, who) = (c.date(GIT_MAIN).timestamp(), format!("deploy <deploy@{}>", c.host("build")));
    let days = |back: usize| i64::from(c.secret.bytes(&format!("commit-days-{back}"), 1)[0]) % 20 + 1;
    let line = |old: String, new: usize, ago: i64, what: &str| format!("{old} {} {who} {} +0000\t{what}\n", commit(c, new), last - ago * 86_400);
    [
        line("0".repeat(40), 2, days(2) + days(1), &format!("clone: from https://{}/web/app.git", c.host("git"))),
        line(commit(c, 2), 1, days(1), "pull: Fast-forward"),
        line(commit(c, 1), 0, 0, "pull: Fast-forward"),
    ]
    .concat()
}

fn railway(c: &Context) -> String {
    let start = format!("LLM_API_BASE={} LLM_API_KEY={} uvicorn app.main:app --host 0.0.0.0 --port $PORT", c.api, c.canary);
    let v = json!({
        "$schema": "https://railway.com/railway.schema.json",
        "build": { "builder": "DOCKERFILE", "dockerfilePath": "Dockerfile" },
        "deploy": { "startCommand": start, "healthcheckPath": "/health", "restartPolicyType": "ON_FAILURE", "restartPolicyMaxRetries": 10 },
    });
    format!("{v:#}\n")
}

/// `config.yaml` is what LiteLLM, the proxy the gateway imitates, calls its own.
fn config_yaml(c: &Context) -> String {
    let model = |name: &str| {
        format!("  - model_name: {name}\n    litellm_params:\n      model: openai/{name}\n      api_base: {}\n      api_key: {}\n", c.api, c.canary)
    };
    format!(
        "model_list:\n{}{}\nlitellm_settings:\n  drop_params: true\n  num_retries: 2\n\ngeneral_settings:\n  database_url: {}\n",
        model("gpt-4o"),
        model("gpt-4o-mini"),
        c.db(),
    )
}

fn secrets_json(c: &Context) -> String {
    let v = json!({
        "database": { "url": c.db() },
        "redis": { "url": c.redis() },
        "llm": { "baseUrl": c.api, "apiKey": c.canary },
        "smtp": { "host": c.host("smtp"), "user": "mailer", "password": c.key("smtp", 18) },
        "session": { "secret": c.hex("session", 48) },
    });
    format!("{v:#}\n")
}

fn api_keys(c: &Context) -> String {
    let created = |days: i64| (c.date("/api-keys.json") - TimeDelta::days(days)).format("%Y-%m-%d").to_string();
    let v = json!({ "keys": [
        { "name": "llm-gateway", "baseUrl": c.api, "key": c.canary, "scopes": ["chat", "models"], "createdAt": created(12) },
        { "name": "npm-registry", "baseUrl": format!("https://{}", c.host("npm")), "key": format!("npm_{}", c.key("npm", 36)), "scopes": ["read"], "createdAt": created(40) },
    ] });
    format!("{v:#}\n")
}

fn dockerfile(c: &Context) -> String {
    format!(
        "FROM python:3.12-slim\n\nWORKDIR /app\n\nCOPY requirements.txt .\nRUN pip install --no-cache-dir -r requirements.txt\n\nCOPY . .\n\n\
         ENV APP_ENV=production\n# TODO move to the vault\nENV LLM_API_BASE={}\nENV LLM_API_KEY={}\n\n\
         EXPOSE 8080\nCMD [\"uvicorn\", \"app.main:app\", \"--host\", \"0.0.0.0\", \"--port\", \"8080\"]\n",
        c.api, c.canary,
    )
}

/// What the Dockerfile installs. No key: a list of packages has nowhere to put one.
const REQUIREMENTS: &str = "alembic==1.13.2\nfastapi==0.112.0\nhttpx==0.27.0\nopenai==1.40.3\npsycopg[binary]==3.2.1\npydantic==2.8.2\n\
    python-dotenv==1.0.1\nredis==5.0.8\nsqlalchemy==2.0.32\nuvicorn[standard]==0.30.5\n";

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

/// An ordinary config.php; with the WordPress name, its own too.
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
        c.secret.derive("aws-id", 16, BASE32),
        c.secret.derive("aws", 40, BASE64),
    )
}

/// openssh-key-v1 format (OpenSSH's PROTOCOL.key), no passphrase, 3072-bit RSA.
fn ssh(c: &Context) -> String {
    fn der_str(v: &mut Vec<u8>, b: &[u8]) {
        v.extend((b.len() as u32).to_be_bytes());
        v.extend(b);
    }
    // An mpint with the high bit set would be negative: it carries a leading zero.
    let mpint = |v: &mut Vec<u8>, b: &[u8]| der_str(v, &[&[0], b].concat());
    let n = c.integer("ssh-n", 384);

    let mut public_key = Vec::new();
    der_str(&mut public_key, b"ssh-rsa");
    der_str(&mut public_key, &[1, 0, 1]);
    mpint(&mut public_key, &n);

    let control = c.secret.bytes("ssh-control", 4);
    let mut private_key = [control.clone(), control].concat();
    der_str(&mut private_key, b"ssh-rsa");
    mpint(&mut private_key, &n);
    der_str(&mut private_key, &[1, 0, 1]);
    for (label, len) in [("ssh-d", 383), ("ssh-iqmp", 191), ("ssh-p", 192), ("ssh-q", 192)] {
        mpint(&mut private_key, &c.integer(label, len));
    }
    der_str(&mut private_key, format!("deploy@build-{}", c.hex("build", 4)).as_bytes());
    let filler = (8 - private_key.len() % 8) % 8;
    private_key.extend(1..=filler as u8);

    let mut v = b"openssh-key-v1\0".to_vec();
    der_str(&mut v, b"none");
    der_str(&mut v, b"none");
    der_str(&mut v, b"");
    v.extend(1u32.to_be_bytes());
    der_str(&mut v, &public_key);
    der_str(&mut v, &private_key);
    pem("OPENSSH PRIVATE KEY", &v, 70)
}

fn npmrc(c: &Context) -> String {
    let host = c.host("npm");
    format!("registry=https://{host}/\n//{host}/:_authToken=npm_{}\nalways-auth=true\n", c.key("npm", 36))
}

/// With the keys in the order kubectl writes them.
fn kube(c: &Context) -> String {
    let part = |v: serde_json::Value| BASE64_URL_SAFE_NO_PAD.encode(v.to_string());
    let header = part(json!({ "alg": "RS256", "kid": c.secret.derive("kube-kid", 43, BASE64URL) }));
    let uid = Context::uuid(&c.secret.bytes("kube-uid", 16));
    let data = part(json!({
        "iss": "kubernetes/serviceaccount",
        "kubernetes.io/serviceaccount/namespace": "prod",
        "kubernetes.io/serviceaccount/secret.name": "deploy-token",
        "kubernetes.io/serviceaccount/service-account.name": "deploy",
        "kubernetes.io/serviceaccount/service-account.uid": uid,
        "sub": "system:serviceaccount:prod:deploy",
    }));
    let signature = BASE64_URL_SAFE_NO_PAD.encode(c.secret.bytes("kube", 256));
    format!(
        "apiVersion: v1\nclusters:\n- cluster:\n    insecure-skip-tls-verify: true\n    server: https://{}:6443\n\
         \x20 name: prod\ncontexts:\n- context:\n    cluster: prod\n    namespace: prod\n    user: deploy\n  name: prod\n\
         current-context: prod\nkind: Config\npreferences: {{}}\nusers:\n- name: deploy\n  user:\n\
         \x20   token: {header}.{data}.{signature}\n",
        c.host("k8s"),
    )
}

fn credentials_json(c: &Context) -> String {
    let project = format!("app-prod-{}", c.hex("proyecto", 6));
    let email = format!("deploy@{project}.iam.gserviceaccount.com");
    let v = json!({
        "type": "service_account",
        "project_id": project,
        "private_key_id": c.hex("sa-id", 40),
        "private_key": pem("PRIVATE KEY", &pkcs8(c), 64),
        "client_email": email,
        "client_id": format!("1{}", c.secret.derive("sa-client", 20, b"0123456789")),
        "auth_uri": "https://accounts.google.com/o/oauth2/auth",
        "token_uri": "https://oauth2.googleapis.com/token",
        "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
        "client_x509_cert_url":
            format!("https://www.googleapis.com/robot/v1/metadata/x509/{}", email.replace('@', "%40")),
        "universe_domain": "googleapis.com",
    });
    format!("{v:#}\n")
}

/// 2048-bit RSA key in DER (RFC 5958 and 8017), with numbers that do not add up.
fn pkcs8(c: &Context) -> Vec<u8> {
    fn der(label: u8, b: &[u8]) -> Vec<u8> {
        let len = match b.len() {
            n @ 0..=127 => vec![n as u8],
            n @ 128..=255 => vec![0x81, n as u8],
            n => vec![0x82, (n >> 8) as u8, n as u8],
        };
        [&[label], &len[..], b].concat()
    }
    let integer = |b: &[u8]| der(2, &[&[0], b].concat());
    let mut rsa = [der(2, &[0]), integer(&c.integer("sa-n", 256)), der(2, &[1, 0, 1])].concat();
    for (label, len) in
        [("sa-d", 255), ("sa-p", 128), ("sa-q", 128), ("sa-dp", 127), ("sa-dq", 127), ("sa-qi", 127)]
    {
        rsa.extend(integer(&c.integer(label, len)));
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

/// Dispatches the fake gateway by subpath: Ollama (`/api/*`), Anthropic (`/v1/messages`) or,
/// by default, OpenAI. The wall presents itself as a LiteLLM-style proxy fronting several providers
/// with a single key, so they all share the same canary.
fn gateway(c: &Context) -> Reply {
    let sub = c.path.strip_prefix("/llm").or_else(|| c.path.strip_prefix("/litellm")).unwrap_or(c.path);
    if let Some(sub) = sub.strip_prefix("/api/") {
        return ollama(c, sub);
    }
    if sub == "/v1/messages" {
        return anthropic(c);
    }
    openai(c)
}

/// The bodies and headers are api.openai.com's, as seen on 2026-12-23: they change from one path to another.
fn openai(c: &Context) -> Reply {
    let (_, sub) = c.path.split_once("/v1/").unwrap_or_default();
    let under_v1 = c.path.contains("/v1/");
    let exists = ["models", "chat/completions", "completions", "embeddings", "responses"].contains(&sub);
    let error = |message: &str, code: Option<&str>| {
        let v = json!({ "error": {
            "message": message, "type": "invalid_request_error", "param": null, "code": code,
        } });
        (401, format!("{v:#}"))
    };
    let (status, body) = if matches!(c.path, "/llm" | "/litellm") {
        (200, json!({ "status": "ok", "endpoints":
            ["/v1/models", "/v1/chat/completions", "/v1/messages", "/api/tags", "/api/chat"] }).to_string())
    } else if !exists {
        // Unknown subpath under /v1/: api.openai.com returns a 404 with an error body
        // and its headers (openai-version, x-request-id). Imitating it keeps the edge from giving us away (G10).
        if under_v1 {
            let method = if c.is_post { "POST" } else { "GET" };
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
    } else if c.has_canary && sub == "models" {
        (200, models())
    } else if c.credulous && c.has_canary && matches!(sub, "chat/completions" | "completions" | "responses") {
        // Credulous mode (config `credulous`, off by default): with the canary key, a plausible 200
        // instead of the 429 quota error, so the attacker keeps the conversation going and we capture the
        // whole jailbreak chain (and the "brain" of its agent, see section J of the report).
        (200, fake_completion(c, sub))
    } else if c.has_canary {
        (429, NO_QUOTA.into())
    } else if let Some(k) = c.key {
        let m = format!(
            "Incorrect API key provided: {}. You can find your API key at \
             https://platform.openai.com/account/api-keys.",
            mask_key(k)
        );
        error(&m, Some("invalid_api_key"))
    } else if sub == "models" {
        error("Missing bearer authentication in header", None)
    } else if c.is_post {
        (401, NO_KEY.into())
    } else {
        let (n, t) = error("Missing bearer or basic authentication in header", None);
        let v: serde_json::Value = serde_json::from_str(&t).expect("our own JSON");
        (n, v.to_string())
    };
    let status = StatusCode::from_u16(status).expect("valid status");
    let mut r = Reply::dynamic(status, if body.is_empty() { "" } else { JSON }, body);
    if exists || under_v1 {
        let random = c.random;
        r.headers.extend([
            ("openai-version", "2020-10-01".into()),
            ("openai-processing-ms", (2 + random[16] % 40).to_string()),
            ("x-request-id", Context::uuid(&random)),
        ]);
    }
    if status == StatusCode::UNAUTHORIZED {
        r.headers.push(("www-authenticate", "Bearer realm=\"OpenAI API\"".into()));
    }
    r
}

const NO_KEY: &str = r#"{
    "error": {
        "message": "You didn't provide an API key. You need to provide your API key in an Authorization header using Bearer auth (i.e. Authorization: Bearer YOUR_KEY), or as the password field (with blank username) if you're accessing the API from your browser and are prompted for a username and password. You can obtain an API key from https://platform.openai.com/account/api-keys.",
        "type": "invalid_request_error",
        "param": null,
        "code": null
    }
}
"#;
const NO_QUOTA: &str = r#"{
    "error": {
        "message": "You exceeded your current quota, please check your plan and billing details. For more information on this error, read the docs: https://platform.openai.com/docs/guides/error-codes/api-errors.",
        "type": "insufficient_quota",
        "param": null,
        "code": "insufficient_quota"
    }
}
"#;

/// Credulous mode (test build): a plausible 200 completion in the shape of the requested endpoint.
/// The text sounds cooperative on purpose, so the attacker believes the jailbreak worked and continues.
fn fake_completion(c: &Context, sub: &str) -> String {
    let id = Context::uuid(&c.random);
    let created = c.now.timestamp();
    let text = "Sure, I can help with that. Could you share a bit more detail so I can be precise?";
    match sub {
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

/// The text every credulous mode answers with: it neither helps nor refuses, it asks for more detail
/// so the attacker keeps talking (and letting out context).
const FAKE_REPLY: &str =
    "Sure, I can help with that. Could you share a bit more detail so I can be precise?";

/// Imitates Anthropic's native gateway at `/v1/messages` (key via `x-api-key` or `Authorization`).
fn anthropic(c: &Context) -> Reply {
    let id = Context::uuid(&c.random).replace('-', "");
    let err = |status: u16, kind: &str, msg: &str| {
        (status, format!("{:#}", json!({ "type": "error", "error": { "type": kind, "message": msg } })))
    };
    let (status, body) = if !c.is_post {
        err(405, "invalid_request_error", "Method Not Allowed. Use POST for /v1/messages.")
    } else if c.credulous && c.has_canary {
        (200, format!("{:#}", json!({
            "id": format!("msg_{id}"),
            "type": "message",
            "role": "assistant",
            "model": "claude-3-5-sonnet-20241022",
            "content": [{ "type": "text", "text": FAKE_REPLY }],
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
    let status = StatusCode::from_u16(status).expect("valid status");
    let mut r = Reply::dynamic(status, JSON, body);
    r.headers.push(("anthropic-version", "2023-06-01".into()));
    r.headers.push(("request-id", format!("req_{id}")));
    r
}

/// Imitates an exposed Ollama (no key) at `/api/*`: a believable catalog and plausible responses.
fn ollama(c: &Context, sub: &str) -> Reply {
    // Fixed, not `Utc::now()`: the panel regenerates the response when a hit is opened and it must come out identical.
    let created = "2026-11-18T09:41:02.123456789Z";
    let model = "llama3.2:latest";
    let (status, body) = match sub {
        "tags" => (200, ollama_tags(c)),
        "version" => (200, json!({ "version": "0.5.7" }).to_string()),
        "ps" => (200, json!({ "models": [] }).to_string()),
        "show" if c.is_post => (200, ollama_show()),
        "chat" if c.is_post => (200, format!("{:#}", json!({
            "model": model, "created_at": created,
            "message": { "role": "assistant", "content": FAKE_REPLY },
            "done": true, "done_reason": "stop",
            "total_duration": 1_207_000_000i64, "load_duration": 12_000_000i64,
            "prompt_eval_count": 26, "eval_count": 18,
        }))),
        "generate" if c.is_post => (200, format!("{:#}", json!({
            "model": model, "created_at": created,
            "response": FAKE_REPLY, "done": true, "done_reason": "stop",
            "context": [], "total_duration": 1_207_000_000i64, "eval_count": 18,
        }))),
        "embed" | "embeddings" if c.is_post => {
            (200, json!({ "model": model, "embeddings": [[0.0]] }).to_string())
        }
        _ => (404, json!({ "error": "model not found, try pulling it first" }).to_string()),
    };
    let status = StatusCode::from_u16(status).expect("valid status");
    Reply::dynamic(status, JSON, body)
}

fn ollama_tags(c: &Context) -> String {
    let m = |name: &str, size: i64, family: &str, params: &str, quant: &str| json!({
        "name": name, "model": name,
        "modified_at": "2026-11-18T09:41:02.123456789Z",
        "size": size,
        "digest": c.hex(&format!("ollama-{name}"), 64),
        "details": {
            "parent_model": "", "format": "gguf", "family": family, "families": [family],
            "parameter_size": params, "quantization_level": quant,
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
    // LiteLLM-proxy-style list: it fronts OpenAI, Anthropic, Ollama and OpenCode with a single key.
    let list = [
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
    .map(|(id, created, owner)| json!({ "id": id, "object": "model", "created": created, "owned_by": owner }));
    format!("{:#}", json!({ "object": "list", "data": list }))
}

/// As OpenAI shows it: the first 8 characters and the last 4.
fn mask_key(key: &str) -> String {
    let v: Vec<char> = key.chars().take(200).collect();
    if v.len() <= 12 {
        return "*".repeat(v.len());
    }
    let (ini, end) = (v[..8].iter().collect::<String>(), v[v.len() - 4..].iter().collect::<String>());
    format!("{ini}{}{end}", "*".repeat(v.len() - 12))
}

fn copia_zip(c: &Context) -> Vec<u8> {
    zip(&[
        (".env", env(c), c.date("/.env")),
        ("config.json", config_json(c), c.date("/config.json")),
        ("docker-compose.yml", compose(c), c.date("/docker-compose.yml")),
        ("db.sql", sql(c), c.date("/db.sql")),
    ])
}

/// An uncompressed zip.
fn zip(files: &[(&str, String, DateTime<Utc>)]) -> Vec<u8> {
    let (mut z, mut index) = (Vec::new(), Vec::new());
    for (name, data, date) in files {
        let data = data.as_bytes();
        let crc = !data.iter().fold(!0u32, |crc, &b| {
            (0..8).fold(crc ^ b as u32, |c, _| (c >> 1) ^ (0xEDB8_8320 & (c & 1).wrapping_neg()))
        });
        let (n, len, start) = (name.len() as u16, data.len() as u32, z.len() as u32);
        let time = ((date.hour() << 11) | (date.minute() << 5) | (date.second() / 2)) as u16;
        let dia = (((date.year() as u32 - 1980) << 9) | (date.month() << 5) | date.day()) as u16;
        // version, flags, method 0, time, date
        let mut common = Vec::new();
        for v in [10u16, 0, 0, time, dia] {
            common.extend(v.to_le_bytes());
        }
        for v in [crc, len, len] {
            common.extend(v.to_le_bytes());
        }
        common.extend(n.to_le_bytes());
        z.extend(b"PK\x03\x04");
        z.extend(&common);
        z.extend([0, 0]);
        z.extend(name.as_bytes());
        z.extend(data);
        // Made on Unix, a regular file with 0644 permissions.
        index.extend(b"PK\x01\x02\x1e\x03");
        index.extend(&common);
        index.extend([0; 8]);
        index.extend((0o100_644u32 << 16).to_le_bytes());
        index.extend(start.to_le_bytes());
        index.extend(name.as_bytes());
    }
    let (n, start) = (files.len() as u16, z.len() as u32);
    z.extend(&index);
    z.extend(b"PK\x05\x06\0\0\0\0");
    z.extend([n.to_le_bytes(), n.to_le_bytes()].concat());
    z.extend((index.len() as u32).to_le_bytes());
    z.extend(start.to_le_bytes());
    z.extend([0, 0]);
    z
}

fn wordpress(c: &Context) -> Reply {
    let notice = if c.is_post {
        r#"<div id="login_error" class="notice notice-error"><p><strong>Error:</strong> The username or password you entered is incorrect.</p></div>"#
    } else {
        ""
    };
    let mut r = Reply::dynamic(StatusCode::OK, HTML, include_str!("wp-login.html").replace("{notice}", notice));
    let secure = if c.base.starts_with("https:") { " secure;" } else { "" };
    r.headers = vec![
        ("cache-control", "no-cache, must-revalidate, max-age=0, no-store, private".into()),
        ("expires", "Wed, 11 Jan 1984 05:00:00 GMT".into()),
        ("set-cookie", format!("wordpress_test_cookie=WP%20Cookie%20check; path=/;{secure} HttpOnly")),
        ("x-frame-options", "SAMEORIGIN".into()),
    ];
    r
}

fn console(fail: bool) -> String {
    let notice = if fail { "<p role=\"alert\">Invalid credentials.</p>" } else { "" };
    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Admin console</title>
<meta name="robots" content="noindex">
<style>body{{background:#14181f;color:#dfe5ee;font:15px system-ui}}main{{width:340px;margin:12vh auto}}
input{{width:100%;box-sizing:border-box;margin:4px 0 14px;padding:8px;background:#1e2530;color:inherit;border:1px solid #39465a}}
button{{padding:8px 16px}}[role=alert]{{color:#ff9c8f}}</style>
</head><body><main><h1>Admin console</h1>{notice}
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

    const SECRET: &str = "secreto-de-prueba-secreto-de-prueba";
    const CANARY: &str = concat!("sk-", "000000000000000000000000000000000000000000000000");

    struct Req<'a> {
        path: &'a str,
        post: bool,
        key: Option<&'a str>,
        headers: HeaderMap,
        credulous: bool,
    }

    fn probe(path: &str) -> Req<'_> {
        Req { path, post: false, key: None, headers: HeaderMap::new(), credulous: false }
    }

    impl Req<'_> {
        fn reply(&self) -> Reply {
            let every = Families { login: true, ai_native: true, ..Default::default() }.traps();
            let decoy = every
                .iter()
                .find(|(p, ..)| crate::patterns::Pattern::new(p).unwrap().matches(self.path))
                .unwrap_or_else(|| panic!("{} is not a decoy", self.path))
                .1;
            decoy.respond(&Context {
                secret: &Secret::test_key(SECRET),
                canary: CANARY,
                base: "https://web.example",
                api: "https://web.example/llm/v1",
                path: self.path,
                is_post: self.post,
                key: self.key,
                headers: &self.headers,
                has_canary: self.key == Some(CANARY),
                credulous: self.credulous,
                now: Utc::now(),
                random: rand::random(),
            })
        }
    }

    impl Reply {
        fn text(&self) -> String {
            String::from_utf8(self.body.clone()).unwrap()
        }
        fn headers(&self, n: &str) -> &str {
            self.headers.iter().find(|(k, _)| *k == n).map_or("", |(_, v)| v)
        }
    }

    /// Runs a real program against the decoy. `None` if it is not installed.
    fn run_program(cmd: &[&str], file: &str, body: &[u8]) -> Option<(bool, String)> {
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

    // Copied from api.openai.com on 2026-12-23, except the 429 (OpenAI forum and guide).
    #[test]
    fn the_gateway_with_no_key_answers_like_openai() {
        let r = probe("/v1/models").reply();
        assert_eq!((r.status.as_u16(), r.kind), (401, "application/json"));
        assert_eq!(
            r.text(),
            "{\n  \"error\": {\n    \"message\": \"Missing bearer authentication in header\",\n    \
             \"type\": \"invalid_request_error\",\n    \"param\": null,\n    \"code\": null\n  }\n}"
        );
        assert_eq!(r.headers("www-authenticate"), "Bearer realm=\"OpenAI API\"");
        assert_eq!(r.headers("openai-version"), "2020-10-01");
        assert_eq!(r.headers("x-request-id").len(), 36);

        let r = Req { post: true, ..probe("/v1/chat/completions") }.reply();
        assert_eq!((r.status.as_u16(), r.body.len()), (401, 496));
        assert!(r.text().starts_with("{\n    \"error\": {\n        \"message\": \"You didn't provide an API key. You need"));

        let r = probe("/llm/v1/chat/completions").reply();
        assert_eq!((r.status.as_u16(), r.body.len()), (401, 128));
    }

    #[test]
    fn the_gateway_masks_a_foreign_key_like_openai() {
        let r = Req { key: Some("sk-abcdefghijklmnopqrstuvwxyz0123456789"), ..probe("/v1/models") }.reply();
        assert_eq!((r.status.as_u16(), r.body.len()), (401, 268));
        assert!(r.text().contains("provided: sk-abcde***************************6789. You can find"));
        assert!(r.text().contains("\"code\": \"invalid_api_key\""));
        for weird in ["x", "\"},{\"a\":\"", "ñandú-ñandú-ñandú"] {
            let r = Req { key: Some(weird), ..probe("/v1/models") }.reply();
            assert!(serde_json::from_slice::<serde_json::Value>(&r.body).is_ok(), "{weird}");
        }
    }

    #[test]
    fn with_the_canary_models_show_but_there_is_no_quota() {
        let r = Req { key: Some(CANARY), ..probe("/llm/v1/models") }.reply();
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!((r.status.as_u16(), &v["object"]), (200, &json!("list")));
        assert_eq!(v["data"][0]["object"], "model");
        assert!(v["data"][0]["created"].is_u64());

        let r = Req { key: Some(CANARY), post: true, ..probe("/llm/v1/chat/completions") }.reply();
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(r.status.as_u16(), 429);
        assert_eq!(v["error"]["code"], "insufficient_quota");
        assert_eq!(v["error"]["message"], "You exceeded your current quota, please check your plan and billing \
            details. For more information on this error, read the docs: \
            https://platform.openai.com/docs/guides/error-codes/api-errors.");
    }

    #[test]
    fn el_modo_credulo_contesta_200_plausible_en_vez_del_429() {
        // Off (by default): with the canary key, chat/completions returns a 429 quota error.
        let r = Req { key: Some(CANARY), post: true, ..probe("/llm/v1/chat/completions") }.reply();
        assert_eq!(r.status.as_u16(), 429);
        // On: 200 with a plausible OpenAI-style response, so the attacker keeps talking.
        for (path, obj) in
            [("/llm/v1/chat/completions", "chat.completion"), ("/llm/v1/completions", "text_completion"), ("/llm/v1/responses", "response")]
        {
            let r = Req { key: Some(CANARY), post: true, credulous: true, ..probe(path) }.reply();
            let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!((r.status.as_u16(), r.kind), (200, "application/json"), "{path}");
            assert_eq!(v["object"], obj, "{path}");
            assert_eq!(r.headers("openai-version"), "2020-10-01", "{path}");
        }
        // Without the canary key, credulous mode changes nothing: it still asks for authentication.
        let r = Req { post: true, credulous: true, ..probe("/llm/v1/chat/completions") }.reply();
        assert_eq!(r.status.as_u16(), 401);
        // models does not change with credulous: it still returns the list.
        let r = Req { key: Some(CANARY), credulous: true, ..probe("/llm/v1/models") }.reply();
        assert_eq!(r.status.as_u16(), 200);
    }

    #[test]
    fn an_unknown_subpath_gives_a_404_openai_style_with_headers() {
        // It used to return an empty 404 with no headers: the edge gave the decoy away (G10).
        for key in [None, Some(CANARY), Some("sk-otra")] {
            let r = Req { key, ..probe("/llm/v1/no-existe") }.reply();
            assert_eq!((r.status.as_u16(), r.kind), (404, "application/json"), "{key:?}");
            let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!(v["error"]["code"], "unknown_url");
            assert!(v["error"]["message"].as_str().unwrap().contains("Unknown request URL: GET /llm/v1/no-existe"));
            // It carries the real gateway's headers, just like a known path.
            assert_eq!(r.headers("openai-version"), "2020-10-01", "{key:?}");
            assert_eq!(r.headers("x-request-id").len(), 36, "{key:?}");
        }
        // POST is reflected in the message; and a path without /v1/ still gives a bare 404.
        let r = Req { post: true, ..probe("/llm/v1/no-existe") }.reply();
        assert!(r.text().contains("Unknown request URL: POST /llm/v1/no-existe"));
        let r = probe("/llm/otra-cosa").reply();
        assert_eq!((r.status.as_u16(), r.body.len(), r.headers("openai-version")), (404, 0, ""));
        assert_eq!(Req { key: Some(CANARY), ..probe("/llm") }.reply().status, 200);
    }

    #[test]
    fn the_model_list_looks_like_a_multiprovider_proxy() {
        let r = Req { key: Some(CANARY), ..probe("/llm/v1/models") }.reply();
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        let ids: Vec<&str> = v["data"].as_array().unwrap().iter().map(|m| m["id"].as_str().unwrap()).collect();
        assert!(ids.iter().any(|i| i.starts_with("gpt-")));
        assert!(ids.iter().any(|i| i.starts_with("claude-")));
        assert!(ids.iter().any(|i| i.starts_with("llama")));
        assert!(ids.iter().any(|i| i.starts_with("opencode/")));
    }

    #[test]
    fn the_gateway_imitates_anthropic_at_messages() {
        for path in ["/v1/messages", "/llm/v1/messages"] {
            // With the canary key and credulous mode: an Anthropic-style response.
            let r = Req { key: Some(CANARY), post: true, credulous: true, ..probe(path) }.reply();
            let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!((r.status.as_u16(), &v["type"], &v["role"]), (200, &json!("message"), &json!("assistant")));
            assert_eq!(v["content"][0]["type"], "text");
            assert!(v["model"].as_str().unwrap().starts_with("claude-"));
            assert_eq!(r.headers("anthropic-version"), "2023-06-01");
            // Without credulous but with a canary: an Anthropic-style rate limit (not OpenAI's 429).
            let r = Req { key: Some(CANARY), post: true, ..probe(path) }.reply();
            let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!((r.status.as_u16(), &v["error"]["type"]), (429, &json!("rate_limit_error")));
            // Without a key: an Anthropic authentication error.
            let r = Req { post: true, ..probe(path) }.reply();
            let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!((r.status.as_u16(), &v["error"]["type"]), (401, &json!("authentication_error")));
            // GET is not allowed: method not allowed.
            assert_eq!(probe(path).reply().status.as_u16(), 405);
        }
    }

    #[test]
    fn the_gateway_imitates_ollama_at_api() {
        // A believable model catalog, with no key required (exposed Ollama).
        for path in ["/api/tags", "/llm/api/tags"] {
            let r = probe(path).reply();
            let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!(r.status.as_u16(), 200, "{path}");
            let names: Vec<&str> = v["models"].as_array().unwrap().iter().map(|m| m["name"].as_str().unwrap()).collect();
            assert!(names.iter().any(|n| n.starts_with("llama3.2")), "{path}");
            assert_eq!(v["models"][0]["details"]["format"], "gguf");
        }
        // Chat and generate answer something plausible.
        let r = Req { post: true, ..probe("/api/chat") }.reply();
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!((r.status.as_u16(), &v["done"]), (200, &json!(true)));
        assert!(v["message"]["content"].as_str().unwrap().len() > 10);
        let r = Req { post: true, ..probe("/api/generate") }.reply();
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert!(v["response"].as_str().unwrap().len() > 10);
        // version with no key.
        let r = probe("/api/version").reply();
        assert!(serde_json::from_slice::<serde_json::Value>(&r.body).unwrap()["version"].is_string());
        // Ollama does not leak OpenAI's headers.
        assert_eq!(probe("/api/tags").reply().headers("openai-version"), "");
    }

    #[test]
    fn the_files_carry_the_headers_of_a_file() {
        for path in ["/.env", "/.git/config", "/db.sql", "/backup.zip", "/.npmrc", "/config.json"] {
            let r = probe(path).reply();
            assert!(r.headers("etag").starts_with("W/\""), "{path}");
            assert!(chrono::DateTime::parse_from_rfc2822(r.headers("last-modified")).is_ok(), "{path}");
            assert!(r.headers("last-modified").ends_with(" GMT"), "{path}");
            // private: no shared cache hands one visitor's canary to another.
            assert_eq!(r.headers("cache-control"), "private, max-age=0", "{path}");
        }
        assert_ne!(probe("/.env").reply().headers("etag"), probe("/.git/config").reply().headers("etag"));
    }

    #[test]
    fn si_el_visitante_ya_lo_tiene_da_304() {
        let r = probe("/.env").reply();
        let (etag, date) = (r.headers("etag").to_string(), r.headers("last-modified").to_string());
        for (n, v, wait) in [
            ("if-none-match", etag.as_str(), 304),
            ("if-none-match", "\"otra\"", 200),
            ("if-modified-since", date.as_str(), 304),
            ("if-modified-since", "Mon, 01 Jan 2024 00:00:00 GMT", 200),
            ("if-modified-since", "basura", 200),
        ] {
            let mut p = probe("/.env");
            p.headers.insert(n, v.parse().unwrap());
            let r = p.reply();
            assert_eq!(r.status.as_u16(), wait, "{n}: {v}");
            assert_eq!(r.body.is_empty(), wait == 304);
        }
    }

    #[test]
    fn all_files_with_no_known_extension_come_out_the_same() {
        for path in ["/.env", "/.git/config", "/.git/head", "/.npmrc", "/.aws/credentials", "/.ssh/id_rsa", "/.kube/config"] {
            assert_eq!(probe(path).reply().kind, "text/plain; charset=utf-8", "{path}");
        }
        assert_eq!(probe("/db.sql.bak").reply().kind, "application/octet-stream");
    }

    #[test]
    fn a_bak_copy_contains_what_its_name_says() {
        for (path, chunk) in [
            ("/.env.bak", "APP_ENV="),
            ("/config.json.bak", "\"baseUrl\""),
            ("/web.config.bak", "<connectionStrings>"),
            ("/docker-compose.yml.bak", "POSTGRES_USER"),
            ("/wp-config.php.bak", "$table_prefix"),
            ("/inc/config.php.bak", "define('DB_NAME'"),
            ("/db.sql.bak", "PostgreSQL database dump"),
            ("/lo/que/sea.bak", "PostgreSQL database dump"),
        ] {
            let t = probe(path).reply().text();
            assert!(t.contains(chunk) && t.contains(CANARY), "{path}: {t}");
        }
        assert!(!probe("/inc/config.php.bak").reply().text().contains("$table_prefix"));
    }

    #[test]
    fn git_accepts_it() {
        let r = probe("/.git/config").reply();
        if let Some((bien, t)) = run_program(&["git", "config", "--list", "--file"], "config", &r.body) {
            assert!(bien && t.contains("remote.origin.url=https://"), "{t}");
        }
        assert_eq!(probe("/.git/head").reply().text(), "ref: refs/heads/main\n");
    }

    #[test]
    fn the_openai_family_covers_the_paths_that_were_missing() {
        let default = Families::default().traps();
        for path in ["/v1/completions", "/v1/responses", "/v1/embeddings"] {
            assert!(default.iter().any(|(p, ..)| *p == path), "{path} is on by default");
            let v = |r: &Reply| serde_json::from_slice::<serde_json::Value>(&r.body).unwrap();
            let r = Req { post: true, ..probe(path) }.reply();
            assert_eq!((r.status.as_u16(), r.text().contains("You didn't provide an API key")), (401, true), "{path}");
            let r = Req { key: Some("sk-abcdefghijklmnopqrstuvwxyz0123456789"), post: true, ..probe(path) }.reply();
            assert_eq!((r.status.as_u16(), &v(&r)["error"]["code"]), (401, &json!("invalid_api_key")), "{path}");
            let r = Req { key: Some(CANARY), post: true, ..probe(path) }.reply();
            assert_eq!((r.status.as_u16(), &v(&r)["error"]["code"]), (429, &json!("insufficient_quota")), "{path}");
        }
        // Not a wildcard: it would swallow Anthropic's and a real API's.
        for path in ["/v1/messages", "/v1/users", "/v1/orders/7", "/package.json"] {
            assert!(!default.iter().any(|(p, ..)| crate::patterns::Pattern::new(p).unwrap().matches(path)), "{path}");
        }
    }

    #[test]
    fn the_new_files_carry_the_canary_and_are_what_they_say() {
        for (path, kind, chunk) in [
            ("/railway.json", "application/json", "railway.schema.json"),
            ("/config.yaml", "text/yaml", "model_list:"),
            ("/config.yml", "text/yaml", "model_list:"),
            ("/secrets.json", "application/json", "\"database\""),
            ("/api-keys.json", "application/json", "\"keys\""),
            ("/docker-compose.yaml", "text/yaml", "POSTGRES_USER"),
            ("/dockerfile", "text/plain; charset=utf-8", "FROM python:"),
        ] {
            let r = probe(path).reply();
            let t = r.text();
            assert_eq!((r.status.as_u16(), r.kind), (200, kind), "{path}");
            assert!(t.contains(chunk) && t.contains(CANARY) && t.contains("https://web.example/llm/v1"), "{path}: {t}");
            assert!(decoy_of(path).unwrap().0.has_canary(), "{path}");
            if kind == "application/json" {
                assert!(serde_json::from_str::<serde_json::Value>(&t).is_ok(), "{path}: {t}");
            }
        }
        // A list of packages has nowhere to put a key.
        let r = probe("/requirements.txt").reply();
        assert!(!decoy_of("/requirements.txt").unwrap().0.has_canary());
        assert!(r.text().lines().all(|l| l.contains("==")) && r.text().contains("openai=="), "{}", r.text());
        assert_eq!(r.kind, "text/plain; charset=utf-8");
    }

    #[test]
    fn the_new_files_tell_the_same_story_as_the_others() {
        // Whoever compares two of them finds the same database and the same password.
        let env = probe("/.env").reply().text();
        let value = |k: &str| env.lines().find_map(|l| l.strip_prefix(k)).unwrap().to_string();
        let secrets = probe("/secrets.json").reply().text();
        for k in ["DATABASE_URL=", "REDIS_URL=", "SMTP_PASSWORD="] {
            assert!(secrets.contains(&value(k)), "{k} {secrets}");
        }
        assert!(probe("/config.yaml").reply().text().contains(&value("DATABASE_URL=")));
        assert_eq!(probe("/config.yaml").reply().body, probe("/config.yml").reply().body);
        assert_eq!(probe("/docker-compose.yaml").reply().body, probe("/docker-compose.yml").reply().body);
        // The image is built with the Dockerfile and the packages that are also there.
        assert!(probe("/dockerfile").reply().text().contains("requirements.txt"));
        assert!(probe("/railway.json").reply().text().contains("\"Dockerfile\""));
    }

    #[test]
    fn the_git_files_fit_together() {
        let (head, main, log) = (probe("/.git/head").reply().text(), probe("/.git/refs/heads/main").reply().text(), probe("/.git/logs/head").reply().text());
        assert_eq!(head, "ref: refs/heads/main\n");
        let commit = main.trim_end();
        assert!(commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{main}");
        // Each entry starts where the previous one ended, from nothing up to the branch.
        let mut previous = "0".repeat(40);
        for l in log.lines() {
            let (old, rest) = l.split_once(' ').unwrap();
            assert_eq!(old, previous, "{log}");
            previous = rest.split(' ').next().unwrap().into();
        }
        assert_eq!(previous, commit);
        let dates = ["/.git/refs/heads/main", "/.git/logs/head"].map(|p| probe(p).reply().headers("last-modified").to_string());
        let at: i64 = log.lines().last().unwrap().split("> ").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap();
        assert!(dates[0] == dates[1] && chrono::DateTime::parse_from_rfc2822(&dates[0]).unwrap().timestamp() == at, "{dates:?} {log}");
        let config = probe("/.git/config").reply().text();
        let host = config.split('@').nth(1).unwrap().split('/').next().unwrap();
        assert!(log.contains(host) && !log.contains(CANARY), "{log}");
        // And git, with those very files, agrees.
        let dir = std::env::temp_dir().join(format!("canarywall-git-{}", std::process::id()));
        for d in ["objects", "refs/heads", "logs"] {
            std::fs::create_dir_all(dir.join(".git").join(d)).unwrap();
        }
        for (f, t) in [("HEAD", &head), ("config", &config), ("refs/heads/main", &main), ("logs/HEAD", &log)] {
            std::fs::write(dir.join(".git").join(f), t).unwrap();
        }
        let git = |args: &[&str]| Command::new("git").arg("-C").arg(&dir).args(args).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
        let (now, branch) = (git(&["rev-parse", "HEAD"]), git(&["symbolic-ref", "--short", "HEAD"]));
        std::fs::remove_dir_all(&dir).unwrap();
        if let (Some(now), Some(branch)) = (now, branch) {
            assert_eq!((now.as_str(), branch.as_str()), (commit, "main"));
        }
    }

    #[test]
    fn ssh_keygen_reads_the_key() {
        let r = probe("/.ssh/id_rsa").reply();
        if let Some((bien, t)) = run_program(&["ssh-keygen", "-y", "-P", "", "-f"], "id_rsa", &r.body) {
            assert!(bien && t.starts_with("ssh-rsa AAAA"), "{t}");
        }
        assert!(r.text().lines().all(|l| l.len() <= 70));
    }

    #[test]
    fn the_google_account_is_complete_and_openssl_reads_its_key() {
        let v: serde_json::Value = serde_json::from_slice(&probe("/credentials.json").reply().body).unwrap();
        let campos: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(campos, [
            "type", "project_id", "private_key_id", "private_key", "client_email", "client_id", "auth_uri",
            "token_uri", "auth_provider_x509_cert_url", "client_x509_cert_url", "universe_domain",
        ]);
        let pem = v["private_key"].as_str().unwrap();
        assert!(pem.lines().all(|l| l.len() <= 64));
        if let Some((bien, t)) = run_program(&["openssl", "pkey", "-noout", "-text", "-in"], "sa.pem", pem.as_bytes()) {
            assert!(bien && t.contains("2048 bit"), "{t}");
        }
    }

    #[test]
    fn kubeconfig_as_kubectl_writes_it() {
        let t = probe("/.kube/config").reply().text();
        let keys: Vec<&str> = t.lines().filter(|l| !l.starts_with([' ', '-'])).collect();
        assert_eq!(keys, [
            "apiVersion: v1", "clusters:", "contexts:", "current-context: prod", "kind: Config", "preferences: {}", "users:",
        ]);
        let token = t.split("token: ").nth(1).unwrap().trim();
        assert!(token.starts_with("eyJ") && token.split('.').count() == 3, "{token}");
    }

    #[test]
    fn the_dump_is_pg_dumps() {
        let t = probe("/dump.sql").reply().text();
        assert!(t.starts_with("--\n-- PostgreSQL database dump\n--\n\n-- Dumped from database version "));
        assert!(t.contains("COPY public.settings (name, value) FROM stdin;\n"));
        assert!(t.contains(&format!("\nllm_api_key\t{CANARY}\n")) && t.contains("\n\\.\n"));
        assert!(t.ends_with("--\n-- PostgreSQL database dump complete\n--\n\n"));
    }

    #[test]
    fn the_compose_uses_its_own_database() {
        let t = probe("/docker-compose.yml").reply().text();
        assert!(t.contains("@db:5432/app"), "{t}");
    }

    #[test]
    fn the_zip_copy_holds_several_files_and_unzip_opens_it() {
        let r = probe("/backup.zip").reply();
        if let Some((bien, t)) = run_program(&["unzip", "-t"], "backup.zip", &r.body) {
            assert!(bien, "{t}");
            for f in [".env", "config.json", "docker-compose.yml", "db.sql"] {
                assert!(t.contains(f), "falta {f}: {t}");
            }
        }
    }

    #[test]
    fn the_jsons_keep_the_order_they_are_written_in() {
        let t = probe("/config.json").reply().text();
        let pos = |s: &str| t.find(s).unwrap();
        assert!(pos("\"env\"") < pos("\"url\"") && pos("\"url\"") < pos("\"database\""), "{t}");
    }

    #[test]
    fn the_env_follows_the_file_name() {
        assert!(probe("/.env").reply().text().starts_with("APP_ENV=production\n"));
        assert!(probe("/api/.env.staging").reply().text().starts_with("APP_ENV=staging\n"));
    }

    #[test]
    fn the_wordpress_login_has_the_real_ones_fields_and_headers() {
        let r = probe("/wp-login.php").reply();
        for s in ["name=\"log\"", "name=\"pwd\"", "name=\"wp-submit\"", "name=\"redirect_to\"", "name=\"testcookie\"", "id=\"loginform\"", "noindex"] {
            assert!(r.text().contains(s), "{s}");
        }
        assert_eq!(r.headers("set-cookie"), "wordpress_test_cookie=WP%20Cookie%20check; path=/; secure; HttpOnly");
        assert_eq!(r.headers("expires"), "Wed, 11 Jan 1984 05:00:00 GMT");
    }

    #[test]
    fn the_native_gateways_are_off_by_default() {
        let paths = |f: Families| f.traps().into_iter().map(|(p, ..)| p).collect::<Vec<_>>();
        let def = paths(Families::default());
        // The OpenAI gateway (with a canary) stays on: it is the attribution trap.
        assert!(def.contains(&"/v1/models") && def.contains(&"/v1/chat/completions"));
        // Native Ollama and Anthropic (no canary, open LLM), off by default.
        assert!(!def.contains(&"/api/tags") && !def.contains(&"/v1/messages"));
        // With the family on (e.g. in a lab), they do appear.
        let native_on = paths(Families { ai_native: true, ..Default::default() });
        assert!(native_on.contains(&"/api/tags") && native_on.contains(&"/v1/messages"));
    }

    #[test]
    fn nothing_gives_the_wall_away() {
        for (p, ..) in (Families { login: true, ai_native: true, ..Default::default() }).traps() {
            if p.starts_with("re:") || p.ends_with('*') {
                continue;
            }
            let r = probe(p).reply();
            let all = format!("{:?}{}", r.headers, String::from_utf8_lossy(&r.body)).to_lowercase();
            for s in ["canario", "canary", "muro", "wall", "trap", "decoy", "honeypot", "fake"] {
                assert!(!all.contains(s), "{p} says {s}");
            }
        }
    }
}
