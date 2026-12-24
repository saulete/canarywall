//! The running configuration, reported for the panel. Read-only.
//!
//! It comes from the already-loaded `Config`, not from a hand-written copy: if someone adds a setting and does not
//! report it here, a test fails. Secrets never arrive: on serialization, only whether they are set remains.

use std::{collections::HashSet, time::Duration};

use chrono::{DateTime, Utc};
use serde::Serializer;
use serde_json::{json, Value};

use crate::{
    canary::VALIDITY,
    catalog,
    panel::{Bilingual, EN},
    patterns::Pattern,
    prompts,
    traps::ALIVE,
    Config, ALLOWED,
};

/// Of a secret, only whether it is set.
pub fn is_set<S: Serializer>(secret: &Option<String>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_bool(secret.as_ref().is_some_and(|x| !x.trim().is_empty()))
}

/// A URL may carry a username and password.
pub fn without_key<S: Serializer>(url: &str, s: S) -> Result<S::Ok, S::Error> {
    match reqwest::Url::parse(url) {
        Ok(mut u) if u.password().is_some() || !u.username().is_empty() => {
            let _ = (u.set_username(""), u.set_password(None));
            s.serialize_str(u.as_str())
        }
        Ok(_) => s.serialize_str(url),
        Err(_) => s.serialize_str(""),
    }
}

/// Where each setting came from: the file, a variable or the default value.
#[derive(Debug, Default)]
pub struct Provenance {
    pub file: String,
    /// Those written in the file, such as `log.max_events`. Without their values.
    written: HashSet<String>,
    /// (setting, the variable that set it)
    variables: Vec<(&'static str, &'static str)>,
}

impl Provenance {
    pub fn new(file: &str, table: &toml::Table) -> Self {
        let mut written = HashSet::new();
        for (k, v) in table {
            match v {
                toml::Value::Table(t) => written.extend(t.keys().map(|h| format!("{k}.{h}"))),
                _ => _ = written.insert(k.clone()),
            }
        }
        Self { file: file.into(), written, variables: Vec::new() }
    }

    pub fn variable(&mut self, setting: &'static str, name: &'static str) {
        self.variables.push((setting, name));
    }

    fn set_by(&self, setting: &str) -> Option<&'static str> {
        self.variables.iter().find(|(a, _)| *a == setting).map(|(_, v)| *v)
    }

    fn source(&self, setting: &str) -> &'static str {
        match () {
            _ if self.set_by(setting).is_some() => "variable",
            _ if self.written.contains(setting) => "file",
            _ => "default",
        }
    }

    pub fn whence(&self, setting: &str) -> String {
        let in_file = match setting.split_once('.') {
            Some((section, key)) => format!("{} → [{section}] {key}", self.file),
            None => format!("{} → {setting}", self.file),
        };
        // Secrets are better in a variable than written in the repo.
        let better = match setting {
            "origin.secret" => Some("CANARYWALL_ORIGIN_SECRET"),
            "alert.webhook" => Some("CANARYWALL_ALERT_WEBHOOK"),
            _ => None,
        };
        match self.set_by(setting).or(better.filter(|_| !self.written.contains(setting))) {
            // From PORT, only the port is taken.
            Some("PORT") => format!("{in_file} · variable PORT"),
            Some(v) => format!("variable {v}"),
            None => in_file,
        }
    }
}

struct Setting {
    /// Where it is in the `Config`. With a leading =, something fixed in the code.
    path: &'static str,
    name: Bilingual,
    /// After a number or, if it is a yes/no, what is said when it is yes.
    unit: Bilingual,
    /// What is said when it is zero, empty or no.
    empty: Bilingual,
}

const fn a(path: &'static str, name: Bilingual, unit: Bilingual, empty: Bilingual) -> Setting {
    Setting { path, name, unit, empty }
}

const NONE: Bilingual = ["", ""];
const SECONDS: Bilingual = ["segundos", "seconds"];
const BYTES: Bilingual = ["bytes", "bytes"];
const HOURS: Bilingual = ["horas", "hours"];

/// The decoy families, in panel order.
pub const FAMILIES: [(&str, Bilingual); 6] = [
    ("secrets", ["Ficheros con claves", "Files with keys"]),
    ("copies", ["Copias y volcados", "Backups and dumps"]),
    ("cloud", ["Nube y servidores", "Cloud and servers"]),
    ("ai", ["Falso gateway de IA", "Fake AI gateway"]),
    ("ai_native", ["Ollama/Anthropic nativos", "Native Ollama/Anthropic"]),
    ("login", ["Formularios de acceso", "Login forms"]),
];

/// Each section begins at the named setting.
const SECTIONS: [(&str, Bilingual); 6] = [
    ("origin.secret_header", ["Quién es el visitante", "Who the visitor is"]),
    ("log.personal_data_days", ["Registro y datos personales", "Log and personal data"]),
    ("secret", ["Canarios y alerta", "Canaries and alert"]),
    ("capture.prompts", ["Captura de prompts", "Prompt capture"]),
    ("ratelimit.per_minute", ["Límites y tiempos", "Limits and timings"]),
    ("upstream", ["Web y red", "Site and network"]),
];

const SETTINGS: &[Setting] = &[
    a("origin.secret_header", ["Cabecera de confianza", "Trusted header"], NONE, NONE),
    a("origin.secret", ["Valor de esa cabecera", "Value of that header"], ["puesto", "set"], ["sin poner", "not set"]),
    a("origin.sources", ["De dónde sale la IP, por orden", "Where the IP comes from, in order"], NONE, ["la conexión", "the connection"]),
    a("origin.xff_hops", ["Proxies que añaden X-Forwarded-For", "Proxies that add X-Forwarded-For"], NONE, NONE),
    a("log.personal_data_days", ["Se borran IP y navegador a los", "IP and user agent are deleted after"], ["días", "days"], ["no se guardan", "they are not stored"]),
    a("log.max_events", ["Toques que se conservan", "Hits kept"], NONE, NONE),
    a("log.file", ["Fichero del registro", "Log file"], NONE, NONE),
    a("secret", ["Firma de los canarios", "Canary signature"], NONE, NONE),
    a("=validity", ["Cada visitante ve la misma clave", "Each visitor gets the same key for"], HOURS,
        ["no: sin guardar IP, cada toque lleva una distinta", "no: without storing IPs, every hit gets a different one"]),
    a("alert.webhook", ["Aviso por webhook", "Webhook alert"], ["puesto", "set"],
        ["apagado: la alerta sale solo en los logs", "off: the alert only goes to the logs"]),
    a("alert.every_minutes", ["Espera entre avisos de un mismo canario", "Wait between alerts for the same canary"], ["minutos", "minutes"], ["ninguna", "none"]),
    a("capture.prompts", ["Guardar lo que escriben en el falso gateway", "Store what is written to the fake gateway"], ["encendida", "on"], ["apagada", "off"]),
    a("capture.max_read_bytes", ["Se lee de cada petición, como mucho", "Read from each request, at most"], BYTES, NONE),
    a("capture.max_stored_bytes", ["Se guarda de cada una, como mucho", "Stored from each one, at most"], BYTES, NONE),
    a("capture.max_prompts", ["Prompts que se conservan", "Prompts kept"], NONE, NONE),
    a("capture.file", ["Fichero de los prompts", "Prompts file"], NONE, NONE),
    a("credulous", ["Modo crédulo: 200 falso en vez del 429 de cuota", "Credulous mode: fake 200 instead of the quota 429"], ["encendido", "on"], ["apagado", "off"]),
    a("=prompts_minute", ["Prompts nuevos por minuto", "New prompts per minute"], NONE, NONE),
    a("=prompts_at_once", ["Peticiones que se leen a la vez", "Requests read at once"], NONE, NONE),
    a("=prompts_wait", ["Espera a que llegue el texto", "Wait for the text to arrive"], SECONDS, NONE),
    a("ratelimit.per_minute", ["Peticiones por minuto y por IP", "Requests per minute and per IP"], NONE, ["sin límite", "no limit"]),
    a("ratelimit.verified_bot_header", ["Bots exentos de ese límite, por la cabecera", "Bots exempt from that limit, by header"], NONE, ["ninguno", "none"]),
    a("probe.cache_seconds", ["Se recuerda que una ruta da 404", "A route's 404 is remembered for"], SECONDS, ["nunca", "never"]),
    a("=alive", ["Una ruta que existe queda sin cebo", "A route that exists gets no decoy for"], HOURS, NONE),
    a("tarpit.chunk_bytes", ["Goteo: bytes de cada vez", "Drip: bytes at a time"], NONE, NONE),
    a("tarpit.pause_ms", ["Goteo: pausa entre trozos", "Drip: pause between chunks"], ["ms", "ms"], ["ninguna", "none"]),
    a("tarpit.max_seconds", ["Goteo: duración máxima", "Drip: maximum length"], SECONDS, ["nada: se entrega entero", "none: served whole"]),
    a("tarpit.max_connections", ["Goteo: conexiones a la vez", "Drip: connections at once"], NONE, ["ninguna: se entrega entero", "none: served whole"]),
    a("robots.list_decoys", ["Cebos anunciados en robots.txt", "Decoys listed in robots.txt"], ["sí", "yes"], ["no", "no"]),
    a("upstream", ["La web que va detrás", "The site behind"], NONE, NONE),
    a("proxy.host", ["Host que recibe la web", "Host sent to the site"], NONE, NONE),
    a("proxy.timeout_seconds", ["Espera máxima a la web", "Maximum wait for the site"], SECONDS, NONE),
    a("server.max_connections", ["Conexiones de visitantes a la vez", "Visitor connections at once"], NONE, ["sin tope", "no cap"]),
    a("server.headers_timeout_seconds", ["Plazo para mandar las cabeceras", "Time allowed to send the headers"], SECONDS, ["sin plazo", "no limit"]),
    a("listen", ["Escucha a los visitantes en", "Listens for visitors on"], NONE, NONE),
    a("panel", ["Escucha este panel en", "Listens for this panel on"], NONE, NONE),
];

/// The configuration the wall started with.
pub struct Settings {
    values: Value,
    provenance: Provenance,
    started: DateTime<Utc>,
}

impl Settings {
    pub fn new(cfg: &Config, provenance: Provenance) -> Self {
        let values = serde_json::to_value(cfg).expect("la config siempre cabe en JSON");
        Self { values, provenance, started: Utc::now() }
    }

    fn read(&self, path: &str) -> &Value {
        path.split('.').fold(&self.values, |v, k| &v[k])
    }

    pub fn whence(&self, setting: &str) -> String {
        self.provenance.whence(setting)
    }

    fn value(&self, a: &Setting, l: usize) -> String {
        let horas = |d: Duration| json!(d.as_secs() / 3600);
        let v = match a.path {
            // Without an IP there is no telling who comes back.
            "=validity" if self.read("log.personal_data_days") == 0 => Value::Null,
            "=validity" => horas(VALIDITY),
            "=alive" => horas(ALIVE),
            "=prompts_minute" => json!(prompts::PER_MINUTE),
            "=prompts_at_once" => json!(prompts::AT_ONCE),
            "=prompts_wait" => json!(prompts::WAIT.as_secs()),
            // The file named by the config is not used if the secret arrives via a variable.
            "secret" if self.provenance.set_by("secret").is_some() => return ["puesta", "set"][l].into(),
            r => self.read(r).clone(),
        };
        let text = match &v {
            Value::Bool(true) => return a.unit[l].into(),
            Value::Number(n) if n.as_u64() != Some(0) => thousands(n.as_u64().unwrap_or_default(), l),
            Value::String(s) => s.clone(),
            Value::Array(x) => x.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" → "),
            Value::Number(_) if a.empty[l].is_empty() => "0".into(),
            _ => String::new(),
        };
        if text.is_empty() {
            return a.empty[l].into();
        }
        format!("{text} {}", if v.is_number() { a.unit[l] } else { "" }).trim_end().into()
    }

    /// `allowed`: the ones the wall is using.
    pub fn view(&self, allowed: &[Pattern], l: usize) -> Value {
        let custom = self.read("allowed.paths").as_array().map_or(0, Vec::len);
        let allowed: Vec<Value> = allowed
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let (kind, path) = match p {
                    Pattern::Exact(r) => (["ruta exacta", "exact route"], r.clone()),
                    Pattern::Folder(r) => (["carpeta", "folder"], format!("{r}*")),
                    Pattern::Regex(r) => (["expresión regular", "regular expression"], format!("re:{}", Pattern::without_anchors(r))),
                };
                let builtin = i >= custom && ALLOWED.contains(&path.as_str());
                let setting = if builtin { "allowed.defaults" } else { "allowed.paths" };
                json!({ "path": path, "kind": kind[l], "builtin": builtin, "where": self.whence(setting) })
            })
            .collect();
        let families: Vec<Value> = FAMILIES
            .iter()
            .map(|(f, name)| {
                let setting = format!("decoys.{f}");
                json!({
                    "name": name[l], "active": self.read(&setting) == true,
                    "paths": catalog::family(f).map_or(0, |(list, _)| list.len()), "where": self.whence(&setting),
                })
            })
            .collect();
        let mut sections: Vec<(Bilingual, Vec<Value>)> = Vec::new();
        for a in SETTINGS {
            if let Some((_, name)) = SECTIONS.iter().find(|(primero, _)| *primero == a.path) {
                sections.push((*name, Vec::new()));
            }
            let fijo = a.path.starts_with('=');
            let row = json!({
                "name": a.name[l], "value": self.value(a, l),
                "source": if fijo { "fixed" } else { self.provenance.source(a.path) },
                "where": if fijo { ["fijo en el código", "fixed in the code"][l].into() } else { self.whence(a.path) },
            });
            if let Some((_, rows)) = sections.last_mut() {
                rows.push(row);
            }
        }
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "started": self.started.to_rfc3339(),
            "file": self.provenance.file,
            "families": families,
            "custom": self.read("trap"),
            "allowed": allowed,
            "sections": sections.iter().map(|(n, f)| json!({ "name": n[l], "settings": f })).collect::<Vec<_>>(),
        })
    }
}

fn thousands(n: u64, l: usize) -> String {
    let digits = n.to_string();
    let mut s = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            s.push(if l == EN { ',' } else { '.' });
        }
        s.push(c);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config, panel::ES};

    fn load(toml: &str, variables: &[(&str, &str)]) -> (Config, Settings) {
        let f = std::env::temp_dir().join(format!("canarywall-ajustes-{:x}.toml", rand::random::<u128>()));
        std::fs::write(&f, toml).unwrap();
        let (cfg, p) = config(|v| {
            if v == "CANARYWALL_CONFIG" {
                return f.to_str().map(String::from);
            }
            variables.iter().find(|(n, _)| *n == v).map(|(_, x)| x.to_string())
        })
        .unwrap_or_else(|e| panic!("{e}"));
        std::fs::remove_file(&f).unwrap();
        let p = Provenance { file: "muro.toml".into(), ..p };
        let a = Settings::new(&cfg, p);
        (cfg, a)
    }

    /// The setting with that name, in Spanish: (value, where it comes from, where it is changed).
    fn line(v: &Value, name: &str) -> (String, String, String) {
        let a = v["sections"].as_array().unwrap().iter()
            .flat_map(|s| s["settings"].as_array().unwrap())
            .find(|a| a["name"] == name)
            .unwrap_or_else(|| panic!("«{name}» not found"));
        let t = |k: &str| a[k].as_str().unwrap().to_string();
        (t("value"), t("source"), t("where"))
    }

    fn leaves(prefix: &str, v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(o) => for (k, v) in o {
                leaves(&if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") }, v, out);
            },
            _ => out.push(prefix.into()),
        }
    }

    #[test]
    fn no_setting_goes_uncounted() {
        let mut all = Vec::new();
        leaves("", &serde_json::to_value(Config::default()).unwrap(), &mut all);
        let mut counted: Vec<String> =
            SETTINGS.iter().map(|a| a.path).filter(|r| !r.starts_with('=')).map(String::from).collect();
        counted.extend(FAMILIES.iter().map(|(f, _)| format!("decoys.{f}")));
        // These have their own list in the panel.
        counted.extend(["allowed.defaults", "allowed.paths", "trap"].map(String::from));
        all.sort();
        counted.sort();
        assert_eq!(all, counted);
    }

    #[test]
    fn shows_what_is_loaded_and_where_it_changes() {
        let (_, a) = load(
            "upstream = \"http://web:1\"\nlisten = \"0.0.0.0:80\"\n[ratelimit]\nper_minute = 0\n[log]\nmax_events = 5000\n\
             [origin]\nsources = [\"cf-connecting-ip\", \"connection\"]",
            &[("CANARYWALL_DATA_DAYS", "7"), ("PORT", "9999"), ("CANARYWALL_UPSTREAM", "http://otra:2")],
        );
        let v = a.view(&[], ES);
        let es = |n: &str, value: &str, source: &str, whence: &str| {
            assert_eq!(line(&v, n), (value.into(), source.into(), whence.into()));
        };
        es("La web que va detrás", "http://otra:2", "variable", "variable CANARYWALL_UPSTREAM");
        es("Se borran IP y navegador a los", "7 días", "variable", "variable CANARYWALL_DATA_DAYS");
        es("Toques que se conservan", "5.000", "file", "muro.toml → [log] max_events");
        es("Peticiones por minuto y por IP", "sin límite", "file", "muro.toml → [ratelimit] per_minute");
        es("Proxies que añaden X-Forwarded-For", "1", "default", "muro.toml → [origin] xff_hops");
        es("De dónde sale la IP, por orden", "cf-connecting-ip → connection", "file", "muro.toml → [origin] sources");
        es("Escucha a los visitantes en", "0.0.0.0:9999", "variable", "muro.toml → listen · variable PORT");
        es("Cada visitante ve la misma clave", "24 horas", "fixed", "fijo en el código");
        // The same, in English.
        let en = a.view(&[], EN).to_string();
        assert!(en.contains("\"5,000\"") && en.contains("\"no limit\"") && en.contains("fixed in the code"));
    }

    #[test]
    fn without_storing_ip_there_is_no_stable_key() {
        let v = load("upstream = \"http://web:1\"\n[log]\npersonal_data_days = 0", &[]).1.view(&[], ES);
        assert!(line(&v, "Cada visitante ve la misma clave").0.starts_with("no"));
        assert_eq!(line(&v, "Se borran IP y navegador a los").0, "no se guardan");
    }

    #[test]
    fn secrets_leak_only_whether_they_are_set() {
        let toml = "upstream = \"http://ana:clave-de-ana@web:1\"";
        let v = load(toml, &[]).1.view(&[], ES);
        assert_eq!(line(&v, "Valor de esa cabecera"), ("sin poner".into(), "default".into(), "variable CANARYWALL_ORIGIN_SECRET".into()));
        assert_eq!(line(&v, "Aviso por webhook").0, "apagado: la alerta sale solo en los logs");
        assert_eq!(line(&v, "Firma de los canarios").2, "muro.toml → secret");

        let secrets = ["origen-0123456789-0123456789-0123456789", "https://avisos.example/T0K3N", "firma-0123456789-0123456789-0123456789"];
        let (_, a) = load(toml, &[
            ("CANARYWALL_ORIGIN_SECRET", secrets[0]),
            ("CANARYWALL_ALERT_WEBHOOK", secrets[1]),
            ("CANARYWALL_SECRET", secrets[2]),
        ]);
        let v = a.view(&[], ES);
        assert_eq!(line(&v, "Valor de esa cabecera").0, "puesto");
        assert_eq!(line(&v, "Aviso por webhook").0, "puesto");
        assert_eq!(line(&v, "Firma de los canarios"), ("puesta".into(), "variable".into(), "variable CANARYWALL_SECRET".into()));
        let todo = format!("{v}{}{:?}", a.values, a.provenance);
        for s in secrets.iter().chain(&["clave-de-ana", "T0K3N"]) {
            assert!(!todo.contains(s), "sale {s}");
        }
        // Not even if they are written in the file.
        let (_, a) = load(&format!("{toml}\n[origin]\nsecret = \"{}\"", secrets[0]), &[]);
        let v = a.view(&[], ES);
        assert!(!format!("{v}{}{:?}", a.values, a.provenance).contains(secrets[0]));
        assert_eq!(line(&v, "Valor de esa cabecera").2, "muro.toml → [origin] secret");
    }

    #[test]
    fn the_allowlist_is_the_one_the_wall_uses() {
        let (cfg, a) = load("upstream = \"http://web:1\"\n[allowed]\npaths = [\"/a\", \"/b/*\", \"re:/c[0-9]\"]", &[]);
        let wall: Vec<Pattern> = crate::allowed(&cfg.allowed).unwrap();
        let v = a.view(&wall, ES);
        let p = v["allowed"].as_array().unwrap();
        assert_eq!(p.len(), wall.len());
        let row = |i: usize| ["path", "kind", "where"].map(|k| p[i][k].as_str().unwrap().to_string());
        assert_eq!(row(0), ["/a", "ruta exacta", "muro.toml → [allowed] paths"]);
        assert_eq!(row(1), ["/b/*", "carpeta", "muro.toml → [allowed] paths"]);
        assert_eq!(row(2), ["re:/c[0-9]", "expresión regular", "muro.toml → [allowed] paths"]);
        assert_eq!(row(3), ["/robots.txt", "ruta exacta", "muro.toml → [allowed] defaults"]);
        assert_eq!((&p[2]["builtin"], &p[3]["builtin"]), (&false.into(), &true.into()));
    }

    #[test]
    fn families_and_custom_traps() {
        let (_, a) = load(
            "upstream = \"http://web:1\"\n[decoys]\ncloud = false\n[[trap]]\npath = \"/privado/*\"\ndecoy = \"git-config\"", &[]);
        let v = a.view(&[], ES);
        let f = v["families"].as_array().unwrap();
        let active_list: Vec<_> = f.iter().map(|f| f["active"].as_bool().unwrap()).collect();
        assert_eq!(active_list, [true, true, false, true, false, false]);
        assert_eq!(f[2]["where"], "muro.toml → [decoys] cloud");
        assert_eq!(f[0]["paths"], 7);
        assert_eq!(v["custom"][0]["path"], "/privado/*");
        assert_eq!(v["custom"][0]["decoy"], "git-config");
    }

    #[test]
    fn both_languages_are_complete() {
        for a in SETTINGS {
            assert!(!a.name[ES].is_empty() && !a.name[EN].is_empty(), "{}", a.path);
            for t in [a.unit, a.empty] {
                assert_eq!(t[ES].is_empty(), t[EN].is_empty(), "{}", a.path);
            }
        }
    }
}
