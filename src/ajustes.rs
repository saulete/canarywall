//! La configuración en marcha, contada para el panel. Solo lectura.
//!
//! Sale de la `Config` ya cargada, no de una copia escrita a mano: si alguien añade un ajuste y no lo
//! cuenta aquí, falla un test. Los secretos no llegan: al serializar, solo queda si están puestos.

use std::{collections::HashSet, time::Duration};

use chrono::{DateTime, Utc};
use serde::Serializer;
use serde_json::{json, Value};

use crate::{
    canario::VIGENCIA,
    catalogo,
    panel::{Texto, EN},
    patrones::Patron,
    prompts,
    trampas::VIVA,
    Config, PERMITIDAS,
};

/// De un secreto, solo si está puesto.
pub fn puesto<S: Serializer>(secreto: &Option<String>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_bool(secreto.as_ref().is_some_and(|x| !x.trim().is_empty()))
}

/// Una URL puede llevar usuario y contraseña.
pub fn sin_clave<S: Serializer>(url: &str, s: S) -> Result<S::Ok, S::Error> {
    match reqwest::Url::parse(url) {
        Ok(mut u) if u.password().is_some() || !u.username().is_empty() => {
            let _ = (u.set_username(""), u.set_password(None));
            s.serialize_str(u.as_str())
        }
        Ok(_) => s.serialize_str(url),
        Err(_) => s.serialize_str(""),
    }
}

/// De dónde ha salido cada ajuste: del fichero, de una variable o del valor por defecto.
#[derive(Debug, Default)]
pub struct Procedencia {
    pub fichero: String,
    /// Los que están escritos en el fichero, como `registro.max_eventos`. Sin sus valores.
    escritos: HashSet<String>,
    /// (ajuste, variable que lo ha puesto)
    variables: Vec<(&'static str, &'static str)>,
}

impl Procedencia {
    pub fn new(fichero: &str, tabla: &toml::Table) -> Self {
        let mut escritos = HashSet::new();
        for (k, v) in tabla {
            match v {
                toml::Value::Table(t) => escritos.extend(t.keys().map(|h| format!("{k}.{h}"))),
                _ => _ = escritos.insert(k.clone()),
            }
        }
        Self { fichero: fichero.into(), escritos, variables: Vec::new() }
    }

    pub fn variable(&mut self, ajuste: &'static str, nombre: &'static str) {
        self.variables.push((ajuste, nombre));
    }

    fn puesta_en(&self, ajuste: &str) -> Option<&'static str> {
        self.variables.iter().find(|(a, _)| *a == ajuste).map(|(_, v)| *v)
    }

    fn fuente(&self, ajuste: &str) -> &'static str {
        match () {
            _ if self.puesta_en(ajuste).is_some() => "variable",
            _ if self.escritos.contains(ajuste) => "fichero",
            _ => "defecto",
        }
    }

    pub fn donde(&self, ajuste: &str) -> String {
        let en_fichero = match ajuste.split_once('.') {
            Some((seccion, clave)) => format!("{} → [{seccion}] {clave}", self.fichero),
            None => format!("{} → {ajuste}", self.fichero),
        };
        // Los secretos, mejor en una variable que escritos en el repo.
        let mejor = match ajuste {
            "origen.secreto" => Some("CANARYWALL_SECRETO_ORIGEN"),
            "alerta.webhook" => Some("CANARYWALL_ALERTA_WEBHOOK"),
            _ => None,
        };
        match self.puesta_en(ajuste).or(mejor.filter(|_| !self.escritos.contains(ajuste))) {
            // De PORT solo sale el puerto.
            Some("PORT") => format!("{en_fichero} · variable PORT"),
            Some(v) => format!("variable {v}"),
            None => en_fichero,
        }
    }
}

struct Ajuste {
    /// Dónde está en la `Config`. Con un = delante, algo fijo en el código.
    ruta: &'static str,
    nombre: Texto,
    /// Detrás de un número o, si es un sí o no, lo que se dice cuando es que sí.
    unidad: Texto,
    /// Lo que se dice si vale cero, está vacío o es que no.
    vacio: Texto,
}

const fn a(ruta: &'static str, nombre: Texto, unidad: Texto, vacio: Texto) -> Ajuste {
    Ajuste { ruta, nombre, unidad, vacio }
}

const NADA: Texto = ["", ""];
const SEGUNDOS: Texto = ["segundos", "seconds"];
const BYTES: Texto = ["bytes", "bytes"];
const HORAS: Texto = ["horas", "hours"];

/// Las familias de cebos, en el orden del panel.
pub const FAMILIAS: [(&str, Texto); 6] = [
    ("secretos", ["Ficheros con claves", "Files with keys"]),
    ("copias", ["Copias y volcados", "Backups and dumps"]),
    ("nube", ["Nube y servidores", "Cloud and servers"]),
    ("ia", ["Falso gateway de IA", "Fake AI gateway"]),
    ("ia_nativa", ["Ollama/Anthropic nativos", "Native Ollama/Anthropic"]),
    ("login", ["Formularios de acceso", "Login forms"]),
];

/// Cada apartado empieza en el ajuste que se dice.
const SECCIONES: [(&str, Texto); 6] = [
    ("origen.cabecera_secreta", ["Quién es el visitante", "Who the visitor is"]),
    ("registro.dias_datos_personales", ["Registro y datos personales", "Log and personal data"]),
    ("secreto", ["Canarios y alerta", "Canaries and alert"]),
    ("captura.prompts", ["Captura de prompts", "Prompt capture"]),
    ("limite.por_minuto", ["Límites y tiempos", "Limits and timings"]),
    ("upstream", ["Web y red", "Site and network"]),
];

const AJUSTES: &[Ajuste] = &[
    a("origen.cabecera_secreta", ["Cabecera de confianza", "Trusted header"], NADA, NADA),
    a("origen.secreto", ["Valor de esa cabecera", "Value of that header"], ["puesto", "set"], ["sin poner", "not set"]),
    a("origen.fuentes", ["De dónde sale la IP, por orden", "Where the IP comes from, in order"], NADA, ["la conexión", "the connection"]),
    a("origen.xff_saltos", ["Proxies que añaden X-Forwarded-For", "Proxies that add X-Forwarded-For"], NADA, NADA),
    a("registro.dias_datos_personales", ["Se borran IP y navegador a los", "IP and user agent are deleted after"], ["días", "days"], ["no se guardan", "they are not stored"]),
    a("registro.max_eventos", ["Toques que se conservan", "Hits kept"], NADA, NADA),
    a("registro.fichero", ["Fichero del registro", "Log file"], NADA, NADA),
    a("secreto", ["Firma de los canarios", "Canary signature"], NADA, NADA),
    a("=vigencia", ["Cada visitante ve la misma clave", "Each visitor gets the same key for"], HORAS,
        ["no: sin guardar IP, cada toque lleva una distinta", "no: without storing IPs, every hit gets a different one"]),
    a("alerta.webhook", ["Aviso por webhook", "Webhook alert"], ["puesto", "set"],
        ["apagado: la alerta sale solo en los logs", "off: the alert only goes to the logs"]),
    a("alerta.cada_minutos", ["Espera entre avisos de un mismo canario", "Wait between alerts for the same canary"], ["minutos", "minutes"], ["ninguna", "none"]),
    a("captura.prompts", ["Guardar lo que escriben en el falso gateway", "Store what is written to the fake gateway"], ["encendida", "on"], ["apagada", "off"]),
    a("captura.max_lectura_bytes", ["Se lee de cada petición, como mucho", "Read from each request, at most"], BYTES, NADA),
    a("captura.max_guardado_bytes", ["Se guarda de cada una, como mucho", "Stored from each one, at most"], BYTES, NADA),
    a("captura.max_prompts", ["Prompts que se conservan", "Prompts kept"], NADA, NADA),
    a("captura.fichero", ["Fichero de los prompts", "Prompts file"], NADA, NADA),
    a("credulo", ["Modo crédulo: 200 falso en vez del 429 de cuota", "Credulous mode: fake 200 instead of the quota 429"], ["encendido", "on"], ["apagado", "off"]),
    a("=prompts_minuto", ["Prompts nuevos por minuto", "New prompts per minute"], NADA, NADA),
    a("=prompts_a_la_vez", ["Peticiones que se leen a la vez", "Requests read at once"], NADA, NADA),
    a("=prompts_espera", ["Espera a que llegue el texto", "Wait for the text to arrive"], SEGUNDOS, NADA),
    a("limite.por_minuto", ["Peticiones por minuto y por IP", "Requests per minute and per IP"], NADA, ["sin límite", "no limit"]),
    a("limite.cabecera_bot_verificado", ["Bots exentos de ese límite, por la cabecera", "Bots exempt from that limit, by header"], NADA, ["ninguno", "none"]),
    a("sondeo.cache_segundos", ["Se recuerda que una ruta da 404", "A route's 404 is remembered for"], SEGUNDOS, ["nunca", "never"]),
    a("=viva", ["Una ruta que existe queda sin cebo", "A route that exists gets no decoy for"], HORAS, NADA),
    a("tarpit.trozo_bytes", ["Goteo: bytes de cada vez", "Drip: bytes at a time"], NADA, NADA),
    a("tarpit.pausa_ms", ["Goteo: pausa entre trozos", "Drip: pause between chunks"], ["ms", "ms"], ["ninguna", "none"]),
    a("tarpit.max_segundos", ["Goteo: duración máxima", "Drip: maximum length"], SEGUNDOS, ["nada: se entrega entero", "none: served whole"]),
    a("tarpit.max_conexiones", ["Goteo: conexiones a la vez", "Drip: connections at once"], NADA, ["ninguna: se entrega entero", "none: served whole"]),
    a("robots.listar_cebos", ["Cebos anunciados en robots.txt", "Decoys listed in robots.txt"], ["sí", "yes"], ["no", "no"]),
    a("upstream", ["La web que va detrás", "The site behind"], NADA, NADA),
    a("proxy.host", ["Host que recibe la web", "Host sent to the site"], NADA, NADA),
    a("proxy.espera_segundos", ["Espera máxima a la web", "Maximum wait for the site"], SEGUNDOS, NADA),
    a("servidor.max_conexiones", ["Conexiones de visitantes a la vez", "Visitor connections at once"], NADA, ["sin tope", "no cap"]),
    a("servidor.espera_cabeceras_segundos", ["Plazo para mandar las cabeceras", "Time allowed to send the headers"], SEGUNDOS, ["sin plazo", "no limit"]),
    a("escucha", ["Escucha a los visitantes en", "Listens for visitors on"], NADA, NADA),
    a("panel", ["Escucha este panel en", "Listens for this panel on"], NADA, NADA),
];

/// La configuración con la que ha arrancado el muro.
pub struct Ajustes {
    valores: Value,
    procedencia: Procedencia,
    arranque: DateTime<Utc>,
}

impl Ajustes {
    pub fn new(cfg: &Config, procedencia: Procedencia) -> Self {
        let valores = serde_json::to_value(cfg).expect("la config siempre cabe en JSON");
        Self { valores, procedencia, arranque: Utc::now() }
    }

    fn lee(&self, ruta: &str) -> &Value {
        ruta.split('.').fold(&self.valores, |v, k| &v[k])
    }

    pub fn donde(&self, ajuste: &str) -> String {
        self.procedencia.donde(ajuste)
    }

    fn valor(&self, a: &Ajuste, l: usize) -> String {
        let horas = |d: Duration| json!(d.as_secs() / 3600);
        let v = match a.ruta {
            // Sin IP no se sabe quién vuelve.
            "=vigencia" if self.lee("registro.dias_datos_personales") == 0 => Value::Null,
            "=vigencia" => horas(VIGENCIA),
            "=viva" => horas(VIVA),
            "=prompts_minuto" => json!(prompts::POR_MINUTO),
            "=prompts_a_la_vez" => json!(prompts::A_LA_VEZ),
            "=prompts_espera" => json!(prompts::ESPERA.as_secs()),
            // El fichero que dice la config no se usa si el secreto llega por una variable.
            "secreto" if self.procedencia.puesta_en("secreto").is_some() => return ["puesta", "set"][l].into(),
            r => self.lee(r).clone(),
        };
        let texto = match &v {
            Value::Bool(true) => return a.unidad[l].into(),
            Value::Number(n) if n.as_u64() != Some(0) => miles(n.as_u64().unwrap_or_default(), l),
            Value::String(s) => s.clone(),
            Value::Array(x) => x.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" → "),
            Value::Number(_) if a.vacio[l].is_empty() => "0".into(),
            _ => String::new(),
        };
        if texto.is_empty() {
            return a.vacio[l].into();
        }
        format!("{texto} {}", if v.is_number() { a.unidad[l] } else { "" }).trim_end().into()
    }

    /// `permitidas`: las que está usando el muro.
    pub fn vista(&self, permitidas: &[Patron], l: usize) -> Value {
        let propias = self.lee("permitidas.rutas").as_array().map_or(0, Vec::len);
        let permitidas: Vec<Value> = permitidas
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let (tipo, ruta) = match p {
                    Patron::Exacto(r) => (["ruta exacta", "exact route"], r.clone()),
                    Patron::Carpeta(r) => (["carpeta", "folder"], format!("{r}*")),
                    Patron::Regex(r) => (["expresión regular", "regular expression"], format!("re:{}", Patron::sin_anclas(r))),
                };
                let de_serie = i >= propias && PERMITIDAS.contains(&ruta.as_str());
                let ajuste = if de_serie { "permitidas.por_defecto" } else { "permitidas.rutas" };
                json!({ "ruta": ruta, "tipo": tipo[l], "de_serie": de_serie, "donde": self.donde(ajuste) })
            })
            .collect();
        let familias: Vec<Value> = FAMILIAS
            .iter()
            .map(|(f, nombre)| {
                let ajuste = format!("cebos.{f}");
                json!({
                    "nombre": nombre[l], "activa": self.lee(&ajuste) == true,
                    "rutas": catalogo::familia(f).map_or(0, |(lista, _)| lista.len()), "donde": self.donde(&ajuste),
                })
            })
            .collect();
        let mut secciones: Vec<(Texto, Vec<Value>)> = Vec::new();
        for a in AJUSTES {
            if let Some((_, nombre)) = SECCIONES.iter().find(|(primero, _)| *primero == a.ruta) {
                secciones.push((*nombre, Vec::new()));
            }
            let fijo = a.ruta.starts_with('=');
            let fila = json!({
                "nombre": a.nombre[l], "valor": self.valor(a, l),
                "fuente": if fijo { "fijo" } else { self.procedencia.fuente(a.ruta) },
                "donde": if fijo { ["fijo en el código", "fixed in the code"][l].into() } else { self.donde(a.ruta) },
            });
            if let Some((_, filas)) = secciones.last_mut() {
                filas.push(fila);
            }
        }
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "arranque": self.arranque.to_rfc3339(),
            "fichero": self.procedencia.fichero,
            "familias": familias,
            "propias": self.lee("trampa"),
            "permitidas": permitidas,
            "secciones": secciones.iter().map(|(n, f)| json!({ "nombre": n[l], "ajustes": f })).collect::<Vec<_>>(),
        })
    }
}

fn miles(n: u64, l: usize) -> String {
    let cifras = n.to_string();
    let mut s = String::new();
    for (i, c) in cifras.chars().enumerate() {
        if i > 0 && (cifras.len() - i).is_multiple_of(3) {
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

    fn carga(toml: &str, variables: &[(&str, &str)]) -> (Config, Ajustes) {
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
        let p = Procedencia { fichero: "muro.toml".into(), ..p };
        let a = Ajustes::new(&cfg, p);
        (cfg, a)
    }

    /// El ajuste con ese nombre, en español: (valor, de dónde sale, dónde se cambia).
    fn linea(v: &Value, nombre: &str) -> (String, String, String) {
        let a = v["secciones"].as_array().unwrap().iter()
            .flat_map(|s| s["ajustes"].as_array().unwrap())
            .find(|a| a["nombre"] == nombre)
            .unwrap_or_else(|| panic!("no está «{nombre}»"));
        let t = |k: &str| a[k].as_str().unwrap().to_string();
        (t("valor"), t("fuente"), t("donde"))
    }

    fn hojas(prefijo: &str, v: &Value, salida: &mut Vec<String>) {
        match v {
            Value::Object(o) => for (k, v) in o {
                hojas(&if prefijo.is_empty() { k.clone() } else { format!("{prefijo}.{k}") }, v, salida);
            },
            _ => salida.push(prefijo.into()),
        }
    }

    #[test]
    fn ningun_ajuste_se_queda_sin_contar() {
        let mut todos = Vec::new();
        hojas("", &serde_json::to_value(Config::default()).unwrap(), &mut todos);
        let mut contados: Vec<String> =
            AJUSTES.iter().map(|a| a.ruta).filter(|r| !r.starts_with('=')).map(String::from).collect();
        contados.extend(FAMILIAS.iter().map(|(f, _)| format!("cebos.{f}")));
        // Estos tienen su propia lista en el panel.
        contados.extend(["permitidas.por_defecto", "permitidas.rutas", "trampa"].map(String::from));
        todos.sort();
        contados.sort();
        assert_eq!(todos, contados);
    }

    #[test]
    fn se_ve_lo_cargado_y_donde_se_cambia() {
        let (_, a) = carga(
            "upstream = \"http://web:1\"\nescucha = \"0.0.0.0:80\"\n[limite]\npor_minuto = 0\n[registro]\nmax_eventos = 5000\n\
             [origen]\nfuentes = [\"cf-connecting-ip\", \"conexion\"]",
            &[("CANARYWALL_DIAS_DATOS", "7"), ("PORT", "9999"), ("CANARYWALL_UPSTREAM", "http://otra:2")],
        );
        let v = a.vista(&[], ES);
        let es = |n: &str, valor: &str, fuente: &str, donde: &str| {
            assert_eq!(linea(&v, n), (valor.into(), fuente.into(), donde.into()));
        };
        es("La web que va detrás", "http://otra:2", "variable", "variable CANARYWALL_UPSTREAM");
        es("Se borran IP y navegador a los", "7 días", "variable", "variable CANARYWALL_DIAS_DATOS");
        es("Toques que se conservan", "5.000", "fichero", "muro.toml → [registro] max_eventos");
        es("Peticiones por minuto y por IP", "sin límite", "fichero", "muro.toml → [limite] por_minuto");
        es("Proxies que añaden X-Forwarded-For", "1", "defecto", "muro.toml → [origen] xff_saltos");
        es("De dónde sale la IP, por orden", "cf-connecting-ip → conexion", "fichero", "muro.toml → [origen] fuentes");
        es("Escucha a los visitantes en", "0.0.0.0:9999", "variable", "muro.toml → escucha · variable PORT");
        es("Cada visitante ve la misma clave", "24 horas", "fijo", "fijo en el código");
        // Lo mismo, en inglés.
        let en = a.vista(&[], EN).to_string();
        assert!(en.contains("\"5,000\"") && en.contains("\"no limit\"") && en.contains("fixed in the code"));
    }

    #[test]
    fn sin_guardar_ip_no_hay_clave_estable() {
        let v = carga("upstream = \"http://web:1\"\n[registro]\ndias_datos_personales = 0", &[]).1.vista(&[], ES);
        assert!(linea(&v, "Cada visitante ve la misma clave").0.starts_with("no"));
        assert_eq!(linea(&v, "Se borran IP y navegador a los").0, "no se guardan");
    }

    #[test]
    fn los_secretos_no_salen_solo_si_estan() {
        let toml = "upstream = \"http://ana:clave-de-ana@web:1\"";
        let v = carga(toml, &[]).1.vista(&[], ES);
        assert_eq!(linea(&v, "Valor de esa cabecera"), ("sin poner".into(), "defecto".into(), "variable CANARYWALL_SECRETO_ORIGEN".into()));
        assert_eq!(linea(&v, "Aviso por webhook").0, "apagado: la alerta sale solo en los logs");
        assert_eq!(linea(&v, "Firma de los canarios").2, "muro.toml → secreto");

        let secretos = ["origen-0123456789-0123456789-0123456789", "https://avisos.example/T0K3N", "firma-0123456789-0123456789-0123456789"];
        let (_, a) = carga(toml, &[
            ("CANARYWALL_SECRETO_ORIGEN", secretos[0]),
            ("CANARYWALL_ALERTA_WEBHOOK", secretos[1]),
            ("CANARYWALL_SECRETO", secretos[2]),
        ]);
        let v = a.vista(&[], ES);
        assert_eq!(linea(&v, "Valor de esa cabecera").0, "puesto");
        assert_eq!(linea(&v, "Aviso por webhook").0, "puesto");
        assert_eq!(linea(&v, "Firma de los canarios"), ("puesta".into(), "variable".into(), "variable CANARYWALL_SECRETO".into()));
        let todo = format!("{v}{}{:?}", a.valores, a.procedencia);
        for s in secretos.iter().chain(&["clave-de-ana", "T0K3N"]) {
            assert!(!todo.contains(s), "sale {s}");
        }
        // Tampoco si están escritos en el fichero.
        let (_, a) = carga(&format!("{toml}\n[origen]\nsecreto = \"{}\"", secretos[0]), &[]);
        let v = a.vista(&[], ES);
        assert!(!format!("{v}{}{:?}", a.valores, a.procedencia).contains(secretos[0]));
        assert_eq!(linea(&v, "Valor de esa cabecera").2, "muro.toml → [origen] secreto");
    }

    #[test]
    fn la_allowlist_es_la_que_usa_el_muro() {
        let (cfg, a) = carga("upstream = \"http://web:1\"\n[permitidas]\nrutas = [\"/a\", \"/b/*\", \"re:/c[0-9]\"]", &[]);
        let muro: Vec<Patron> = crate::permitidas(&cfg.permitidas).unwrap();
        let v = a.vista(&muro, ES);
        let p = v["permitidas"].as_array().unwrap();
        assert_eq!(p.len(), muro.len());
        let fila = |i: usize| ["ruta", "tipo", "donde"].map(|k| p[i][k].as_str().unwrap().to_string());
        assert_eq!(fila(0), ["/a", "ruta exacta", "muro.toml → [permitidas] rutas"]);
        assert_eq!(fila(1), ["/b/*", "carpeta", "muro.toml → [permitidas] rutas"]);
        assert_eq!(fila(2), ["re:/c[0-9]", "expresión regular", "muro.toml → [permitidas] rutas"]);
        assert_eq!(fila(3), ["/robots.txt", "ruta exacta", "muro.toml → [permitidas] por_defecto"]);
        assert_eq!((&p[2]["de_serie"], &p[3]["de_serie"]), (&false.into(), &true.into()));
    }

    #[test]
    fn familias_y_trampas_propias() {
        let (_, a) = carga(
            "upstream = \"http://web:1\"\n[cebos]\nnube = false\n[[trampa]]\nruta = \"/privado/*\"\ncebo = \"git-config\"", &[]);
        let v = a.vista(&[], ES);
        let f = v["familias"].as_array().unwrap();
        let activas: Vec<_> = f.iter().map(|f| f["activa"].as_bool().unwrap()).collect();
        assert_eq!(activas, [true, true, false, true, false, false]);
        assert_eq!(f[2]["donde"], "muro.toml → [cebos] nube");
        assert_eq!(f[0]["rutas"], 7);
        assert_eq!(v["propias"][0]["ruta"], "/privado/*");
        assert_eq!(v["propias"][0]["cebo"], "git-config");
    }

    #[test]
    fn los_dos_idiomas_estan_completos() {
        for a in AJUSTES {
            assert!(!a.nombre[ES].is_empty() && !a.nombre[EN].is_empty(), "{}", a.ruta);
            for t in [a.unidad, a.vacio] {
                assert_eq!(t[ES].is_empty(), t[EN].is_empty(), "{}", a.ruta);
            }
        }
    }
}
