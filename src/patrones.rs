//! Rutas en la config: "/exacta", "/carpeta/*" o "re:expresión" (ha de casar la ruta entera).
use percent_encoding::percent_decode_str;
use regex::Regex;

pub enum Patron {
    Exacto(String),
    Carpeta(String),
    Regex(Regex),
}

impl Patron {
    pub fn new(s: &str) -> Result<Self, String> {
        if let Some(r) = s.strip_prefix("re:") {
            let r = Regex::new(&format!("^(?:{r})$")).map_err(|e| format!("«{s}»: {e}"))?;
            return Ok(Self::Regex(r));
        }
        if !s.starts_with('/') {
            return Err(format!("«{s}»: una ruta empieza por / o por re:"));
        }
        let carpeta = s.strip_suffix('*').filter(|c| c.ends_with('/'));
        if carpeta.unwrap_or(s).contains('*') {
            return Err(format!("«{s}»: el * solo vale al final, tras una /; para lo demás, re:"));
        }
        Ok(carpeta.map_or(Self::Exacto(s.into()), |c| Self::Carpeta(c.into())))
    }

    /// La expresión como se escribió en la config.
    pub fn sin_anclas(r: &Regex) -> &str {
        let s = r.as_str();
        s.strip_prefix("^(?:").and_then(|s| s.strip_suffix(")$")).unwrap_or(s)
    }

    pub fn casa(&self, ruta: &str) -> bool {
        match self {
            Self::Exacto(e) => ruta == e,
            Self::Carpeta(c) => ruta.starts_with(c.as_str()),
            Self::Regex(r) => r.is_match(ruta),
        }
    }
}

pub fn decodifica(ruta: &str) -> String {
    percent_decode_str(ruta).decode_utf8_lossy().into_owned()
}

/// Para los cebos: /%2Eenv, //.ENV y /.env/ cuentan como la misma ruta.
pub fn normaliza(ruta: &str) -> String {
    decodifica(ruta)
        .to_lowercase()
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| format!("/{s}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normaliza_iguala_las_variantes() {
        for r in ["/.env", "/%2Eenv", "//.ENV", "/.env/", "/%2e%65nv", "///.Env//"] {
            assert_eq!(normaliza(r), "/.env", "{r}");
        }
        assert_eq!(normaliza("/"), "");
        assert_eq!(normaliza("/a%2Fb"), "/a/b");
        // Se descodifica una sola vez, como hará la web.
        assert_eq!(normaliza("/%252Eenv"), "/%2eenv");
        assert_eq!(normaliza("/%ff%"), "/\u{fffd}%");
    }

    fn casa(patron: &str, ruta: &str) -> bool {
        Patron::new(patron).unwrap_or_else(|e| panic!("{e}")).casa(ruta)
    }

    #[test]
    fn exacta_carpeta_y_regex() {
        assert!(casa("/robots.txt", "/robots.txt") && !casa("/robots.txt", "/robots.txt.bak"));
        assert!(casa("/assets/*", "/assets/a/b.js"));
        assert!(!casa("/assets/*", "/assets") && !casa("/assets/*", "/assets-viejos/a"));
        assert!(casa("re:/v[0-9]+/x", "/v12/x"));
    }

    #[test]
    fn la_regex_casa_la_ruta_entera() {
        assert!(!casa("re:/a|/b", "/a/.env") && !casa("re:/a|/b", "/x/b"));
        assert!(casa("re:/a|/b", "/b"));
    }

    #[test]
    fn los_patrones_malos_no_arrancan() {
        for malo in ["", "robots.txt", "*", "/a*", "/*/b", "/a/*.js", "re:("] {
            assert!(Patron::new(malo).is_err(), "{malo}");
        }
    }
}
