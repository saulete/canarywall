//! Rutas en la config: "/exacta", "/carpeta/*" o "re:expresión" (ha de casar la ruta entera).
use percent_encoding::percent_decode_str;
use regex::Regex;

pub enum Pattern {
    Exacto(String),
    Carpeta(String),
    Regex(Regex),
}

impl Pattern {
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
    pub fn without_anchors(r: &Regex) -> &str {
        let s = r.as_str();
        s.strip_prefix("^(?:").and_then(|s| s.strip_suffix(")$")).unwrap_or(s)
    }

    pub fn matches(&self, path: &str) -> bool {
        match self {
            Self::Exacto(e) => path == e,
            Self::Carpeta(c) => path.starts_with(c.as_str()),
            Self::Regex(r) => r.is_match(path),
        }
    }
}

pub fn decode(path: &str) -> String {
    percent_decode_str(path).decode_utf8_lossy().into_owned()
}

/// Para los cebos: /%2Eenv, //.ENV y /.env/ cuentan como la misma ruta.
pub fn normalize(path: &str) -> String {
    decode(path)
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
            assert_eq!(normalize(r), "/.env", "{r}");
        }
        assert_eq!(normalize("/"), "");
        assert_eq!(normalize("/a%2Fb"), "/a/b");
        // Se descodifica una sola vez, como hará la web.
        assert_eq!(normalize("/%252Eenv"), "/%2eenv");
        assert_eq!(normalize("/%ff%"), "/\u{fffd}%");
    }

    fn matches(patron: &str, path: &str) -> bool {
        Pattern::new(patron).unwrap_or_else(|e| panic!("{e}")).matches(path)
    }

    #[test]
    fn exacta_carpeta_y_regex() {
        assert!(matches("/robots.txt", "/robots.txt") && !matches("/robots.txt", "/robots.txt.bak"));
        assert!(matches("/assets/*", "/assets/a/b.js"));
        assert!(!matches("/assets/*", "/assets") && !matches("/assets/*", "/assets-viejos/a"));
        assert!(matches("re:/v[0-9]+/x", "/v12/x"));
    }

    #[test]
    fn la_regex_casa_la_ruta_entera() {
        assert!(!matches("re:/a|/b", "/a/.env") && !matches("re:/a|/b", "/x/b"));
        assert!(matches("re:/a|/b", "/b"));
    }

    #[test]
    fn los_patrones_malos_no_arrancan() {
        for malo in ["", "robots.txt", "*", "/a*", "/*/b", "/a/*.js", "re:("] {
            assert!(Pattern::new(malo).is_err(), "{malo}");
        }
    }
}
