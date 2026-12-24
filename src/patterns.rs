//! Paths in the config: "/exact", "/folder/*" or "re:expression" (it must match the whole path).
use percent_encoding::percent_decode_str;
use regex::Regex;

pub enum Pattern {
    Exact(String),
    Folder(String),
    Regex(Regex),
}

impl Pattern {
    pub fn new(s: &str) -> Result<Self, String> {
        if let Some(r) = s.strip_prefix("re:") {
            let r = Regex::new(&format!("^(?:{r})$")).map_err(|e| format!("«{s}»: {e}"))?;
            return Ok(Self::Regex(r));
        }
        if !s.starts_with('/') {
            return Err(format!("«{s}»: a path starts with / or with re:"));
        }
        let carpeta = s.strip_suffix('*').filter(|c| c.ends_with('/'));
        if carpeta.unwrap_or(s).contains('*') {
            return Err(format!("«{s}»: * is only valid at the end, after a /; for anything else, re:"));
        }
        Ok(carpeta.map_or(Self::Exact(s.into()), |c| Self::Folder(c.into())))
    }

    /// The expression as it was written in the config.
    pub fn without_anchors(r: &Regex) -> &str {
        let s = r.as_str();
        s.strip_prefix("^(?:").and_then(|s| s.strip_suffix(")$")).unwrap_or(s)
    }

    pub fn matches(&self, path: &str) -> bool {
        match self {
            Self::Exact(e) => path == e,
            Self::Folder(c) => path.starts_with(c.as_str()),
            Self::Regex(r) => r.is_match(path),
        }
    }
}

pub fn decode(path: &str) -> String {
    percent_decode_str(path).decode_utf8_lossy().into_owned()
}

/// For the decoys: /%2Eenv, //.ENV and /.env/ count as the same path.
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
    fn normalize_equates_the_variants() {
        for r in ["/.env", "/%2Eenv", "//.ENV", "/.env/", "/%2e%65nv", "///.Env//"] {
            assert_eq!(normalize(r), "/.env", "{r}");
        }
        assert_eq!(normalize("/"), "");
        assert_eq!(normalize("/a%2Fb"), "/a/b");
        // Decoded only once, as the site will.
        assert_eq!(normalize("/%252Eenv"), "/%2eenv");
        assert_eq!(normalize("/%ff%"), "/\u{fffd}%");
    }

    fn matches(pattern: &str, path: &str) -> bool {
        Pattern::new(pattern).unwrap_or_else(|e| panic!("{e}")).matches(path)
    }

    #[test]
    fn exact_folder_and_regex() {
        assert!(matches("/robots.txt", "/robots.txt") && !matches("/robots.txt", "/robots.txt.bak"));
        assert!(matches("/assets/*", "/assets/a/b.js"));
        assert!(!matches("/assets/*", "/assets") && !matches("/assets/*", "/assets-viejos/a"));
        assert!(matches("re:/v[0-9]+/x", "/v12/x"));
    }

    #[test]
    fn the_regex_matches_the_whole_path() {
        assert!(!matches("re:/a|/b", "/a/.env") && !matches("re:/a|/b", "/x/b"));
        assert!(matches("re:/a|/b", "/b"));
    }

    #[test]
    fn bad_patterns_do_not_start() {
        for bad in ["", "robots.txt", "*", "/a*", "/*/b", "/a/*.js", "re:("] {
            assert!(Pattern::new(bad).is_err(), "{bad}");
        }
    }
}
