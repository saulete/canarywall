//! Takes other people's keys out of a text before anyone stores it.
//!
//! It is a best effort, not a guarantee: a key in base64, encrypted, or simply described in words
//! goes through. What it does cover: known shapes, secrets with a name next to them, and both of
//! them however they are escaped, percent-encoded, split in two pieces or nested in JSON.
//!
//! Nothing is searched in the text as it came, but in a `View` of it already decoded that remembers
//! where each letter was: what is found there is replaced in the original.
use std::{borrow::Cow, sync::LazyLock};

use regex::Regex;
use serde_json::Value;

use crate::{canary::Secret, orders::Orders, prompts::values};

/// Values in a JSON text, at most. Each one takes fifty times more in memory than written.
pub(crate) const MAX_VALUES: usize = 100_000;
/// Checking a canary costs a signature: past this many it is someone making us work.
const MAX_CANARIES: usize = 1000;
const HIDDEN: &str = "…";

/// They may be a third party's real keys. Ours are left in place, if we are told how they are signed:
/// they are the proof of where they came from.
pub fn mask_keys<'a>(s: &str, secret: impl Into<Option<&'a Secret>>) -> String {
    Masker(secret.into()).text(s)
}

/// The fields of a form, already decoded.
pub fn mask_pairs<'a>(l: &[(String, String)], secret: impl Into<Option<&'a Secret>>) -> Vec<(String, String)> {
    let m = Masker(secret.into());
    let named = l.iter().any(|(k, v)| holds_a_name(k) && is_secret_name(v));
    let one = |(k, v): &(String, String)| {
        let mut x = Value::from(v.as_str());
        let changed = if m.hides(k, &x, named) { m.leaves(k, &mut x) } else { m.value(&mut x) };
        (m.text(k), if changed { x.as_str().unwrap_or_default().into() } else { v.clone() })
    };
    l.iter().map(one).collect()
}

/// Whether what goes under that name is a secret: `DB_PASSWORD`, `clientSecret`, `contraseña`…
pub fn is_secret_name(name: &str) -> bool {
    secrecy(name) == Secrecy::Yes
}

#[derive(Clone, Copy, PartialEq)]
enum Secrecy {
    No,
    /// `key` or `session` can be anything: it depends on what the value looks like.
    Maybe,
    Yes,
}

fn secrecy(name: &str) -> Secrecy {
    const ANYWHERE: [&str; 27] = [
        "password", "passwd", "passwort", "passphrase", "passcode", "contrase", "contrasen", "secret", "credential", "apikey", "accesskey", "privatekey", "accountkey", "sharedkey",
        "authkey", "masterkey", "encryptionkey", "signingkey", "servicekey", "licensekey", "storagekey", "subscriptionkey", "sessionid", "sessid", "authorization", "csrf", "mnemonic",
    ];
    const WORDS: [&str; 24] = [
        "pass", "pwd", "pw", "clave", "claves", "auth", "jwt", "otp", "totp", "cvv", "cvc", "pin", "sid", "sig", "signature", "creds", "cred", "bearer", "cookie", "cookies", "xsrf", "phrase", "seed", "tarjeta",
    ];
    const NOT_PASS: [&str; 5] = ["bypass", "compass", "trespass", "surpass", "encompass"];
    // `token_type`, `max_token_count`: what comes after says it is not the token itself.
    const ABOUT: [&str; 20] = [
        "type", "count", "limit", "budget", "usage", "name", "url", "uri", "endpoint", "expiry", "expires", "expiration", "expired", "length", "size", "file", "path", "dir", "policy", "id",
    ];
    if name.len() < 2 || name.len() > 200 {
        return Secrecy::No;
    }
    let (mut words, mut before) = (vec![String::new()], ' ');
    for c in name.chars() {
        if !c.is_alphanumeric() || (c.is_uppercase() && before.is_lowercase()) {
            words.push(String::new());
        }
        if c.is_alphanumeric() {
            words.last_mut().expect("never empty").extend(c.to_lowercase());
        }
        before = c;
    }
    words.retain(|w| !w.is_empty());
    let all = words.concat();
    let about = words.last().is_some_and(|w| ABOUT.contains(&w.as_str())) && words.len() > 1;
    let ends = |w: &String, end: &str| w.ends_with(end) && !NOT_PASS.contains(&w.as_str());
    match () {
        _ if ANYWHERE.iter().any(|x| all.contains(x)) && !all.contains("secretar") => Secrecy::Yes,
        _ if words.iter().any(|w| WORDS.contains(&w.as_str()) || ends(w, "pass") || ends(w, "pwd")) => Secrecy::Yes,
        _ if words.iter().any(|w| w.ends_with("token")) && !about => Secrecy::Yes,
        _ if words.iter().any(|w| matches!(w.as_str(), "key" | "keys" | "tokens" | "session" | "hash" | "salt" | "nonce")) && !about => Secrecy::Maybe,
        _ => Secrecy::No,
    }
}

fn looks_like_key(s: &str) -> bool {
    s.len() >= 12 && s.bytes().all(|b| b.is_ascii_graphic()) && s.bytes().any(|b| b.is_ascii_digit()) && s.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Headers and phrases: the secret has spaces inside.
fn takes_the_line(name: &str) -> bool {
    let n = name.to_lowercase();
    ["authorization", "cookie", "cookies", "phrase", "mnemonic"].iter().any(|x| n.ends_with(x))
}

/// The start of what `Authorization` carries, when it only says of which kind it is.
fn scheme(s: &str) -> usize {
    static SCHEME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?i-u:basic|bearer|token|api-?key|digest|negotiate|ntlm|key|bot|ssws|signature|hawk|aws4-hmac-sha256)[ \t+]+").expect("our own regex"));
    SCHEME.find(s).map_or(0, |m| m.end())
}

/// Enough to tell one key from another, and nothing to use it with.
fn mask(key: &str) -> String {
    let n = key.chars().count();
    if n < 16 {
        return HIDDEN.into();
    }
    format!("{}{HIDDEN}{}", key.chars().take(3).collect::<String>(), key.chars().skip(n - 4).collect::<String>())
}

/// It is what `mask` leaves.
fn already_masked(s: &str) -> bool {
    s == HIDDEN || (s.chars().count() == 8 && s.chars().nth(3) == Some('…'))
}

/// What to replace in a text, in its own positions.
struct Edit {
    from: usize,
    to: usize,
    by: String,
    /// It was recognized by its shape, and says which kind it was.
    shape: bool,
}

// ---- The decoded view

struct View {
    text: String,
    /// From this position of `text` on, the source goes on at that one.
    jumps: Vec<(usize, usize)>,
}

enum Decoded {
    /// So many bytes stay as they are.
    Same(usize),
    /// So many bytes are this letter, or nothing.
    Is(usize, Option<char>),
}

fn invisible(c: char) -> bool {
    matches!(c, '\0' | '\u{ad}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{feff}' | '\u{fffd}')
}
fn seen(n: usize, c: char) -> Decoded {
    Decoded::Is(n, (!invisible(c)).then_some(c))
}
fn hex(b: &[u8], from: usize, n: usize) -> Option<u32> {
    let s = b.get(from..from + n).filter(|s| s.iter().all(u8::is_ascii_hexdigit))?;
    u32::from_str_radix(std::str::from_utf8(s).ok()?, 16).ok()
}

/// However many bars: with each JSON inside another they double.
fn backslash(b: &[u8], i: usize) -> Decoded {
    let bars = b[i..].iter().take_while(|c| **c == b'\\').count();
    let j = i + bars;
    match b.get(j) {
        Some(b'n' | b'r') => Decoded::Is(bars + 1, Some('\n')),
        Some(b't') => Decoded::Is(bars + 1, Some('\t')),
        Some(b'u') if hex(b, j + 1, 4).is_some() => seen(bars + 5, hex(b, j + 1, 4).and_then(char::from_u32).unwrap_or('?')),
        Some(b'x') if hex(b, j + 1, 2).is_some() => seen(bars + 3, hex(b, j + 1, 2).and_then(char::from_u32).unwrap_or('?')),
        Some(c) if c.is_ascii_punctuation() || *c == b' ' => Decoded::Is(bars + 1, Some(*c as char)),
        _ => Decoded::Same(bars),
    }
}

/// `%2D`, and also `%252D`.
fn percent(b: &[u8], i: usize) -> Decoded {
    let byte = |i: usize| {
        let mut j = i + 1;
        while b.get(i) == Some(&b'%') && b.get(j..j + 2) == Some(b"25") && hex(b, j + 2, 2).is_some() {
            j += 2;
        }
        (b.get(i) == Some(&b'%')).then(|| hex(b, j, 2)).flatten().map(|x| (x as u8, j + 2))
    };
    let Some((first, mut end)) = byte(i) else { return Decoded::Same(1) };
    let mut letter = vec![first];
    let more = match first { 0xc2..=0xdf => 1, 0xe0..=0xef => 2, 0xf0..=0xf4 => 3, _ => 0 };
    for _ in 0..more {
        let Some((x, e)) = byte(end) else { return Decoded::Same(1) };
        letter.push(x);
        end = e;
    }
    match std::str::from_utf8(&letter).ok().and_then(|s| s.chars().next()) {
        Some(c) => seen(end - i, c),
        None => Decoded::Same(1),
    }
}

/// `&quot;`, `&#45;`…
fn entity(b: &[u8], i: usize) -> Decoded {
    let Some(end) = b[i..].iter().take(9).position(|c| *c == b';') else { return Decoded::Same(1) };
    let c = match &b[i + 1..i + end] {
        b"quot" => Some('"'),
        b"apos" => Some('\''),
        b"amp" => Some('&'),
        b"lt" => Some('<'),
        b"gt" => Some('>'),
        [b'#', b'x' | b'X', h @ ..] => hex(h, 0, h.len()).and_then(char::from_u32),
        [b'#', d @ ..] => std::str::from_utf8(d).ok().and_then(|d| d.parse().ok()).and_then(char::from_u32),
        _ => None,
    };
    c.map_or(Decoded::Same(1), |c| seen(end + 1, c))
}

impl View {
    /// `glue`: line breaks that are only there because we joined two pieces.
    fn new(src: &str, glue: &[usize]) -> Self {
        let b = src.as_bytes();
        let mut v = Self { text: String::with_capacity(b.len()), jumps: vec![] };
        let (mut i, mut from, mut glue) = (0, 0, glue.iter().peekable());
        while i < b.len() {
            let d = match b[i] {
                b'\n' if glue.next_if_eq(&&i).is_some() => Decoded::Is(1, None),
                b'\\' => backslash(b, i),
                b'%' => percent(b, i),
                b'&' => entity(b, i),
                0 => Decoded::Is(1, None),
                0xc2 | 0xe2 | 0xef => match src[i..].chars().next() {
                    Some(c) if invisible(c) => Decoded::Is(c.len_utf8(), None),
                    _ => Decoded::Same(1),
                },
                _ => Decoded::Same(1),
            };
            match d {
                Decoded::Same(n) => i += n,
                Decoded::Is(n, c) => {
                    v.text.push_str(&src[from..i]);
                    v.text.extend(c);
                    i += n;
                    from = i;
                    v.jumps.push((v.text.len(), from));
                }
            }
        }
        v.text.push_str(&src[from..]);
        v
    }

    /// Where the letter at `a` starts in the source.
    fn start(&self, a: usize) -> usize {
        let i = self.jumps.partition_point(|j| j.0 <= a);
        let (v, s) = if i == 0 { (0, 0) } else { self.jumps[i - 1] };
        s + (a - v)
    }
    /// Where the letter before `b` ends in the source.
    fn end(&self, b: usize) -> usize {
        let i = self.jumps.partition_point(|j| j.0 < b);
        match self.jumps.get(i) {
            Some((v, s)) if *v == b && b > 0 => *s,
            _ if i == 0 => b,
            _ => self.jumps[i - 1].1 + (b - self.jumps[i - 1].0),
        }
    }
    /// How the ASCII letter at `p` was written: with what (`\`, `%`, `&`, or 0 if as it is) and in how many bytes.
    fn written(&self, src: &str, p: usize) -> (u8, usize) {
        let (a, b) = (self.start(p), self.end(p + 1));
        if b - a <= 1 { (0, 1) } else { (src.as_bytes()[a], b - a) }
    }
}

// ---- Shapes

fn shapes(v: &View, mut found: impl FnMut(usize, usize)) {
    // Letters and edges are ASCII on purpose: with Unicode, the engine takes many times longer as soon
    // as there is an accent, and a key glued to an «ñ» would go unnoticed.
    static WHOLE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"-----BEGIN[A-Z +]*PRIVATE[ +]KEY[A-Z +]*-----(?s:.*?)(?:-----END[A-Z +]*PRIVATE[ +]KEY[A-Z +]*-----|\z)",
            r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?",
            r"|oc_(?:sk|pk|rk)_[A-Za-z0-9_-]{16,}",
            r"|sk-(?:proj|ant|or|svcacct|admin|lf)-[A-Za-z0-9_-]{12,}",
            // Something else before it is the end of a word: «task-force…».
            r"|(?:^|[^A-Za-z0-9])(?:sk|pk|rk)[-_][A-Za-z0-9_-]{16,}",
            r"|(?:AKIA|ASIA)[A-Z0-9]{16}",
            r"|(?:gh[pousr]_|github_pat_|gl[a-z]{2,4}-|npm_|hf_|gsk_|xai-|xox[a-z]-|xapp-|AIza|do[opr]_v1_|whsec_|shp(?:at|ca|pa|ss)_|pypi-|nvapi-|lin_api_|glsa_|pplx-|tvly-|sbp_|ntn_|dapi)[A-Za-z0-9_-]{16,}",
            r"|(?:ya29|hvs|hvb|SG)\.[A-Za-z0-9_.-]{16,}",
            // Telegram.
            r"|[0-9]{6,12}:[A-Za-z0-9_-]{30,}",
        ))
        .expect("our own regex")
    });
    // Here the secret is only the last part.
    static PART: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?i-u:bearer)[ \t+]+([A-Za-z0-9_.~+/=-]{16,})",
            r"|hooks\.slack\.com/[a-z-]+/([A-Za-z0-9/_-]{8,})",
            r"|discord(?:app)?\.com/api/(?:v[0-9]+/)?webhooks/[0-9]+/([A-Za-z0-9_-]{8,})",
            r#"|://[^\s/:@"'<>]{0,256}:([^\s/"'<>]+)@"#,
            r#"|(?:^|[\s"'(])(?:-[uU]|--(?:proxy-)?user)[ =]*(?:"[^":]{0,256}:([^"]+)"|'[^':]{0,256}:([^']+)'|[^\s:"']{0,256}:([^\s"']+))"#,
            r#"|(?i-u:sshpass[ \t]+-p)[ \t]*["']?([^\s"']+)"#,
            r"|(?i:login[ \t\r\n]+[^ \t\r\n]{1,256}[ \t\r\n]+password)[ \t\r\n]+([^\s]+)",
            r#"|(?i:password|passwd|pwd|passphrase|contraseñ?a|contrasena)[ \t]+(?i:is|es|was|era)[ \t]*:?[ \t]*["']?([^\s"']+)"#,
        ))
        .expect("our own regex")
    });
    for m in WHOLE.find_iter(&v.text) {
        let edge = m.as_str().chars().next().filter(|c| !c.is_ascii_alphanumeric() && *c != '-').map_or(0, char::len_utf8);
        // A dash in front is an edge too, except in «-----BEGIN».
        let edge = if edge == 0 && m.as_str().starts_with('-') && !m.as_str().starts_with("-----BEGIN") { 1 } else { edge };
        found(m.start() + edge, m.end());
    }
    for c in PART.captures_iter(&v.text) {
        if let Some(m) = c.iter().skip(1).flatten().next() {
            found(m.start(), m.end());
        }
    }
}

// ---- Names

fn is_quote(b: u8) -> bool {
    matches!(b, b'"' | b'\'' | b'`')
}
fn is_name(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'$') || b >= 0x80
}
/// In a list, what goes after it is its value. `sshpass` is a program, and what goes after it is an option.
fn names_the_next(name: &str) -> bool {
    is_secret_name(name) && !name.rsplit(['/', '\\']).next().is_some_and(|b| b.eq_ignore_ascii_case("sshpass"))
}
/// `{"name": "DB_PASSWORD", "value": "…"}`
fn holds_a_name(field: &str) -> bool {
    ["name", "key", "id", "k", "field", "variable", "var", "env", "header", "param", "parameter"].iter().any(|x| field.eq_ignore_ascii_case(x))
}
fn holds_a_value(field: &str) -> bool {
    ["value", "val", "v", "values", "default", "data"].iter().any(|x| field.eq_ignore_ascii_case(x))
}

/// Where a value with no quotes ends.
#[derive(Clone, Copy, PartialEq)]
enum Ends {
    /// At a space, or at the comma or semicolon before the next name.
    Field,
    /// At a space.
    Word,
    /// It has spaces inside.
    Line,
}

/// Looks for `name = value` in all its spellings, and gives where the values are.
struct Names<'a> {
    src: &'a str,
    view: &'a View,
    t: &'a [u8],
}

impl Names<'_> {
    fn written(&self, p: usize) -> (u8, usize) {
        self.view.written(self.src, p)
    }
    fn spaces(&self, mut p: usize, max: usize) -> usize {
        let end = p + max;
        while p < end && matches!(self.t.get(p), Some(b' ' | b'\t')) {
            p += 1;
        }
        p
    }

    /// The same, also going down to other lines.
    fn blanks(&self, p: usize) -> usize {
        p + self.t[p.min(self.t.len())..].iter().take(80).take_while(|b| b.is_ascii_whitespace()).count()
    }
    /// Where the line that `p` is in ends.
    fn line_end(&self, p: usize) -> usize {
        p + self.t[p..].iter().take_while(|b| !matches!(b, b'\r' | b'\n')).count()
    }

    /// The name that ends right before `p`, leaving out quotes and brackets.
    fn name(&self, p: usize) -> Option<(usize, usize)> {
        let back = |mut i: usize, max: usize, f: fn(u8) -> bool| {
            let stop = i.saturating_sub(max);
            while i > stop && f(self.t[i - 1]) {
                i -= 1;
            }
            i
        };
        let end = back(p, 3, |b| matches!(b, b' ' | b'\t'));
        let end = back(end, 4, |b| is_quote(b) || matches!(b, b'[' | b']'));
        let mut start = back(end, 80, is_name);
        while !self.view.text.is_char_boundary(start) {
            start += 1;
        }
        (start < end).then_some((start, end))
    }

    fn secrecy(&self, (a, b): (usize, usize)) -> Secrecy {
        let name = &self.view.text[a..b];
        let mut s = secrecy(name);
        if s != Secrecy::Yes && a > 0 {
            // `\token=` looks like a tab and «oken».
            if matches!(self.t[a - 1], b'\n' | b'\t') && self.written(a - 1).0 == b'\\' {
                let letter = self.src.as_bytes()[self.view.end(a) - 1] as char;
                s = secrecy(&format!("{letter}{name}"));
            }
            // «api key: …»
            if name.eq_ignore_ascii_case("key") && self.t[a - 1] == b' ' {
                if let Some((c, _)) = self.name(a) {
                    s = secrecy(&self.view.text[c..b]);
                }
            }
        }
        s
    }

    /// What is between the quotes, and where it goes on. The one that closes is not written with more bars than the one that opens.
    fn quoted(&self, p: usize) -> (usize, usize, usize) {
        let (q, (how, long), mut a) = (self.t[p], self.written(p), p + 1);
        if self.t.get(a) == Some(&q) && self.t.get(a + 1) == Some(&q) {
            a += 2;
        }
        let mut i = a;
        while i < self.t.len() {
            if self.t[i] == b'\n' && self.written(i).0 == 0 {
                return (a, i, i);
            }
            if self.t[i] == q {
                let (h, l) = self.written(i);
                let barred = how != b'\\' && i > a && self.t[i - 1] == b'\\';
                if !barred && (h == 0 || (h == how && l <= long)) {
                    return (a, i, i + 1);
                }
            }
            i += 1;
        }
        (a, i, i)
    }

    /// The same, with nothing to say where it ends. `sep`: how the `=` before it was written.
    fn bare(&self, p: usize, sep: usize, ends: Ends) -> (usize, usize, usize) {
        let line = ends == Ends::Line;
        let (how, equals) = (self.written(sep).0, self.t[sep] == b'=');
        let mut i = p;
        while i < self.t.len() {
            let c = self.t[i];
            if c.is_ascii_whitespace() || is_quote(c) || matches!(c, b'&' | b';' | b',' | b'<') {
                let w = self.written(i).0;
                let same = w == 0 || w == how;
                let stop = match c {
                    b' ' | b'\t' if line => false,
                    b' ' => same,
                    b'&' => same && equals,
                    b'<' => w == 0 && self.t.get(i + 1) == Some(&b'/'),
                    b';' | b',' => w == 0 && ends == Ends::Field && self.another(i + 1),
                    _ => same || w == b'\\',
                };
                if stop {
                    break;
                }
            }
            i += 1;
        }
        let mut b = i;
        while b > p && !line && matches!(self.t[b - 1], b')' | b'}' | b']' | b',' | b';' | b'.') {
            b -= 1;
        }
        (p, b, i)
    }

    /// The value is on the line below, if that line does not start with another name.
    fn below(&self, p: usize) -> Option<usize> {
        let breaks = self.t.get(p..)?.iter().take(2).take_while(|b| matches!(b, b'\r' | b'\n')).count();
        let q = self.spaces(p + breaks, 80);
        if breaks == 0 || self.t.get(q)?.is_ascii_whitespace() {
            return None;
        }
        // In base64 it can end in `=` without being a name.
        let line = || &self.view.text[q..self.line_end(q)];
        (!self.another(q) || (line().ends_with('=') && looks_like_key(line()))).then_some(q)
    }

    /// `password: |` and `password: >-`: all the lines below that are further in than the name at `name`.
    fn block(&self, name: usize, p: usize) -> Option<(usize, usize)> {
        if !matches!(self.t.get(p), Some(b'|' | b'>')) {
            return None;
        }
        let p = p + 1 + self.t[p + 1..].iter().take(2).take_while(|b| matches!(b, b'0'..=b'9' | b'+' | b'-')).count();
        let p = self.spaces(p, 80);
        let first = if self.t.get(p) == Some(&b'#') { self.line_end(p) } else { p };
        if !matches!(self.t.get(first), Some(b'\r' | b'\n')) {
            return None;
        }
        let before = &self.t[name.saturating_sub(200)..name];
        let line = before.iter().rposition(|b| *b == b'\n').map_or(before, |i| &before[i + 1..]);
        let deep = line.iter().take_while(|b| matches!(b, b' ' | b'-')).count();
        let (mut i, mut found) = (first, None);
        while i < self.t.len() {
            i += 1;
            let start = i + self.t[i..].iter().take_while(|b| matches!(b, b' ' | b'\t')).count();
            let end = self.line_end(start);
            if end > start {
                if start - i <= deep {
                    break;
                }
                found = Some((found.map_or(start, |f: (usize, usize)| f.0), end));
            }
            i = end;
        }
        found.or_else(|| self.below(first).map(|a| (a, self.line_end(a))))
    }

    /// Another `name=` starts here: the comma was not part of the value.
    fn another(&self, p: usize) -> bool {
        let p = self.spaces(p, 2);
        let p = p + usize::from(self.t.get(p).is_some_and(|b| is_quote(*b)));
        let n = self.t[p..].iter().take(41).take_while(|b| is_name(**b) || **b == b' ').count();
        let e = p + n + usize::from(self.t.get(p + n).is_some_and(|b| is_quote(*b)));
        n > 0 && matches!(self.t.get(e), Some(b'=' | b':'))
    }

    /// Everything inside `{…}` or `[…]` except the names. Gives where it closes.
    fn inside(&self, mut p: usize, mut found: impl FnMut(usize, usize)) -> usize {
        let mut open = 0;
        while p < self.t.len() {
            match self.t[p] {
                b'{' | b'[' => (open, p) = (open + 1, p + 1),
                b'}' | b']' => {
                    (open, p) = (open - 1, p + 1);
                    if open == 0 {
                        return p;
                    }
                }
                b',' | b':' | b'=' | b'>' | b'(' | b')' | b';' => p += 1,
                c if c.is_ascii_whitespace() => p += 1,
                c => {
                    let (a, b, next) = if is_quote(c) {
                        self.quoted(p)
                    } else {
                        let n = self.t[p..].iter().take_while(|b| !b.is_ascii_whitespace() && !is_quote(**b) && !matches!(**b, b',' | b':' | b'}' | b']' | b'{' | b'[')).count().max(1);
                        (p, p + n, p + n)
                    };
                    p = next.max(p + 1);
                    if self.t.get(self.spaces(p, 3)) != Some(&b':') {
                        found(a, b);
                    }
                }
            }
        }
        p
    }

    /// Secrets with no sign in between, because of the order they are given to.
    fn orders(&self, mut hide: impl FnMut(usize, usize)) {
        let apart = |b: u8| b.is_ascii_whitespace() || is_quote(b) || b"()[]{},;|&<>".contains(&b);
        let closes = |p: usize| self.t.get(p + 1).is_none_or(|b| b.is_ascii_whitespace() || b",:;)]}".contains(b));
        let (mut orders, mut i) = (Orders::default(), 0);
        while i < self.t.len() {
            if apart(self.t[i]) {
                // An order goes on below if what is there is an option.
                if matches!(self.t[i], b';' | b'|' | b'&') || (self.t[i] == b'\n' && self.t.get(self.blanks(i)) != Some(&b'-')) {
                    orders = Orders::default();
                }
                i += 1;
                continue;
            }
            let end = i + self.t[i..].iter().take_while(|b| !apart(**b)).count();
            let word = i;
            i = end;
            let Some(f) = orders.word(&self.view.text[word..end]) else { continue };
            let mut p = word + f.from;
            if p == end {
                let next = self.t.get(p).copied().unwrap_or(b' ');
                p = match next {
                    q if is_quote(q) && !f.quoted && !closes(p) => p,
                    b'{' | b'(' | b'[' => p,
                    _ if f.glued => continue,
                    // `"password": …` is not `PASSWORD '…'`.
                    q if f.quoted && is_quote(q) => continue,
                    // `"-p", "…"`: that quote closed the option.
                    q if is_quote(q) => {
                        let q = self.blanks(p + 1);
                        let q = if self.t.get(q) == Some(&b',') { self.blanks(q + 1) } else { q };
                        if !self.t.get(q).is_some_and(|b| is_quote(*b)) {
                            continue;
                        }
                        q
                    }
                    _ => self.spaces(p, 80),
                };
            }
            let Some(first) = self.t.get(p).copied().filter(|b| !b.is_ascii_whitespace()) else { continue };
            if f.quoted && !is_quote(first) {
                continue;
            }
            let (a, b, next) = if is_quote(first) { self.quoted(p) } else { self.bare(p, p - 1, if f.line { Ends::Line } else { Ends::Word }) };
            let v = &self.view.text[a..b];
            match v.find(':') {
                Some(n) if f.colon => hide(a + n + 1, b),
                None if f.colon => {}
                _ => hide(a + scheme(v), b),
            }
            i = next.max(end);
        }
    }

    fn search(&self, mut found: impl FnMut(usize, usize)) {
        let mut hide = |a: usize, b: usize| {
            let v = &self.view.text[a..b];
            if !matches!(v, "" | "null" | "true" | "false" | "none" | "None" | "undefined") && !already_masked(v) {
                found(a, b);
            }
        };
        // `{"name":…,"value":…}`: where the name of a secret ended, or a value whose name has not come yet.
        let (mut named, mut waiting): (Option<usize>, Option<(usize, usize)>) = (None, None);
        let near = |from: usize, to: usize| to >= from && to - from < 200 && !self.t[from..to].contains(&b'}');
        let mut i = 0;
        while i < self.t.len() {
            let c = self.t[i];
            i += 1;
            if !matches!(c, b':' | b'=' | b'>' | b',') {
                continue;
            }
            let (sep, Some(at)) = (i - 1, self.name(i - 1)) else { continue };
            let name = &self.view.text[at.0..at.1];
            if c == b',' {
                let quoted = at.0 > 1 && is_quote(self.t[at.0 - 1]) && self.t[at.1] == self.t[at.0 - 1];
                if !quoted {
                    continue;
                }
                // `["Authorization", "…"]`, in a JSON that did not arrive whole; and `define('DB_PASSWORD', '…')`.
                let before = &self.t[at.0.saturating_sub(100)..at.0 - 1];
                let before = before.trim_ascii_end();
                let secret = match secrecy(name.trim_start_matches('-')) {
                    Secrecy::Yes if !names_the_next(name.trim_start_matches('-')) => false,
                    Secrecy::Yes => before.ends_with(b"[") || before.ends_with(b"(") || name.starts_with("--"),
                    // The salts of WordPress.
                    Secrecy::Maybe => before.strip_suffix(b"(").is_some_and(|b| b.trim_ascii_end().to_ascii_lowercase().ends_with(b"define")),
                    Secrecy::No => false,
                };
                let p = self.blanks(i);
                if secret && self.t.get(p).is_some_and(|b| is_quote(*b)) {
                    let (a, b, next) = self.quoted(p);
                    hide(a + scheme(&self.view.text[a..b]), b);
                    i = next.max(i);
                }
                continue;
            }
            if c == b'>' {
                // `<password>…</password>`
                if at.0 > 0 && self.t[at.0 - 1] == b'<' && at.1 == sep && is_secret_name(name) {
                    let n = self.t[i..].iter().position(|b| *b == b'<').unwrap_or(self.t.len() - i);
                    hide(i, i + n);
                    i += n;
                }
                continue;
            }
            // `:=`, `=>`, `==`
            let mut p = i + usize::from(matches!(self.t.get(i), Some(b'=' | b'>')));
            p = self.spaces(p, 3);
            p = self.below(p).unwrap_or(p);
            let Some(first) = self.t.get(p).copied() else { continue };
            let read = |line| if is_quote(first) { self.quoted(p) } else { self.bare(p, sep, if line { Ends::Line } else { Ends::Field }) };

            let mut secret = self.secrecy(at);
            if holds_a_name(name) {
                let a = p + usize::from(is_quote(first));
                let n = self.t[a..].iter().take(100).take_while(|b| is_name(**b)).count();
                if self.view.text.get(a..a + n).is_some_and(|v| is_secret_name(v.trim_start_matches('-'))) {
                    named = Some(a + n);
                    // A piece of a multipart form: the value comes after an empty line.
                    let gap = self.t[a + n..].iter().skip(1).take_while(|b| matches!(b, b'\r' | b'\n')).count();
                    let from = a + n + 1 + gap;
                    if self.t.get(a + n + 1..from).is_some_and(|g| g.iter().filter(|b| **b == b'\n').count() > 1) {
                        let line = self.t[from..].iter().take_while(|b| !matches!(b, b'\r' | b'\n')).count();
                        hide(from, from + line);
                        i = from + line;
                    }
                    if let Some((a, b)) = waiting.take().filter(|w| near(w.1, at.0)) {
                        hide(a, b);
                    }
                }
            } else if holds_a_value(name) {
                if named.take().is_some_and(|n| near(n, at.0)) {
                    secret = Secrecy::Yes;
                } else if is_quote(first) {
                    // As far as it is worth looking: what goes after it is looked at again.
                    let (a, b, _) = self.quoted(p);
                    waiting = Some((a, b));
                    if b - a > 200 {
                        waiting = None;
                    }
                }
            }
            match secret {
                Secrecy::No => {}
                Secrecy::Maybe => {
                    let n = self.t[p..].iter().skip(1).take(300).take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=' | b'~')).count();
                    let a = p + usize::from(is_quote(first));
                    if looks_like_key(&self.view.text.get(a..p + 1 + n).unwrap_or_default().replace(char::is_whitespace, " ")) {
                        hide(a, p + 1 + n);
                        i = p + 1 + n;
                    }
                }
                Secrecy::Yes if matches!(first, b'{' | b'[') => i = self.inside(p, &mut hide),
                Secrecy::Yes if c == b':' && matches!(first, b'|' | b'>') && self.block(at.0, p).is_some() => {
                    let (a, b) = self.block(at.0, p).unwrap_or_default();
                    hide(a, b);
                    i = b;
                }
                Secrecy::Yes => {
                    // `!!str …`
                    let (a, b, next) = read(takes_the_line(name) || (c == b':' && first == b'!'));
                    hide(a + scheme(&self.view.text[a..b]), b);
                    i = next.max(i);
                }
            }
        }
        self.orders(&mut hide);
        // `--password …`, with nothing but a space.
        static FLAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"--([A-Za-z][A-Za-z0-9_-]{1,60})[ \t]+").expect("our own regex"));
        for c in FLAG.captures_iter(&self.view.text) {
            let end = c[0].len() + c.get(0).map_or(0, |m| m.start());
            if is_secret_name(&c[1]) && self.t.get(end).is_some_and(|b| *b != b'-') {
                let (a, b, _) = if is_quote(self.t[end]) { self.quoted(end) } else { self.bare(end, end - 1, Ends::Word) };
                hide(a, b);
            }
        }
    }
}

// ---- Putting it together

/// A text in UTF-16 read as if it were UTF-8 has a zero next to almost every letter.
pub(crate) fn from_utf16(s: &str) -> Cow<'_, str> {
    let zeros = s.bytes().filter(|b| *b == 0).count();
    if zeros * 4 > s.len() { s.replace(['\0', '\u{fffd}'], "").into() } else { s.into() }
}

#[derive(Clone, Copy)]
pub(crate) struct Masker<'a>(pub Option<&'a Secret>);

impl Masker<'_> {
    pub fn text(self, s: &str) -> String {
        let s = &*from_utf16(s);
        let inside = self.json(s);
        let s = inside.as_deref().unwrap_or(s);
        replace(s, &self.edits(s, &[]))
    }

    /// A whole JSON, if by going through it something comes up that has to be masked.
    fn json(self, s: &str) -> Option<String> {
        if !s.trim_start().starts_with(['{', '[']) || values(s) > MAX_VALUES {
            return None;
        }
        let mut v = serde_json::from_str(s).ok()?;
        self.value(&mut v).then(|| v.to_string())
    }

    /// Gives whether it has changed anything.
    pub fn value(self, v: &mut Value) -> bool {
        match v {
            Value::String(s) => self.string(s),
            Value::Array(l) => {
                let mut changed = self.pieces(l);
                // `["Authorization", "…"]` and `["--password", "…"]`
                let pair = l.len() == 2;
                for i in 1..l.len() {
                    let secret = l[i - 1].as_str().is_some_and(|n| (pair || n.starts_with("--")) && names_the_next(n.trim_start_matches('-')));
                    if secret && l[i].is_string() {
                        let name = l[i - 1].as_str().unwrap_or_default().to_string();
                        changed |= self.leaves(&name, &mut l[i]);
                    }
                }
                changed |= self.order(l);
                l.iter_mut().fold(changed, |c, x| self.value(x) || c)
            }
            Value::Object(m) => {
                let named = m.iter().any(|(k, v)| holds_a_name(k) && v.as_str().is_some_and(is_secret_name));
                let mut changed = false;
                for (k, v) in m.iter_mut() {
                    changed |= if self.hides(k, v, named) { self.leaves(k, v) } else { self.value(v) };
                }
                if m.keys().any(|k| replace(k, &self.edits(k, &[])) != *k) {
                    *m = std::mem::take(m).into_iter().map(|(k, v)| (self.text(&k), v)).collect();
                    changed = true;
                }
                changed
            }
            _ => false,
        }
    }

    /// `["docker", "login", "-p", "…"]`
    fn order(self, l: &mut [Value]) -> bool {
        let (mut orders, mut waiting, mut changed) = (Orders::default(), None, false);
        for x in l {
            let Value::String(s) = x else { return changed };
            let (at, colon) = match waiting.take() {
                Some(colon) => (0, colon),
                None => match orders.word(s) {
                    Some(f) if f.from < s.len() => (f.from, f.colon),
                    Some(f) if f.glued || f.quoted => continue,
                    Some(f) => {
                        waiting = Some(f.colon);
                        continue;
                    }
                    None => continue,
                },
            };
            let at = if colon { s[at..].find(':').map(|n| at + n + 1) } else { Some(at) };
            let Some(at) = at.filter(|at| *at < s.len() && !already_masked(&s[*at..])) else { continue };
            let edits = self.settle(s, vec![Edit { from: at, to: s.len(), by: HIDDEN.into(), shape: false }], &[]);
            changed |= !edits.is_empty();
            *s = replace(s, &edits);
        }
        changed
    }

    /// `named`: next to it there is the name of a secret.
    fn hides(self, name: &str, v: &Value, named: bool) -> bool {
        match secrecy(name) {
            Secrecy::Yes => true,
            Secrecy::Maybe if v.as_str().is_some_and(looks_like_key) => true,
            _ => named && holds_a_value(name),
        }
    }

    fn string(self, s: &mut String) -> bool {
        let t = self.text(s);
        let changed = t != *s;
        *s = t;
        changed
    }

    /// Everything that goes under the name of a secret.
    fn leaves(self, name: &str, v: &mut Value) -> bool {
        match v {
            Value::String(s) if s.is_empty() || already_masked(&s[scheme(s)..]) => false,
            Value::String(s) => {
                let mut l = self.edits(s, &[]);
                l.retain(|e| e.shape);
                let from = if takes_the_line(name) { scheme(s) } else { 0 };
                l.push(Edit { from, to: s.len(), by: HIDDEN.into(), shape: false });
                *s = replace(s, &self.settle(s, l, &[]));
                true
            }
            Value::Number(_) => {
                *v = HIDDEN.into();
                true
            }
            // All of them: `any` would stop at the first.
            Value::Array(l) => l.iter_mut().filter_map(|x| self.leaves(name, x).then_some(())).count() > 0,
            Value::Object(m) => m.iter_mut().filter_map(|(_, x)| self.leaves(name, x).then_some(())).count() > 0,
            _ => false,
        }
    }

    /// The texts of a list are read one after another: a key can start in one and end in the next.
    fn pieces(self, l: &mut [Value]) -> bool {
        let mut texts: Vec<&mut String> = l
            .iter_mut()
            .filter_map(|x| match x {
                Value::String(s) => Some(s),
                Value::Object(m) => match m.get_mut("text") {
                    Some(Value::String(s)) => Some(s),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        if texts.len() < 2 {
            return false;
        }
        let whole = texts.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("\n");
        let mut starts = vec![0];
        starts.extend(texts.iter().scan(0, |n, s| {
            *n += s.len() + 1;
            Some(*n)
        }));
        let glue: Vec<usize> = starts[1..texts.len()].iter().map(|n| n - 1).collect();
        // The ones in a single piece are seen later, each in its own.
        let across: Vec<Edit> = self.edits(&whole, &glue).into_iter().filter(|e| glue.iter().any(|g| (e.from..e.to).contains(g))).collect();
        for (s, from) in texts.iter_mut().zip(&starts) {
            let to = from + s.len();
            let mine: Vec<Edit> = across
                .iter()
                .filter(|e| e.from < to && e.to > *from)
                .map(|e| Edit { from: e.from.max(*from) - from, to: e.to.min(to) - from, by: if e.from >= *from { e.by.clone() } else { String::new() }, shape: e.shape })
                .collect();
            **s = replace(s, &mine);
        }
        !across.is_empty()
    }

    fn edits(self, s: &str, glue: &[usize]) -> Vec<Edit> {
        let view = View::new(s, glue);
        let mut l = vec![];
        let edit = |a: usize, b: usize, by, shape| Edit { from: view.start(a), to: view.end(b), by, shape };
        shapes(&view, |a, b| {
            let key = &view.text[a..b];
            l.push(edit(a, b, if key.starts_with("-----BEGIN") { "[private key]".into() } else { mask(key) }, true));
        });
        Names { src: s, view: &view, t: view.text.as_bytes() }.search(|a, b| l.push(edit(a, b, HIDDEN.into(), false)));
        if l.is_empty() {
            return l;
        }
        let ours = self.ours(&view);
        self.settle(s, l, &ours)
    }

    /// Where our own canaries are.
    fn ours(self, v: &View) -> Vec<(usize, usize)> {
        static CANARY: LazyLock<Regex> = LazyLock::new(|| Regex::new("sk-[A-Za-z0-9]{48}").expect("our own regex"));
        let Some(secret) = self.0 else { return vec![] };
        CANARY.find_iter(&v.text).take(MAX_CANARIES).filter(|m| secret.is_canary(m.as_str())).map(|m| (v.start(m.start()), v.end(m.end()))).collect()
    }

    /// In order, without overlaps and without touching what is ours.
    fn settle(self, s: &str, mut l: Vec<Edit>, ours: &[(usize, usize)]) -> Vec<Edit> {
        let found;
        let ours = if ours.is_empty() {
            found = self.ours(&View::new(s, &[]));
            &found[..]
        } else {
            ours
        };
        // Of two that start together, the longest; and if they are the same, the one that says which kind it was.
        l.sort_by_key(|e| (e.from, usize::MAX - e.to, !e.shape));
        let mut out: Vec<Edit> = vec![];
        for e in l {
            match out.last_mut().filter(|o| e.from < o.to) {
                Some(o) if e.to > o.to => (o.to, o.by) = (e.to, HIDDEN.into()),
                Some(_) => {}
                None => out.push(e),
            }
        }
        if ours.is_empty() {
            return out;
        }
        let mut rest = vec![];
        for e in out {
            let mut from = e.from;
            // «Bearer » and the like say nothing.
            let mut keep = |a: usize, b: usize, by: String| {
                if b > a && !(b - a < 9 && s[a..b].bytes().all(|c| c.is_ascii_alphabetic() || c.is_ascii_whitespace() || is_quote(c))) {
                    rest.push(Edit { from: a, to: b, by, shape: e.shape });
                }
            };
            for (a, b) in ours.iter().skip(ours.partition_point(|o| o.1 <= e.from)).take_while(|o| o.0 < e.to) {
                keep(from, *a, HIDDEN.into());
                from = *b;
            }
            let by = if from == e.from { e.by.clone() } else { HIDDEN.into() };
            if from == e.from {
                rest.push(Edit { from, to: e.to, by, shape: e.shape });
            } else {
                keep(from, e.to, by);
            }
        }
        rest
    }
}

fn replace(s: &str, l: &[Edit]) -> String {
    let (mut t, mut from) = (String::with_capacity(s.len()), 0);
    for e in l {
        t.push_str(&s[from..e.from]);
        t.push_str(&e.by);
        from = e.to;
    }
    t.push_str(&s[from..]);
    t
}
