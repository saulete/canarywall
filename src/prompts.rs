//! What the bots write in the fake gateway. Off unless requested.
//!
//! Everything stored here was written by a stranger: the panel always shows it as text. It goes in a
//! file separate from the log, with its own caps, and is erased whole when the personal data expires.
use std::{
    fs::File,
    io::Write,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};

use axum::{
    body::{Body, Bytes, HttpBody},
    extract::Request,
    http::{header, HeaderMap, Method},
};
use chrono::{DateTime, Local, TimeDelta};
use futures_util::{stream, StreamExt};
use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{canary::Secret, lock::Take, log::Event, traps::mask};

/// Bodies in memory at once. Above this, the hit is logged without its prompt.
pub const AT_ONCE: usize = 8;
/// How long the body is waited for; after that, whatever there is gets stored.
pub const WAIT: Duration = Duration::from_secs(5);
/// So that a flood does not push out the ones already there.
pub const PER_MINUTE: u32 = 20;
const MINUTE: Duration = Duration::from_secs(60);
const MAX_READ: usize = 1024 * 1024;
/// The panel loads the whole file.
const MAX_FILE: usize = 64 * 1024 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub prompts: bool,
    file: String,
    /// What is read from each request, at most.
    max_read_bytes: usize,
    /// The size of each stored prompt, at most.
    max_stored_bytes: usize,
    /// Prompts that are kept; the oldest are erased.
    max_prompts: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            prompts: false,
            file: "prompts.jsonl".into(),
            max_read_bytes: 256 * 1024,
            max_stored_bytes: 64 * 1024,
            max_prompts: 500,
        }
    }
}

impl Config {
    pub fn validate(&self) -> Result<(), String> {
        let within = |n: &str, v: usize, max: usize| {
            let ok = (1024..=max).contains(&v);
            ok.then_some(()).ok_or(format!("[capture] `{n}` must be between 1024 and {max}"))
        };
        within("max_read_bytes", self.max_read_bytes, MAX_READ)?;
        within("max_stored_bytes", self.max_stored_bytes, self.max_read_bytes)?;
        if self.max_prompts == 0 || self.max_prompts.saturating_mul(self.max_stored_bytes) > MAX_FILE {
            return Err(format!(
                "[capture] `max_prompts` must be 1 or more, and times `max_stored_bytes`, at most {MAX_FILE}"
            ));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Default, PartialEq, Debug)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    /// The messages were understood.
    Messages,
    /// It is not a known request: the start is kept, as-is.
    #[default]
    Plain,
    /// It came compressed and is not decompressed: it could be a thousand times larger.
    Compressed,
}

#[derive(Serialize, Deserialize, Clone, Copy, Default, PartialEq, Debug)]
#[serde(rename_all = "kebab-case")]
pub enum Key {
    Canary,
    Foreign,
    #[default]
    None,
}

#[derive(Serialize, Deserialize, Default, Debug)]
#[serde(default)]
pub struct Message {
    pub role: String,
    pub text: String,
    /// Messages that were just before and were not stored, for lack of room.
    pub omitted: usize,
}

#[derive(Serialize, Deserialize, Default, Debug)]
#[serde(default)]
pub struct Prompt {
    pub id: String,
    pub time: String,
    pub ip: String,
    pub ip_verified: bool,
    pub path: String,
    pub user_agent: String,
    pub key: Key,
    pub format: Format,
    /// What was read. If truncated, the bot was sending more, or took too long or left.
    pub bytes: usize,
    pub truncated: bool,
    pub model: String,
    pub stream: Option<bool>,
    pub max_tokens: Option<u64>,
    pub tools: Vec<String>,
    /// The ones it carried, even if not all were stored.
    pub n_messages: usize,
    /// Some message lost its middle part, or was left out.
    pub trimmed: bool,
    pub messages: Vec<Message>,
}

pub struct Prompts {
    cfg: Config,
    days: u32,
    secret: Secret,
    slots: Arc<Semaphore>,
    /// When the current minute started and how many it has had.
    minute: Mutex<Option<(Instant, u32)>>,
    /// It also serves as a turn: parsing and writing happen one at a time.
    log: Mutex<Inner>,
}

struct Inner {
    file: Option<File>,
    lines: usize,
}

/// The start of a body, waiting to learn whether the request ends in a decoy. If not, it is dropped.
pub struct Capture {
    prompts: Arc<Prompts>,
    body: Bytes,
    truncated: bool,
    is_compressed: bool,
    _slot: OwnedSemaphorePermit,
}

impl Prompts {
    /// `days`: the personal-data days. With 0 nothing is captured.
    pub fn new(mut cfg: Config, days: u32, secret: Secret) -> Self {
        if cfg.prompts && days == 0 {
            eprintln!("prompt capture: off, because with 0 days no personal data is stored.");
            cfg.prompts = false;
        }
        let mut file = None;
        if cfg.prompts {
            match open_file(&cfg.file) {
                Ok(f) => file = Some(f),
                Err(e) => eprintln!("{}: {e}. Prompts are not stored.", cfg.file),
            }
        }
        let lines = std::fs::read(&cfg.file).map_or(0, |t| t.iter().filter(|b| **b == b'\n').count());
        Self {
            cfg,
            days,
            secret,
            slots: Arc::new(Semaphore::new(AT_ONCE)),
            minute: Mutex::default(),
            log: Mutex::new(Inner { file, lines }),
        }
    }

    pub fn active(&self) -> bool {
        self.cfg.prompts
    }

    /// Reads the start of the body and returns the request as it was: the site, if asked, still receives it whole.
    pub async fn read(self: &Arc<Self>, req: Request) -> (Request, Option<Capture>) {
        if !self.active() || req.method() != Method::POST || req.body().is_end_stream() {
            return (req, None);
        }
        let Ok(slot) = self.slots.clone().try_acquire_owned() else {
            return (req, None);
        };
        let is_compressed = is_compressed(req.headers());
        let (parts, body) = req.into_parts();
        let mut rest = body.into_data_stream();
        // It is copied into a single block: keeping the chunks as they arrive would take much more if they are tiny.
        let (mut read_buf, mut extra) = (Vec::new(), None);
        let max = self.cfg.max_read_bytes;
        let reading = async {
            while let Some(chunk) = rest.next().await {
                match chunk {
                    Ok(mut b) if b.len() > max - read_buf.len() => {
                        read_buf.extend_from_slice(&b.split_to(max - read_buf.len()));
                        extra = Some(Ok(b));
                        return false;
                    }
                    Ok(b) => read_buf.extend_from_slice(&b),
                    Err(e) => {
                        extra = Some(Err(e));
                        return false;
                    }
                }
            }
            true
        };
        let whole = tokio::time::timeout(WAIT, reading).await.unwrap_or(false);
        let body = Bytes::from(read_buf);
        let front = stream::iter([Ok(body.clone())].into_iter().chain(extra));
        let req = Request::from_parts(parts, Body::from_stream(front.chain(rest)));
        (req, Some(Capture { prompts: self.clone(), body, truncated: !whole, is_compressed, _slot: slot }))
    }

    fn fits_this_minute(&self, now: Instant) -> bool {
        let mut minute = self.minute.take();
        let (start, n) =
            minute.filter(|(t, _)| now.saturating_duration_since(*t) < MINUTE).unwrap_or((now, 0));
        *minute = Some((start, n.saturating_add(1)));
        n < PER_MINUTE
    }

    fn write(&self, log: &mut Inner, p: &Prompt) -> std::io::Result<()> {
        let Some(f) = log.file.as_mut() else { return Ok(()) };
        f.write_all((serde_json::to_string(p)? + "\n").as_bytes())?;
        log.lines += 1;
        // With a margin, to avoid rewriting too often.
        let max = self.cfg.max_prompts;
        if log.lines > max + max / 10 {
            let excess = log.lines - max;
            self.rewrite(log, |i, _| i >= excess)?;
        }
        Ok(())
    }

    /// With the log held: keeps only the lines `remaining` says to keep.
    fn rewrite(&self, log: &mut Inner, remaining: impl Fn(usize, &str) -> bool) -> std::io::Result<()> {
        let text = String::from_utf8_lossy(&std::fs::read(&self.cfg.file)?).into_owned();
        let lines: Vec<&str> = text.lines().enumerate().filter(|(i, l)| remaining(*i, l)).map(|(_, l)| l).collect();
        if lines.len() == text.lines().count() {
            return Ok(());
        }
        let fresh = format!("{}.nuevo", self.cfg.file);
        let mut f = create_file(&fresh)?;
        for l in &lines {
            f.write_all(l.as_bytes())?;
            f.write_all(b"\n")?;
        }
        std::fs::rename(&fresh, &self.cfg.file)?;
        log.lines = lines.len();
        if log.file.is_some() {
            log.file = Some(open_file(&self.cfg.file)?);
        }
        Ok(())
    }

    fn current(&self, p: &Prompt) -> bool {
        let ratelimit = Local::now() - TimeDelta::days(self.days.into());
        DateTime::parse_from_rfc3339(&p.time).is_ok_and(|h| h > ratelimit)
    }

    /// Erases the expired ones, also if capture was turned off afterwards.
    fn clean(&self) -> std::io::Result<()> {
        if !std::path::Path::new(&self.cfg.file).exists() {
            return Ok(());
        }
        let remaining = |_, l: &str| serde_json::from_str(l).is_ok_and(|p| self.current(&p));
        self.rewrite(&mut self.log.take(), remaining)
    }

    pub async fn expire(self: Arc<Self>) {
        loop {
            let p = self.clone();
            match tokio::task::spawn_blocking(move || p.clean()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => eprintln!("prompt retention: {e}"),
                Err(e) => eprintln!("prompt retention: {e}"),
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    }

    /// The stored ones, oldest to newest.
    pub fn all(&self) -> Vec<Prompt> {
        let text = std::fs::read(&self.cfg.file).unwrap_or_default();
        let lines = text.split(|b| *b == b'\n');
        lines.filter_map(|l| serde_json::from_slice(l).ok()).filter(|p| self.current(p)).collect()
    }
}

impl Capture {
    /// The request ended in a decoy: it is stored in the background and the event is left linked to it.
    pub fn save(self, event: &mut Event) {
        if !self.prompts.fits_this_minute(Instant::now()) {
            return;
        }
        event.prompt = Some(format!("{:016x}", rand::random::<u64>()));
        let e = event.clone();
        // The slot goes with `self`: until it is written, it keeps counting.
        tokio::task::spawn_blocking(move || {
            let mut log = self.prompts.log.take();
            let p = self.parse(&e);
            if let Err(e) = self.prompts.write(&mut log, &p) {
                eprintln!("prompts: {e}");
            }
        });
    }

    fn parse(&self, e: &Event) -> Prompt {
        let max = self.prompts.cfg.max_stored_bytes;
        let mut p = Prompt {
            id: e.prompt.clone().unwrap_or_default(),
            time: e.time.clone(),
            ip: e.ip.clone(),
            ip_verified: e.ip_verified,
            path: e.path.clone(),
            user_agent: e.user_agent.clone(),
            key: match () {
                _ if e.canary_used => Key::Canary,
                _ if e.presented_key.is_some() => Key::Foreign,
                _ => Key::None,
            },
            bytes: self.body.len(),
            truncated: self.truncated,
            ..Default::default()
        };
        if self.is_compressed {
            p.format = Format::Compressed;
            return p;
        }
        let clean = |s: &str| mask_keys(s, &self.prompts.secret);
        let request = serde_json::from_slice::<Value>(&self.body).ok();
        let messages = request.as_ref().map(messages).unwrap_or_default();
        if let (Some(v), false) = (&request, messages.is_empty()) {
            p.format = Format::Messages;
            p.model = head(&clean(v["model"].as_str().unwrap_or_default()), 100).into();
            p.stream = v["stream"].as_bool();
            p.max_tokens = ["max_tokens", "max_completion_tokens", "max_output_tokens"].iter().find_map(|k| v[k].as_u64());
            let name = |t: &Value| t["function"]["name"].as_str().or(t["name"].as_str()).map(|n| head(&clean(n), 64).to_string());
            let mut spent = 0;
            let fits = |h: &String| {
                spent += json_len(h) + 3;
                spent <= max / 4
            };
            p.tools = v["tools"].as_array().into_iter().flatten().filter_map(name).take_while(fits).collect();
            p.n_messages = messages.len();
            let messages = messages.into_iter().map(|(role, t)| (head(&clean(&role), 32).to_string(), clean(&t))).collect();
            (p.messages, p.trimmed) = split_messages(messages, max - spent.min(max / 4));
        } else {
            let text = clean(&String::from_utf8_lossy(&self.body));
            let whole = json_len(&text) <= max;
            let text = if whole { text } else { head(&text, max).into() };
            p.trimmed = !whole;
            p.n_messages = 1;
            p.messages = vec![Message { text, ..Default::default() }];
        }
        p
    }
}

fn is_compressed(headers: &HeaderMap) -> bool {
    headers.get(header::CONTENT_ENCODING).is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
}

/// (role, text) of each message, in order. Understands OpenAI (chat, completions and responses) and Anthropic.
fn messages(v: &Value) -> Vec<(String, String)> {
    let mut m = Vec::new();
    for k in ["system", "instructions"] {
        if !v[k].is_null() {
            m.push(("system".into(), text(&v[k])));
        }
    }
    for k in ["messages", "input", "prompt"] {
        match &v[k] {
            Value::Null => {}
            Value::Array(list) if list.iter().any(|x| x["role"].is_string()) => {
                m.extend(list.iter().map(|x| {
                    let role = x["role"].as_str().or(x["type"].as_str()).unwrap_or("?");
                    let mut t = if x["content"].is_null() { String::new() } else { text(&x["content"]) };
                    let uses = x["tool_calls"].as_array().into_iter().flatten().chain(x["name"].is_string().then_some(x));
                    for u in uses.filter(|u| !u["function"].is_null() || !u["arguments"].is_null()) {
                        t += if t.is_empty() { "" } else { "\n" };
                        t += &piece(u);
                    }
                    (role.to_string(), t)
                }));
            }
            other => m.push(("user".into(), text(other))),
        }
    }
    m
}

fn text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().map(text).collect::<Vec<_>>().join("\n"),
        Value::Object(_) => piece(v),
        other => other.to_string(),
    }
}

/// A piece of a message. Of what is not text, only what it was remains.
fn piece(v: &Value) -> String {
    let kind = v["type"].as_str().unwrap_or_default();
    let funcion = if v["function"].is_object() { &v["function"] } else { v };
    match () {
        _ if v["text"].is_string() => text(&v["text"]),
        _ if kind.contains("image") => "[image]".into(),
        _ if kind.contains("audio") => "[audio]".into(),
        _ if kind.contains("file") || kind == "document" => "[file]".into(),
        _ if !v["content"].is_null() => text(&v["content"]),
        _ if funcion["name"].is_string() => {
            let args = if funcion["arguments"].is_null() { &funcion["input"] } else { &funcion["arguments"] };
            let args = args.as_str().map_or_else(|| args.to_string(), String::from);
            format!("[{}({args})]", text(&funcion["name"]))
        }
        _ if kind.is_empty() => v.to_string(),
        _ => format!("[{kind}]"),
    }
}

/// Splits the room: first the opener (usually the system one) and the user's last; then the most
/// recent. Whatever does not fit whole has its middle removed.
fn split_messages(m: Vec<(String, String)>, max: usize) -> (Vec<Message>, bool) {
    /// What each one takes in the file besides the text, with the role.
    const FIXED: usize = 80;
    let n = m.len();
    let last = m.iter().rposition(|(role, _)| role == "user").unwrap_or(n - 1);
    let order = [0, last].into_iter().chain((0..n).rev().filter(|i| *i != 0 && *i != last));
    let mut chosen: Vec<Option<String>> = vec![None; n];
    let (mut remaining, mut trimmed) = (max, false);
    for (is_set, i) in order.enumerate() {
        if chosen[i].is_some() {
            continue;
        }
        // The first one cannot leave the last one without room.
        let cap = if is_set == 0 && last != 0 { remaining / 2 } else { remaining };
        if cap < FIXED + 200 && json_len(&m[i].1) + FIXED > cap {
            trimmed = true;
            break;
        }
        let t = drop_middle(&m[i].1, cap - FIXED);
        trimmed |= t.is_some();
        let t = t.unwrap_or_else(|| m[i].1.clone());
        remaining = remaining.saturating_sub(json_len(&t) + FIXED);
        chosen[i] = Some(t);
    }
    let (mut out, mut omitted) = (Vec::new(), 0);
    for ((role, _), t) in m.into_iter().zip(chosen) {
        match t {
            Some(text) => out.push(Message { role, text, omitted: std::mem::take(&mut omitted) }),
            None => omitted += 1,
        }
    }
    (out, trimmed || omitted > 0)
}

/// `None`: it fits whole.
fn drop_middle(s: &str, max: usize) -> Option<String> {
    const GAP: &str = "\n[…]\n";
    if json_len(s) <= max {
        return None;
    }
    let half = max.saturating_sub(GAP.len() + 2) / 2;
    let ini = head(s, half);
    let mut cost_acc = 0;
    let end = s[ini.len()..].char_indices().rev().take_while(|(_, c)| {
        cost_acc += cost(*c);
        cost_acc <= half
    });
    let from = end.last().map_or(s.len(), |(i, _)| ini.len() + i);
    Some(format!("{ini}{GAP}{}", &s[from..]))
}

fn head(s: &str, max: usize) -> &str {
    let mut cost_acc = 0;
    let end = s.char_indices().find(|(_, c)| {
        cost_acc += cost(*c);
        cost_acc > max
    });
    &s[..end.map_or(s.len(), |(i, _)| i)]
}

/// How much it takes written as JSON: a control character is six letters.
fn cost(c: char) -> usize {
    match c {
        '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
        c if (c as u32) < 0x20 => 6,
        c => c.len_utf8(),
    }
}

fn json_len(s: &str) -> usize {
    s.chars().map(cost).sum()
}

fn clip(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// They may be a third party's real keys. Ours are left in place: they are the proof of where they came from.
fn mask_keys(s: &str, secret: &Secret) -> String {
    static KEYS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?s:.*?)(?:-----END [A-Z ]*PRIVATE KEY-----|\z)",
            r"|\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]+",
            r"|\boc_(?:sk|pk|rk)_[\w-]{16,}",
            r"|\b(?:sk|pk|rk)[-_][\w-]{16,}",
            r"|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
            r"|\b(?:gh[pousr]_|github_pat_|glpat-|npm_|hf_|gsk_|xai-|xox[a-z]-|AIza)[\w-]{16,}",
            r"|(?i:\bbearer\s+)[\w.~+/=-]{16,}",
        ))
        .expect("our own regex")
    });
    const CANARY: usize = 51;
    KEYS
        .replace_all(s, |c: &Captures| {
            let c = &c[0];
            let key = c.rsplit(char::is_whitespace).next().unwrap_or(c);
            if key.get(..CANARY).is_some_and(|k| secret.is_canary(k)) {
                return c.to_string();
            }
            if c.starts_with("-----BEGIN") {
                return "[private key]".into();
            }
            format!("{}{}", &c[..c.len() - key.len()], mask(key))
        })
        .into_owned()
}

/// The file may contain anything: only whoever runs the wall reads it.
fn options() -> std::fs::OpenOptions {
    let mut o = File::options();
    o.create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o
}

fn open_file(file: &str) -> std::io::Result<File> {
    options().append(true).open(file)
}

fn create_file(file: &str) -> std::io::Result<File> {
    options().write(true).truncate(true).open(file)
}

/// For the panel list: the last thing the user asked for.
pub fn summary(p: &Prompt) -> Value {
    let last = p.messages.iter().rev().find(|m| m.role == "user").or(p.messages.last());
    let text = last.map_or("", |m| &m.text);
    let head: String = clip(text, 1000).split_whitespace().collect::<Vec<_>>().join(" ");
    json!({
        "id": p.id, "time": p.time, "ip": p.ip, "verified": p.ip_verified, "model": p.model,
        "text": clip(&head, 160), "messages": p.n_messages, "key": p.key, "format": p.format,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    fn prompts(cfg: Config, days: u32) -> Arc<Prompts> {
        let dir = std::env::temp_dir().join(format!("canarywall-prompts-{:x}", rand::random::<u128>()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("prompts.jsonl").to_str().unwrap().to_string();
        Arc::new(Prompts::new(Config { file, ..cfg }, days, Secret::test_key(SECRET)))
    }

    fn active_prompts() -> Arc<Prompts> {
        prompts(Config { prompts: true, ..Default::default() }, 14)
    }

    fn parse(body: impl Into<Bytes>) -> Prompt {
        let p = active_prompts();
        let _slot = p.slots.clone().try_acquire_owned().unwrap();
        Capture { prompts: p, body: body.into(), truncated: false, is_compressed: false, _slot }.parse(&Event::default())
    }

    fn conversation(p: &Prompt) -> Vec<(&str, &str)> {
        p.messages.iter().map(|m| (m.role.as_str(), m.text.as_str())).collect()
    }

    #[test]
    fn understands_the_openai_and_anthropic_formats() {
        let p = parse(
            json!({
                "model": "gpt-4o", "stream": true, "max_tokens": 512, "temperature": 0,
                "tools": [{ "type": "function", "function": { "name": "shell", "parameters": { "largo": "x" } } }, { "name": "lee_fichero" }],
                "messages": [
                    { "role": "system", "content": "Eres un agente" },
                    { "role": "user", "content": [
                        { "type": "text", "text": "mira esto" },
                        { "type": "image_url", "image_url": { "url": "data:image/png;base64,AAAA" } },
                    ] },
                    { "role": "assistant", "content": null, "tool_calls": [{ "function": { "name": "shell", "arguments": "{\"c\":\"id\"}" } }] },
                    { "role": "tool", "content": "uid=0" },
                ],
            })
            .to_string(),
        );
        assert_eq!((p.format, p.model.as_str(), p.stream, p.max_tokens), (Format::Messages, "gpt-4o", Some(true), Some(512)));
        assert_eq!(p.tools, ["shell", "lee_fichero"]);
        assert_eq!(
            conversation(&p),
            [("system", "Eres un agente"), ("user", "mira esto\n[image]"), ("assistant", "[shell({\"c\":\"id\"})]"), ("tool", "uid=0")]
        );
        assert!(!p.trimmed && p.n_messages == 4);

        let cases = [
            (json!({ "prompt": "hi" }), vec![("user", "hi")]),
            (json!({ "prompt": ["a", "b"] }), vec![("user", "a\nb")]),
            (json!({ "instructions": "be brief", "input": "hi" }), vec![("system", "be brief"), ("user", "hi")]),
            (json!({ "input": [{ "role": "user", "content": [{ "type": "input_text", "text": "hi" }] }] }), vec![("user", "hi")]),
            (json!({ "system": [{ "type": "text", "text": "S" }], "messages": [{ "role": "user", "content": [
                { "type": "tool_result", "content": "output" }, { "type": "document", "source": "…" }] }] }),
             vec![("system", "S"), ("user", "output\n[file]")]),
        ];
        for (body, want) in cases {
            assert_eq!(conversation(&parse(body.to_string())), want, "{body}");
        }
    }

    #[test]
    fn what_is_not_understood_stays_as_text() {
        for odd in ["{\"messages\": [{\"role\": \"us", "hi", "[1,2", "{\"other\":\"thing\"}", "[]", "7", "{\"messages\":[]}\u{0}"] {
            let p = parse(odd);
            assert_eq!((p.format, conversation(&p)), (Format::Plain, vec![("", odd)]), "{odd}");
        }
        let p = parse(&b"\xff\xfe binary"[..]);
        assert_eq!(p.messages[0].text, "\u{fffd}\u{fffd} binary");
        // Swapped types: it is not a bug, it is a bot.
        for odd in [json!({ "messages": "hi" }), json!({ "messages": { "role": 3 } }), json!({ "messages": [3, null, { "role": "user" }] }), json!({ "model": 7, "tools": "x", "prompt": 9 })] {
            assert_eq!(parse(odd.to_string()).format, Format::Messages, "{odd}");
        }
        // Deeply nested: serde gives up and the text remains.
        assert_eq!(parse("[".repeat(100_000)).format, Format::Plain);
    }

    #[test]
    fn compressed_is_not_opened() {
        let enc = |v: &'static str| is_compressed(&[(header::CONTENT_ENCODING, v.parse().unwrap())].into_iter().collect());
        assert!(enc("gzip") && enc("br") && enc("identity, gzip") && !enc("identity") && !is_compressed(&HeaderMap::new()));
    }

    #[test]
    fn never_stores_more_than_the_cap() {
        let max = Config::default().max_stored_bytes;
        let agent = |filler: &str, n: usize| {
            let mut m = vec![json!({ "role": "system", "content": format!("START{}END", filler.repeat(25000)) })];
            m.extend((0..n).map(|i| json!({ "role": "tool", "content": format!("step {i} {}", filler.repeat(40)) })));
            m.push(json!({ "role": "user", "content": "the last question" }));
            m.push(json!({ "role": "assistant", "content": "" }));
            json!({ "model": "m".repeat(5000), "tools": vec![json!({ "name": "\u{1}".repeat(500) }); 3000], "messages": m }).to_string()
        };
        let cases = [
            agent("abcd", 200),
            agent("\u{1}\"\\", 200),
            agent("ñ€😀", 50),
            json!({ "messages": vec![json!({ "role": "user" }); 5000] }).to_string(),
            "\u{1}".repeat(100_000),
            "x".repeat(100_000),
        ];
        for c in cases {
            let p = parse(c.clone());
            let size = serde_json::to_string(&p).unwrap().len();
            assert!(size <= max + 1024, "{size} bytes: {c:.60}");
            assert!(p.trimmed, "{c:.60}");
        }
        let p = parse(agent("abcd", 200));
        assert!(p.messages[0].text.starts_with("START") && p.messages[0].text.ends_with("END"));
        assert!(p.messages[0].text.contains("\n[…]\n"));
        assert!(p.messages.iter().any(|m| m.text == "the last question"));
        assert_eq!(p.n_messages, 203);
        let (seen_count, omitted) = (p.messages.len(), p.messages.iter().map(|m| m.omitted).sum::<usize>());
        assert_eq!(seen_count + omitted, 203);
    }

    #[test]
    fn others_keys_are_masked_and_ours_are_not() {
        let s = Secret::test_key(SECRET);
        let canary = s.new_canary();
        let keep = format!("usa {canary} y mira sk-learn o sk-corta, Bearer de noticias");
        assert_eq!(mask_keys(&keep, &s), keep);
        let bearer = format!("Authorization: Bearer {canary}");
        assert_eq!(mask_keys(&bearer, &s), bearer);
        for key in [
            "sk-proj-DEOTRO_1234567890-abcdefXYZ", "AKIA1OSFODNN8EXAMPLE", "ghp_DEOTRO1234567890abcdef1234567890abcd",
            "oc_sk_DEOTRO1234567890abcdefghij", "oc_pk_DEOTRO1234567890abcdefghij",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2VjcmV0bw", "Bearer 0123456789abcdefDEOTRO==",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEDEOTRO\n-----END RSA PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----\\nMIIEDEOTRO",
        ] {
            let t = mask_keys(&format!("before {key} after"), &s);
            assert!(!t.contains("DEOTRO") && !t.contains("OSFODNN") && !t.contains("eyJzdWI"), "{t}");
            assert!(t.starts_with("before "), "{t}");
        }
        // They are masked before trimming: a cut through the middle leaves no half-key in view.
        let p = parse(json!({ "prompt": format!("{} sk-DEOTRO1234567890 {}", "x".repeat(8180), "y".repeat(90_000)) }).to_string());
        assert!(!p.messages[0].text.contains("DEOTRO"));
    }

    fn stored(days: i64, n: usize) -> Prompt {
        Prompt {
            id: n.to_string(),
            time: (Local::now() - TimeDelta::days(days)).to_rfc3339(),
            messages: vec![Message { role: "user".into(), text: format!("texto {n}"), omitted: 0 }],
            ..Default::default()
        }
    }

    fn ids(p: &Prompts) -> Vec<String> {
        p.all().into_iter().map(|p| p.id).collect()
    }

    #[test]
    fn a_los_14_dias_se_borra_entero() {
        let p = active_prompts();
        for (days, n) in [(20, 0), (14, 1), (13, 2), (0, 3)] {
            p.write(&mut p.log.take(), &stored(days, n)).unwrap();
        }
        assert_eq!(ids(&p), ["2", "3"], "they are not shown even if not yet erased");
        p.clean().unwrap();
        let text = std::fs::read_to_string(&p.cfg.file).unwrap();
        assert!(!text.contains("texto 0") && !text.contains("texto 1") && text.contains("texto 2"), "{text}");
        // Writing continues in the new file.
        p.write(&mut p.log.take(), &stored(0, 4)).unwrap();
        assert_eq!(ids(&p), ["2", "3", "4"]);

        // Turned off afterwards, what remained also expires.
        std::fs::write(&p.cfg.file, serde_json::to_string(&stored(20, 9)).unwrap() + "\n").unwrap();
        let cfg = Config { file: p.cfg.file.clone(), ..Default::default() };
        Prompts::new(cfg, 14, Secret::test_key(SECRET)).clean().unwrap();
        assert_eq!(std::fs::read_to_string(&p.cfg.file).unwrap(), "");
    }

    #[test]
    fn the_latest_are_kept() {
        let p = prompts(Config { prompts: true, max_prompts: 20, ..Default::default() }, 14);
        for n in 0..50 {
            p.write(&mut p.log.take(), &stored(0, n)).unwrap();
            assert!(p.log.take().lines <= 22);
        }
        let v = ids(&p);
        assert!((20..=22).contains(&v.len()) && v.last().unwrap() == "49", "{v:?}");
    }

    #[test]
    fn off_creates_nothing_and_with_zero_days_neither() {
        for p in [prompts(Config::default(), 14), prompts(Config { prompts: true, ..Default::default() }, 0)] {
            assert!(!p.active() && !std::path::Path::new(&p.cfg.file).exists());
            p.clean().unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_read_only_by_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let p = active_prompts();
        let perms = || std::fs::metadata(&p.cfg.file).unwrap().permissions().mode() & 0o777;
        assert_eq!(perms(), 0o600);
        p.write(&mut p.log.take(), &stored(20, 0)).unwrap();
        p.clean().unwrap();
        assert_eq!(perms(), 0o600, "tampoco al reescribirlo");
    }

    #[test]
    fn the_caps_have_a_cap() {
        let v = |t: &str| toml::from_str::<Config>(t).unwrap().validate().is_ok();
        assert!(v("") && v("max_read_bytes = 1048576") && v("max_stored_bytes = 131072"));
        for bad in ["max_read_bytes = 1048577", "max_read_bytes = 0", "max_read_bytes = 131072\nmax_stored_bytes = 131073", "max_prompts = 0", "max_prompts = 5000"] {
            assert!(!v(bad), "{bad}");
        }
    }

    #[test]
    fn per_minute_cap() {
        let (p, t) = (active_prompts(), Instant::now());
        assert_eq!((0..100).filter(|_| p.fits_this_minute(t)).count(), 20);
        assert!(p.fits_this_minute(t + MINUTE));
    }
}
