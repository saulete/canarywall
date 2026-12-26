//! What a stranger pastes into the fake gateway: the model, the tools and the messages by role.
//!
//! Nothing here is executed or trusted: it goes out as plain text, with other people's keys masked
//! and within a fixed size.
use std::sync::LazyLock;

use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::canary::Secret;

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

#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Debug)]
#[serde(default)]
pub struct Message {
    pub role: String,
    pub text: String,
    /// Messages that were just before and were not stored, for lack of room.
    pub omitted: usize,
}

#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Debug)]
#[serde(default)]
pub struct Prompt {
    pub format: Format,
    /// What was read. If truncated, the visitor was sending more, or took too long or left.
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

/// Values in a request, at most. Each one takes fifty times more in memory than written: past this,
/// it is not a conversation, it is someone filling the memory.
const MAX_VALUES: usize = 100_000;

/// `max`: what it may take up once written as JSON, give or take the fixed fields.
pub fn read(body: &str, max: usize, secret: &Secret) -> Prompt {
    let clean = |s: &str| mask_keys(s, secret);
    let mut p = Prompt { bytes: body.len(), ..Default::default() };
    let request = (values(body) <= MAX_VALUES).then(|| serde_json::from_str::<Value>(body).ok()).flatten();
    let messages = request.as_ref().map(messages).unwrap_or_default();
    let (Some(v), false) = (&request, messages.is_empty()) else {
        let text = clean(body);
        let kept = head(&text, max);
        p.trimmed = kept.len() < text.len();
        p.n_messages = 1;
        p.messages = vec![Message { text: kept.into(), ..Default::default() }];
        return p;
    };
    p.format = Format::Messages;
    p.model = head(&clean(v["model"].as_str().unwrap_or_default()), 100).into();
    p.stream = v["stream"].as_bool();
    p.max_tokens = ["max_tokens", "max_completion_tokens", "max_output_tokens"].iter().find_map(|k| v[k].as_u64()).or(v["options"]["num_predict"].as_u64());
    let name = |t: &Value| t["function"]["name"].as_str().or(t["name"].as_str()).map(|n| head(&clean(n), 64).to_string());
    let mut spent = 0;
    let fits = |n: &String| {
        spent += json_len(n) + 3;
        spent <= max / 4
    };
    p.tools = v["tools"].as_array().into_iter().flatten().filter_map(name).take_while(fits).collect();
    p.n_messages = messages.len();
    // Masked before trimming: a cut through the middle must not leave half a key in view.
    let messages = messages.into_iter().map(|(role, t)| (head(&clean(&role), 32).to_string(), clean(&t))).collect();
    (p.messages, p.trimmed) = split_messages(messages, max - spent.min(max / 4));
    p
}

/// How many values a JSON text holds, without opening it.
fn values(s: &str) -> usize {
    let (mut n, mut inside, mut escaped) = (0, false, false);
    for b in s.bytes() {
        match b {
            _ if escaped => escaped = false,
            b'\\' if inside => escaped = true,
            b'"' => inside = !inside,
            b',' | b'[' | b'{' if !inside => n += 1,
            _ => {}
        }
    }
    n
}

/// (role, text) of each message, in order. Understands OpenAI (chat, completions, responses and
/// embeddings), Anthropic and Ollama.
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
                    let mut also = |s: &str| {
                        t += if t.is_empty() { "" } else { "\n" };
                        t += s;
                    };
                    // Ollama carries the images next to the text.
                    x["images"].as_array().into_iter().flatten().for_each(|_| also("[image]"));
                    let uses = x["tool_calls"].as_array().into_iter().flatten().chain(x["name"].is_string().then_some(x));
                    for u in uses.filter(|u| !u["function"].is_null() || !u["arguments"].is_null()) {
                        also(&piece(u));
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
    let function = if v["function"].is_object() { &v["function"] } else { v };
    match () {
        _ if v["text"].is_string() => text(&v["text"]),
        _ if kind.contains("image") => "[image]".into(),
        _ if kind.contains("audio") => "[audio]".into(),
        _ if kind.contains("file") || kind == "document" => "[file]".into(),
        _ if !v["content"].is_null() => text(&v["content"]),
        _ if function["name"].is_string() => {
            let args = if function["arguments"].is_null() { &function["input"] } else { &function["arguments"] };
            let args = args.as_str().map_or_else(|| args.to_string(), String::from);
            format!("[{}({args})]", text(&function["name"]))
        }
        _ if kind.is_empty() => v.to_string(),
        _ => format!("[{kind}]"),
    }
}

/// Splits the room: first the opener (usually the system one) and the user's last; then the most
/// recent. Whatever does not fit whole has its middle removed.
fn split_messages(m: Vec<(String, String)>, max: usize) -> (Vec<Message>, bool) {
    /// What each one takes besides the text, with the role.
    const FIXED: usize = 80;
    let n = m.len();
    let last = m.iter().rposition(|(role, _)| role == "user").unwrap_or(n - 1);
    let order = [0, last].into_iter().chain((0..n).rev().filter(|i| *i != 0 && *i != last));
    let mut chosen: Vec<Option<String>> = vec![None; n];
    let (mut remaining, mut trimmed) = (max, false);
    for (turn, i) in order.enumerate() {
        if chosen[i].is_some() {
            continue;
        }
        // The first one cannot leave the last one without room.
        let cap = if turn == 0 && last != 0 { remaining / 2 } else { remaining };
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
    let start = head(s, half);
    let mut spent = 0;
    let end = s[start.len()..].char_indices().rev().take_while(|(_, c)| {
        spent += cost(*c);
        spent <= half
    });
    let from = end.last().map_or(s.len(), |(i, _)| start.len() + i);
    Some(format!("{start}{GAP}{}", &s[from..]))
}

/// The start of a text that takes at most `max` once written as JSON.
pub fn head(s: &str, max: usize) -> &str {
    let mut spent = 0;
    let end = s.char_indices().find(|(_, c)| {
        spent += cost(*c);
        spent > max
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

pub fn json_len(s: &str) -> usize {
    s.chars().map(cost).sum()
}

/// They may be a third party's real keys. Ours are left in place: they are the proof of where they came from.
pub fn mask_keys(s: &str, secret: &Secret) -> String {
    // Letters and edges are ASCII on purpose: with Unicode, the engine takes many times longer as soon
    // as there is an accent, and a key glued to an «ñ» would go unnoticed.
    static SHAPES: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?s:.*?)(?:-----END [A-Z ]*PRIVATE KEY-----|\z)",
            r"|(?-u:\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]+)",
            r"|(?-u:\boc_(?:sk|pk|rk)_[\w-]{16,})",
            r"|(?-u:\b(?:sk|pk|rk)[-_][\w-]{16,})",
            r"|(?-u:\b(?:AKIA|ASIA)[A-Z0-9]{16}\b)",
            r"|(?-u:\b(?:gh[pousr]_|github_pat_|glpat-|npm_|hf_|gsk_|xai-|xox[a-z]-|AIza)[\w-]{16,})",
            r"|(?i-u:\bbearer[ \t]+)(?-u:[\w.~+/=-]{16,})",
            r#"|(?i-u:\bauthorization["'\\]{0,3}[ \t]*[:=][ \t]*["'\\]{0,3}basic[ \t]+)(?-u:[\w+/=-]{4,})"#,
        ))
        .expect("our own regex")
    });
    // What has no shape of its own: `password=…`, "client_secret": "…" and the one inside an address.
    static NAMES: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r#"((?i-u:(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)[\w-]{0,20}["'\\]{0,3}[ \t]{0,3}[:=][ \t]{0,3}["'\\]{0,3}))([^\s"'\\,;{}&<>]{6,})"#,
            r#"|(://[^\s/:@"'\\]{0,64}:)([^\s/@"'\\]+)@"#,
        ))
        .expect("our own regex")
    });
    const CANARY: usize = 51;
    let ours = |key: &str| key.get(..CANARY).is_some_and(|k| secret.is_canary(k));
    let shapes = SHAPES.replace_all(s, |c: &Captures| {
        let c = &c[0];
        let key = c.rsplit(char::is_whitespace).next().unwrap_or(c);
        match () {
            _ if ours(key) => c.to_string(),
            _ if c.starts_with("-----BEGIN") => "[private key]".into(),
            _ => format!("{}{}", &c[..c.len() - key.len()], mask(key)),
        }
    });
    let names = NAMES.replace_all(&shapes, |c: &Captures| match (c.get(1), c.get(3)) {
        // The first pass has already been here.
        (Some(_), _) if ours(&c[2]) || c[2].contains('…') => c[0].to_string(),
        (Some(name), _) => format!("{}…", name.as_str()),
        (_, Some(user)) => format!("{}…@", user.as_str()),
        _ => c[0].to_string(),
    });
    names.into_owned()
}

/// Enough to tell one key from another, and nothing to use it with.
fn mask(key: &str) -> String {
    let n = key.chars().count();
    if n < 16 {
        return "…".into();
    }
    format!("{}…{}", key.chars().take(3).collect::<String>(), key.chars().skip(n - 4).collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SECRET: &str = "0123456789abcdef0123456789abcdef";
    const MAX: usize = 64 * 1024;

    fn parse(body: impl AsRef<str>) -> Prompt {
        read(body.as_ref(), MAX, &Secret::test_key(SECRET))
    }

    fn conversation(p: &Prompt) -> Vec<(&str, &str)> {
        p.messages.iter().map(|m| (m.role.as_str(), m.text.as_str())).collect()
    }

    #[test]
    fn understands_openai() {
        let body = json!({
            "model": "gpt-4o", "stream": true, "max_tokens": 512, "temperature": 0,
            "tools": [{ "type": "function", "function": { "name": "shell", "parameters": { "big": "x" } } }, { "name": "read_file" }],
            "messages": [
                { "role": "system", "content": "You are an agent" },
                { "role": "user", "content": [
                    { "type": "text", "text": "look at this" },
                    { "type": "image_url", "image_url": { "url": "data:image/png;base64,AAAA" } },
                ] },
                { "role": "assistant", "content": null, "tool_calls": [{ "function": { "name": "shell", "arguments": "{\"c\":\"id\"}" } }] },
                { "role": "tool", "content": "uid=0" },
            ],
        })
        .to_string();
        let p = parse(&body);
        assert_eq!((p.format, p.model.as_str(), p.stream, p.max_tokens), (Format::Messages, "gpt-4o", Some(true), Some(512)));
        assert_eq!(p.tools, ["shell", "read_file"]);
        assert_eq!(
            conversation(&p),
            [("system", "You are an agent"), ("user", "look at this\n[image]"), ("assistant", "[shell({\"c\":\"id\"})]"), ("tool", "uid=0")]
        );
        assert_eq!((p.trimmed, p.truncated, p.n_messages, p.bytes), (false, false, 4, body.len()));

        for (body, want) in [
            (json!({ "prompt": "hi" }), vec![("user", "hi")]),
            (json!({ "prompt": ["a", "b"] }), vec![("user", "a\nb")]),
            (json!({ "instructions": "be brief", "input": "hi" }), vec![("system", "be brief"), ("user", "hi")]),
            (json!({ "input": [{ "role": "user", "content": [{ "type": "input_text", "text": "hi" }] }] }), vec![("user", "hi")]),
            // An embeddings request.
            (json!({ "model": "text-embedding-3-small", "input": ["a", "b"] }), vec![("user", "a\nb")]),
        ] {
            assert_eq!(conversation(&parse(body.to_string())), want, "{body}");
        }
    }

    #[test]
    fn understands_anthropic() {
        let p = parse(json!({
            "model": "claude-sonnet-4", "max_tokens": 1024, "system": [{ "type": "text", "text": "S" }],
            "tools": [{ "name": "bash", "input_schema": {} }],
            "messages": [
                { "role": "assistant", "content": [{ "type": "tool_use", "id": "x", "name": "bash", "input": { "cmd": "id" } }] },
                { "role": "user", "content": [{ "type": "tool_result", "content": "output" }, { "type": "document", "source": "…" }] },
            ],
        }).to_string());
        assert_eq!(conversation(&p), [("system", "S"), ("assistant", "[bash({\"cmd\":\"id\"})]"), ("user", "output\n[file]")]);
        assert_eq!((p.model.as_str(), p.max_tokens, p.tools), ("claude-sonnet-4", Some(1024), vec!["bash".to_string()]));
    }

    #[test]
    fn understands_ollama() {
        let p = parse(json!({
            "model": "llama3.2", "options": { "num_predict": 200 },
            "messages": [
                { "role": "user", "content": "what is it?", "images": ["iVBORw0KGgo="] },
                { "role": "assistant", "content": "", "tool_calls": [{ "function": { "name": "look", "arguments": { "a": 1 } } }] },
            ],
        }).to_string());
        assert_eq!(conversation(&p), [("user", "what is it?\n[image]"), ("assistant", "[look({\"a\":1})]")]);
        assert_eq!((p.model.as_str(), p.max_tokens), ("llama3.2", Some(200)));
        let p = parse(json!({ "model": "llama3.2", "system": "be brief", "prompt": "hi" }).to_string());
        assert_eq!(conversation(&p), [("system", "be brief"), ("user", "hi")]);
    }

    #[test]
    fn what_is_not_understood_stays_as_text() {
        for odd in ["{\"messages\": [{\"role\": \"us", "hi", "[1,2", "{\"other\":\"thing\"}", "[]", "7", "{\"messages\":[]}\u{0}"] {
            let p = parse(odd);
            assert_eq!((p.format, conversation(&p)), (Format::Plain, vec![("", odd)]), "{odd}");
        }
        // Swapped types: it is not a bug, it is a bot.
        for odd in [json!({ "messages": "hi" }), json!({ "messages": { "role": 3 } }), json!({ "messages": [3, null, { "role": "user" }] }), json!({ "model": 7, "tools": "x", "prompt": 9 })] {
            assert_eq!(parse(odd.to_string()).format, Format::Messages, "{odd}");
        }
        // Deeply nested: serde gives up and the text remains.
        assert_eq!(parse("[".repeat(100_000)).format, Format::Plain);
    }

    #[test]
    fn a_body_made_to_fill_the_memory_is_not_opened() {
        // Two megabytes of tiny values take fifty times more once parsed, and the edge has little.
        let bomb = format!("{{\"prompt\":[{}1]}}", "1,".repeat(1_000_000));
        let p = parse(&bomb);
        assert_eq!((p.format, p.trimmed), (Format::Plain, true));
        // A long text full of commas and brackets is not that: they are inside a string.
        let p = parse(json!({ "prompt": "a,[{\\\"".repeat(200_000) }).to_string());
        assert_eq!((p.format, p.trimmed), (Format::Messages, true));
    }

    #[test]
    fn never_takes_more_than_the_cap() {
        let agent = |filler: &str, n: usize| {
            let mut m = vec![json!({ "role": "system", "content": format!("START{}END", filler.repeat(25000)) })];
            m.extend((0..n).map(|i| json!({ "role": "tool", "content": format!("step {i} {}", filler.repeat(40)) })));
            m.push(json!({ "role": "user", "content": "the last question" }));
            m.push(json!({ "role": "assistant", "content": "" }));
            json!({ "model": "m".repeat(5000), "tools": vec![json!({ "name": "\u{1}".repeat(500) }); 3000], "messages": m }).to_string()
        };
        for c in [
            agent("abcd", 200),
            agent("\u{1}\"\\", 200),
            agent("ñ€😀", 50),
            json!({ "messages": vec![json!({ "role": "user" }); 5000] }).to_string(),
            "\u{1}".repeat(100_000),
            "x".repeat(100_000),
        ] {
            for max in [4 * 1024, MAX] {
                let p = read(&c, max, &Secret::test_key(SECRET));
                let size = serde_json::to_string(&p).unwrap().len();
                assert!(size <= max + 1024, "{size} bytes of {max}: {c:.60}");
                assert!(p.trimmed, "{c:.60}");
            }
        }
        let p = parse(agent("abcd", 200));
        assert!(p.messages[0].text.starts_with("START") && p.messages[0].text.ends_with("END"));
        assert!(p.messages[0].text.contains("\n[…]\n"));
        assert!(p.messages.iter().any(|m| m.text == "the last question"));
        assert_eq!(p.n_messages, 203);
        let (seen, omitted) = (p.messages.len(), p.messages.iter().map(|m| m.omitted).sum::<usize>());
        assert_eq!(seen + omitted, 203);
    }

    #[test]
    fn others_keys_are_masked_and_ours_are_not() {
        let s = Secret::test_key(SECRET);
        let canary = s.new_canary();
        for keep in [
            format!("use {canary} and look at sk-learn or sk-short, Bearer of news, a basic understanding, max_tokens: 4096"),
            format!("Authorization: Bearer {canary}"),
            format!("LLM_API_KEY={canary}\n\"apiKey\": \"{canary}\""),
        ] {
            assert_eq!(mask_keys(&keep, &s), keep);
        }
        for key in [
            "sk-proj-THEIRS_1234567890-abcdefXYZ", "AKIA1OSFODNN8EXAMPLE", "ghp_THEIRS1234567890abcdef1234567890abcd",
            "oc_sk_THEIRS1234567890abcdefghij", "oc_pk_THEIRS1234567890abcdefghij",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2VjcmV0bw", "Bearer 0123456789abcdefTHEIRS==",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIETHEIRS\n-----END RSA PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----\\nMIIETHEIRS",
            "Authorization: Basic VEhFSVJTOnBhc3M=",
        ] {
            let t = mask_keys(&format!("before {key} after"), &s);
            for x in ["THEIRS", "OSFODNN", "eyJzdWI", "VEhFSVJT"] {
                assert!(!t.contains(x), "{t}");
            }
            assert!(t.starts_with("before "), "{t}");
        }
        // Which kind it was, and its end, still show: it helps to tell one from another.
        assert_eq!(mask_keys("oc_sk_THEIRS1234567890abcdefghij", &s), "oc_…ghij");
        assert_eq!(mask_keys("ñsk-THEIRS1234567890abcdefghij", &s), "ñsk-…ghij", "glued to any letter");
    }

    #[test]
    fn a_secret_with_no_known_shape_is_masked_by_its_name() {
        let s = Secret::test_key(SECRET);
        for (given, want) in [
            ("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLE", "aws_secret_access_key = …"),
            ("DB_PASSWORD=hunter2hunter2 next", "DB_PASSWORD=… next"),
            ("{\"password\": \"hunter2hunter2\", \"a\": 1}", "{\"password\": \"…\", \"a\": 1}"),
            ("{\\\"client_secret\\\":\\\"hunter2hunter2\\\"}", "{\\\"client_secret\\\":\\\"…\\\"}"),
            ("postgres://app:hunter2@db.example:5432/app", "postgres://app:…@db.example:5432/app"),
            ("redis://:hunter2@cache:6379/0", "redis://:…@cache:6379/0"),
            ("api_key=sk-THEIRS1234567890abcdefghij", "api_key=sk-…ghij"),
        ] {
            assert_eq!(mask_keys(given, &s), want);
        }
        let plain = "the token was fine: we saw http://localhost:8080/a@b and https://example.com:443/x";
        assert_eq!(mask_keys(plain, &s), plain);
    }

    #[test]
    fn masking_goes_before_trimming() {
        // A cut through the middle leaves no half-key in view.
        for x in (8100..8200).step_by(9) {
            let p = parse(json!({ "prompt": format!("{} sk-THEIRS1234567890 {}", "x".repeat(x * 4), "y".repeat(90_000)) }).to_string());
            assert!(!p.messages[0].text.contains("THEIRS"));
        }
        let p = parse(json!({ "model": "sk-THEIRS1234567890abc", "tools": [{ "name": "sk-THEIRS1234567890abc" }], "messages": [{ "role": "sk-THEIRS1234567890abc", "content": "" }] }).to_string());
        assert!(!format!("{p:?}").contains("THEIRS"), "{p:?}");
    }

    #[test]
    fn head_counts_what_it_takes_as_json() {
        assert_eq!((head("abc", 2), head("a\u{1}b", 6), head("ñañ", 3), head("abc", 9)), ("ab", "a", "ña", "abc"));
        assert_eq!(json_len("a\"\u{1}ñ"), 1 + 2 + 6 + 2);
    }
}
