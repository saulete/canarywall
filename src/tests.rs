//! The whole wall against a toy site, with real requests: what an attacker would do.
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    body::Bytes,
    extract::{Request, State},
    http::StatusCode,
    Router,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

use crate::{
    lock::Take,
    prompts::{Key, Format, Prompt, Prompts},
    log::Log,
    server,
};

const SECRET: &str = "0123456789abcdef0123456789abcdef";

/// What the site received: request line and headers.
type Received = Arc<Mutex<Vec<String>>>;

struct Bench {
    wall: SocketAddr,
    log: Arc<Log>,
    received: Received,
    alerts: Received,
    /// The bodies it received.
    bodies: Received,
    prompts: Arc<Prompts>,
    panel: SocketAddr,
}

/// /report.bak exists, but gives 404 with ?missing or if addressed as another site.
async fn web(State((received, alerts, bodies)): State<(Received, Received, Received)>, req: Request) -> (StatusCode, String) {
    let headers = req.headers();
    let other_site = headers.get("x-forwarded-host").is_some_and(|h| h == "bad.example") || headers.contains_key("x-original-url");
    let force_431 = headers.contains_key("x-force-431");
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or_default().to_string();
    let lines: String = headers.iter().map(|(n, v)| format!("{n}: {}\n", String::from_utf8_lossy(v.as_bytes()))).collect();
    received.take().push(format!("{} {}\n{lines}", req.method(), req.uri()));
    let body: Bytes = axum::body::to_bytes(req.into_body(), usize::MAX).await.unwrap_or_default();
    let text = String::from_utf8_lossy(&body).into_owned();
    bodies.take().push(text.clone());
    // A 4xx about the *request* (huge headers/cookie, say), not about the path.
    if force_431 {
        return (StatusCode::from_u16(431).unwrap(), "huge headers".into());
    }
    match path.as_str() {
        "/webhook" => {
            alerts.take().push(text);
            (StatusCode::OK, String::new())
        }
        "/report.bak" if query != "missing" && !other_site && text != "missing" => (StatusCode::OK, "REAL".into()),
        "/llm/real" if query != "missing" => (StatusCode::OK, "REAL".into()),
        "/slow" => {
            tokio::time::sleep(Duration::from_millis(400)).await;
            (StatusCode::OK, "done".into())
        }
        "/huge" => (StatusCode::OK, "x".repeat(50_000_000)),
        "/" => (StatusCode::OK, "home".into()),
        _ => (StatusCode::NOT_FOUND, "nothing here".into()),
    }
}

async fn bench(toml: &str) -> Bench {
    let (received, alerts, bodies) = (Received::default(), Received::default(), Received::default());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = l.local_addr().unwrap();
    let paths = Router::new().fallback(web).with_state((received.clone(), alerts.clone(), bodies.clone()));
    tokio::spawn(async move { axum::serve(l, paths).await });

    let dir = std::env::temp_dir().join(format!("canarywall-test-{:x}", rand::random::<u128>()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = |n: &str| dir.join(n).to_str().unwrap().to_string();
    let toml = toml.replace("[capture]", &format!("[capture]\nfile = \"{}\"", f("prompts.jsonl")));
    let text = format!(
        "upstream = \"http://{upstream}\"\nsecret = \"{}\"\n{toml}\n[log]\nfile = \"{}\"\n[tarpit]\nmax_connections = 0\n",
        f("secret"),
        f("events.jsonl")
    );
    std::fs::write(f("canarywall.toml"), text).unwrap();
    let (mut cfg, de) = crate::config(|v| match v {
        "CANARYWALL_CONFIG" => Some(f("canarywall.toml")),
        "CANARYWALL_ALERT_WEBHOOK" => Some(format!("http://{upstream}/webhook")),
        _ => None,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let own = std::mem::take(&mut cfg.server);
    let (wall, log) = crate::build(cfg, de).unwrap_or_else(|e| panic!("{e}"));
    let (prompts, paths) = (wall.prompts.clone(), crate::panel::paths(wall.clone(), log.clone()));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let panel = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, paths).await });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = l.local_addr().unwrap();
    tokio::spawn(async move { server::serve(l, crate::public_router(wall), &own, std::future::pending()).await });
    Bench { wall: dir, log, received, alerts, bodies, prompts, panel }
}

impl Bench {
    /// A request as a bot would send it. Returns the whole response.
    async fn request(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> String {
        request_to(self.wall, method, path, headers, body).await
    }

    async fn fetch(&self, path: &str, headers: &[(&str, &str)]) -> String {
        self.request("GET", path, headers, "").await
    }

    /// How many times the site has been asked for this.
    fn asked(&self, line: &str) -> usize {
        self.received.take().iter().filter(|r| r.lines().next() == Some(line)).count()
    }
}

async fn request_to(a: SocketAddr, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut p = format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n");
    if !headers.iter().any(|(n, _)| *n == "Host") {
        p += "Host: web.example\r\n";
    }
    for (n, v) in headers {
        p += &format!("{n}: {v}\r\n");
    }
    if !body.is_empty() {
        p += &format!("Content-Length: {}\r\n", body.len());
    }
    let mut s = TcpStream::connect(a).await.unwrap();
    let (mut read, mut write) = s.split();
    let mut r = Vec::new();
    let request = format!("{p}\r\n{body}");
    // The wall may answer and hang up without reading it all.
    let _ = tokio::join!(write.write_all(request.as_bytes()), read.read_to_end(&mut r));
    String::from_utf8_lossy(&r).into_owned()
}

// ---- A1: alert floods

#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_canaries_does_not_trigger_a_flood_of_alerts() {
    let b = bench("").await;
    let xff = ("X-Forwarded-For", "x"); // «dubious»: no rate limit, no stable key
    let mut keys = Vec::new();
    for _ in 0..200 {
        let r = b.fetch("/.env", &[xff]).await;
        keys.push(r.lines().find_map(|l| l.strip_prefix("LLM_API_KEY=")).unwrap().to_string());
    }
    for c in &keys {
        let r = b.fetch("/v1/models", &[xff, ("X-Api-Key", c)]).await;
        assert!(r.starts_with("HTTP/1.1 200"), "the attacker notices nothing: {r}");
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let alerts = b.alerts.take().clone();
    assert!(alerts.len() <= 31, "{} alerts", alerts.len());
    let with_leak = alerts.iter().filter(|a| a.contains("leaked in /.env")).count();
    assert_eq!(with_leak, 30, "the ones that go out go out complete");
    assert_eq!(alerts.iter().filter(|a| a.contains("stay silent")).count(), 1, "it alerts once that there are more");
    // The silenced ones are not lost: they are in the log.
    assert_eq!(b.log.events().iter().filter(|e| e.canary_used).count(), 200);
}

// ---- M1: giant keys in memory

#[tokio::test]
async fn a_made_up_method_does_not_fill_the_log() {
    let b = bench("").await;
    b.request(&"M".repeat(20_000), "/.env", &[], "").await;
    let ev = b.log.events();
    assert_eq!(ev.len(), 1);
    assert!(ev[0].method.len() <= 512, "{} letters", ev[0].method.len());
}

// ---- M2: a forced 404 does not put a decoy on a real page

#[tokio::test]
async fn a_forced_404_does_not_hide_the_real_page() {
    let b = bench("").await;
    let triggers = [
        ("GET", "/report.bak?missing", None, ""),
        ("GET", "/report.bak", Some(("X-Forwarded-Host", "bad.example")), ""),
        ("GET", "/report.bak", Some(("X-Original-Url", "/no-existe")), ""),
        ("POST", "/report.bak", None, "missing"),
    ];
    for (method, path, headers, body) in triggers {
        let r = b.request(method, path, headers.as_slice(), body).await;
        assert!(r.contains("PostgreSQL"), "at first it gives 404 and the decoy shows: {r:.80}");
    }
    let r = b.request("POST", "/report.bak", &[], "hola").await;
    assert!(r.ends_with("REAL"), "POST: {r:.80}");
    let r = b.fetch("/report.bak", &[]).await;
    assert!(r.ends_with("REAL"), "{r:.80}");
}

// A 4xx about the request (e.g. a 431 for a huge cookie) says nothing about whether the path exists:
// it must not mark it alive nor, therefore, disarm its decoy for 24 h with a single request.
#[tokio::test]
async fn a_4xx_about_the_request_does_not_disarm_the_decoy() {
    let b = bench("").await;
    // First contact with /db.sql, crafted so the upstream answers 431.
    let r = b.fetch("/db.sql", &[("x-force-431", "1")]).await;
    assert!(!r.contains("PostgreSQL"), "with the 4xx no decoy is served that time: {r:.80}");
    // The 431 has not poisoned the path: a normal request still sees the decoy.
    let r = b.fetch("/db.sql", &[]).await;
    assert!(r.contains("PostgreSQL"), "a 4xx about the request must not disarm the decoy: {r:.80}");
}

#[tokio::test]
async fn filling_the_cache_does_not_erase_that_a_path_is_alive() {
    let b = bench("[ratelimit]\nper_minute = 0").await;
    assert!(b.fetch("/report.bak", &[]).await.ends_with("REAL"));
    let b = Arc::new(b);
    let mut tasks = Vec::new();
    for t in 0..20 {
        let b = b.clone();
        tasks.push(tokio::spawn(async move {
            let mut s = TcpStream::connect(b.wall).await.unwrap();
            let mut buf = vec![0; 4096];
            for i in 0..510 {
                s.write_all(format!("HEAD /llm/{t}-{i} HTTP/1.1\r\nHost: web.example\r\n\r\n").as_bytes()).await.unwrap();
                assert!(s.read(&mut buf).await.unwrap() > 0);
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let r = b.fetch("/report.bak?missing", &[]).await;
    assert!(r.contains("nothing here"), "a 404 on a live path passes with no decoy: {r:.80}");
}

#[tokio::test]
async fn a_repeated_404_keeps_coming_from_the_cache() {
    let b = bench("").await;
    for _ in 0..3 {
        assert!(b.fetch("/db.sql", &[]).await.contains("PostgreSQL"));
    }
    assert_eq!(b.asked("GET /db.sql"), 1);
}

// ---- M3: connections that never end

#[tokio::test]
async fn a_half_sent_request_is_cut_off() {
    let b = bench("[server]\nheaders_timeout_seconds = 1").await;
    let mut s = TcpStream::connect(b.wall).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: web.example\r\n").await.unwrap();
    let start = Instant::now();
    let drip = async {
        // Sending a header now and then does not extend the deadline.
        let mut buf = [0; 512];
        loop {
            tokio::select! {
                r = s.read(&mut buf) => if matches!(r, Ok(0) | Err(_)) { break },
                _ = tokio::time::sleep(Duration::from_millis(300)) => { let _ = s.write_all(b"x: 1\r\n").await; }
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(4), drip).await.expect("still open");
    assert!(start.elapsed() >= Duration::from_millis(900));
}

#[tokio::test]
async fn an_in_flight_request_is_not_cut_off_by_that_deadline() {
    let b = bench("[server]\nheaders_timeout_seconds = 1").await;
    let mut s = TcpStream::connect(b.wall).await.unwrap();
    // The body takes longer than the headers deadline.
    s.write_all(b"POST / HTTP/1.1\r\nHost: web.example\r\nConnection: close\r\nContent-Length: 4\r\n\r\nab").await.unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    s.write_all(b"cd").await.unwrap();
    let mut r = String::new();
    s.read_to_string(&mut r).await.unwrap();
    assert!(r.starts_with("HTTP/1.1 200") && r.ends_with("home"), "{r}");
}

#[tokio::test]
async fn above_the_cap_connections_wait_their_turn() {
    let b = bench("[server]\nmax_connections = 2").await;
    let occupy = [TcpStream::connect(b.wall).await.unwrap(), TcpStream::connect(b.wall).await.unwrap()];
    tokio::time::sleep(Duration::from_millis(100)).await;
    let wait = b.fetch("/", &[]);
    tokio::pin!(wait);
    assert!(tokio::time::timeout(Duration::from_millis(500), &mut wait).await.is_err(), "the third one got in");
    drop(occupy);
    let r = tokio::time::timeout(Duration::from_secs(3), wait).await.expect("did not get in when room freed up");
    assert!(r.ends_with("home"));
}

#[tokio::test]
async fn huge_headers_are_rejected() {
    let b = bench("").await;
    let r = b.fetch("/", &[("X-Long", &"x".repeat(30_000))]).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r:.60}");
    let mut s = TcpStream::connect(b.wall).await.unwrap();
    let _ = s.write_all(format!("GET / HTTP/1.1\r\nHost: web.example\r\nX-Long: {}\r\n\r\n", "x".repeat(200_000)).as_bytes()).await;
    let mut r = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut r)).await;
    assert!(!r.starts_with(b"HTTP/1.1 200"), "it was accepted");
    assert_eq!(b.asked("GET /"), 1);
}

#[tokio::test]
async fn on_shutdown_it_finishes_what_was_in_flight() {
    let b = bench("").await;
    // Another server with the same wall behind it, so it can be stopped.
    let paths = Router::new().fallback(|| async {
        tokio::time::sleep(Duration::from_millis(400)).await;
        "done"
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = l.local_addr().unwrap();
    let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
    let end = tokio::spawn(async move {
        server::serve(l, paths, &server::Config::default(), async { let _ = shutdown.await; }).await
    });
    let other = Bench { wall: dir, ..b };
    let idle_conn = TcpStream::connect(dir).await.unwrap();
    let in_flight = tokio::spawn(async move { other.fetch("/slow", &[]).await });
    tokio::time::sleep(Duration::from_millis(150)).await;
    stop.send(()).unwrap();
    assert!(in_flight.await.unwrap().ends_with("done"));
    let r = tokio::time::timeout(Duration::from_secs(3), end).await.expect("an idle connection does not hold up the shutdown");
    r.unwrap();
    assert!(TcpStream::connect(dir).await.is_err(), "it no longer listens");
    drop(idle_conn);
}

// ---- B1: whoever does not come via the proxy cannot choose which site the one behind thinks it is

#[tokio::test]
async fn unverified_a_made_up_host_is_not_forwarded() {
    let b = bench(&format!("[origin]\nsecret = \"{SECRET}\"")).await;
    let fake = [("X-Forwarded-Host", "bad.example"), ("X-Forwarded-Proto", "gopher")];
    let latest = |b: &Bench| b.received.take().last().unwrap().clone();

    b.fetch("/a", &fake).await;
    assert!(latest(&b).contains("x-forwarded-host: web.example\n"), "{}", latest(&b));
    assert!(latest(&b).contains("x-forwarded-proto: http\n"), "{}", latest(&b));

    // The scheme the platform sets is kept: without it, a site that redirects to https would loop.
    b.fetch("/b", &[("X-Forwarded-Proto", "https")]).await;
    assert!(latest(&b).contains("x-forwarded-proto: https\n"), "{}", latest(&b));

    let good = [("X-Origin-Auth", SECRET), ("X-Forwarded-Host", "public.example"), ("X-Forwarded-Proto", "https")];
    b.fetch("/c", &good).await;
    assert!(latest(&b).contains("x-forwarded-host: public.example\n"), "{}", latest(&b));

    // The attempt stays in the log just as it arrived.
    b.fetch("/.env", &fake).await;
    assert_eq!(b.log.events()[0].x_forwarded_host.as_deref(), Some("bad.example"));
}

#[tokio::test]
async fn with_no_secret_configured_the_proxy_in_front_is_trusted() {
    let b = bench("").await;
    b.fetch("/a", &[("X-Forwarded-Host", "public.example"), ("X-Forwarded-Proto", "https")]).await;
    let r = b.received.take().last().unwrap().clone();
    assert!(r.contains("x-forwarded-host: public.example\n") && r.contains("x-forwarded-proto: https\n"), "{r}");
}

// ---- B4: the query may carry someone's data

#[tokio::test]
async fn only_the_query_names_are_stored() {
    let b = bench("").await;
    b.fetch("/.env?email=sam@home.example&token=abc123&loose&sam@home.example", &[]).await;
    assert_eq!(b.log.events()[0].path, "/.env?email=…&token=…&…&…");
}

// ---- Prompts from the fake gateway

const CAPTURE: &str = "[capture]\nprompts = true";
const CHAT: &str = "/v1/chat/completions";

impl Bench {
    /// The prompt of the last hit, once it has been written.
    async fn last_prompt(&self) -> Option<Prompt> {
        let id = self.log.events().pop()?.prompt?;
        for _ in 0..100 {
            if let Some(p) = self.prompts.all().into_iter().find(|p| p.id == id) {
                return Some(p);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the hit says there is a prompt and it is not there");
    }

    /// The body the site received last time.
    fn reached_site(&self) -> String {
        self.bodies.take().last().cloned().unwrap_or_default()
    }
}

fn chat(text: &str) -> String {
    serde_json::json!({ "model": "gpt-4o", "messages": [{ "role": "user", "content": text }] }).to_string()
}

#[tokio::test]
async fn the_prompt_is_linked_to_its_hit_with_or_without_a_canary() {
    let b = bench(CAPTURE).await;
    let r = b.request("POST", CHAT, &[("User-Agent", "agent/1")], &chat("no key")).await;
    assert!(r.starts_with("HTTP/1.1 401"), "{r}");
    let p = b.last_prompt().await.unwrap();
    assert_eq!((p.model.as_str(), p.messages[0].text.as_str(), p.key), ("gpt-4o", "no key", Key::None));
    assert_eq!((p.ip.as_str(), p.path.as_str(), p.user_agent.as_str(), p.truncated), ("127.0.0.1", CHAT, "agent/1", false));

    b.request("POST", "/llm/v1/chat/completions", &[("Authorization", "Bearer sk-DEOTRO1234567890XYZ")], &chat("foreign")).await;
    let p = b.last_prompt().await.unwrap();
    assert_eq!((p.messages[0].text.as_str(), p.key), ("foreign", Key::Foreign));

    let env = b.fetch("/.env", &[]).await;
    let canary = env.lines().find_map(|l| l.strip_prefix("LLM_API_KEY=")).unwrap();
    let r = b.request("POST", CHAT, &[("Authorization", &format!("Bearer {canary}"))], &chat("stolen")).await;
    assert!(r.starts_with("HTTP/1.1 429"), "{r}");
    let p = b.last_prompt().await.unwrap();
    assert_eq!((p.messages[0].text.as_str(), p.key), ("stolen", Key::Canary));

    // The other decoys store nothing of what was sent.
    b.request("POST", "/.env", &[], &chat("to another decoy")).await;
    assert!(b.last_prompt().await.is_none());
}

#[tokio::test]
async fn the_response_is_the_same_with_and_without_capture() {
    let (con, sin) = (bench(CAPTURE).await, bench("").await);
    let stable = |r: String| {
        let varies = ["date:", "openai-processing-ms:", "x-request-id:"];
        r.lines().filter(|l| !varies.iter().any(|v| l.starts_with(v))).collect::<Vec<_>>().join("\n")
    };
    for body in [chat("hi"), "{broken".into(), "x".repeat(400_000)] {
        let (a, b) = (con.request("POST", CHAT, &[], &body).await, sin.request("POST", CHAT, &[], &body).await);
        assert_eq!(stable(a), stable(b));
    }
    assert!(sin.last_prompt().await.is_none() && sin.prompts.all().is_empty(), "off, it stores nothing");
}

#[tokio::test]
async fn a_real_api_is_not_captured_and_receives_its_whole_body() {
    let b = bench(CAPTURE).await;
    // Larger than what is read: it must arrive unchanged.
    let big = chat(&"ñ".repeat(200_000));
    for body in [chat("private"), big.clone()] {
        let r = b.request("POST", "/llm/real", &[], &body).await;
        assert!(r.ends_with("REAL"), "{r:.200}");
        assert!(b.reached_site() == body, "{} bytes of {} arrive", b.reached_site().len(), body.len());
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(b.prompts.all().is_empty() && b.log.events().is_empty());
    // And if it later gives a 404 of its own, still not: there is already a record that something is there.
    assert!(b.request("POST", "/llm/real?missing", &[], &chat("private")).await.contains("nothing here"));
    assert!(b.prompts.all().is_empty());
    // Where there is nothing, the site also receives it whole before answering 404.
    b.request("POST", CHAT, &[], &big).await;
    assert!(b.reached_site() == big);
}

#[tokio::test]
async fn a_huge_body_is_only_read_up_to_the_cap() {
    let b = bench(CAPTURE).await;
    b.request("POST", CHAT, &[], &chat(&"A".repeat(3_000_000))).await;
    let p = b.last_prompt().await.unwrap();
    assert_eq!((p.bytes, p.truncated, p.trimmed, p.format), (256 * 1024, true, true, Format::Plain));
    assert!(p.messages[0].text.starts_with("{\"model\":\"gpt-4o\""));
    assert!(p.messages[0].text.len() <= 64 * 1024);
}

#[tokio::test]
async fn a_slow_or_unfinished_body_is_stored_partway() {
    let b = bench(CAPTURE).await;
    let env = b.fetch("/.env", &[]).await;
    let canary = env.lines().find_map(|l| l.strip_prefix("LLM_API_KEY=")).unwrap();
    let headers = format!("POST {CHAT} HTTP/1.1\r\nHost: web.example\r\nConnection: close\r\nX-Api-Key: {canary}\r\nContent-Length: 9000\r\n\r\n");
    // It is left partway: the wall does not wait forever.
    let mut s = TcpStream::connect(b.wall).await.unwrap();
    s.write_all(format!("{headers}{{\"messages\": \"half-done").as_bytes()).await.unwrap();
    let start = Instant::now();
    let mut r = [0; 12];
    tokio::time::timeout(Duration::from_secs(8), s.read_exact(&mut r)).await.expect("no answer").unwrap();
    assert_eq!(&r, b"HTTP/1.1 429");
    assert!(start.elapsed() >= Duration::from_secs(4));
    let p = b.last_prompt().await.unwrap();
    assert!(p.truncated && p.messages[0].text == "{\"messages\": \"half-done", "{p:?}");
}

#[tokio::test]
async fn compressed_data_is_only_noted() {
    let b = bench(CAPTURE).await;
    b.request("POST", CHAT, &[("Content-Encoding", "gzip")], "\u{1f}looks like gzip").await;
    let p = b.last_prompt().await.unwrap();
    assert_eq!((p.format, p.messages.len(), p.bytes), (Format::Compressed, 0, 16));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_flood_does_not_push_out_the_ones_already_there() {
    let b = bench(CAPTURE).await;
    // Sequential, waiting for each capture to be written before the next request. That frees the
    // in-memory slot (`AT_ONCE`) every time, so the per-minute cap (`PER_MINUTE` = 20) is the only
    // thing that limits what gets stored; the result no longer races the slot recycling. A flood of
    // 200 must still store exactly the cap and evict none of the earlier ones.
    for i in 0..200 {
        let r = b.request("POST", CHAT, &[], &chat(&format!("n{i}"))).await;
        assert!(r.starts_with("HTTP/1.1 401"), "{r}");
        // For the first 20 this waits for the write to land (freeing its slot); once the cap is
        // reached the hit carries no prompt, so it returns at once.
        b.last_prompt().await;
    }
    let (p, ev) = (b.prompts.all(), b.log.events());
    assert_eq!((p.len(), ev.len()), (20, 200), "every hit is recorded; prompts, up to the cap");
    assert_eq!(ev.iter().filter(|e| e.prompt.is_some()).count(), 20);
}

#[tokio::test]
async fn the_text_does_not_leak_through_the_log() {
    let b = bench(CAPTURE).await;
    b.request("POST", CHAT, &[], &chat("attacker-phrase")).await;
    b.last_prompt().await.unwrap();
    // The log line is the same one that goes to stdout and the webhook.
    let event = serde_json::to_string(&b.log.events()).unwrap();
    assert!(!event.contains("attacker-phrase"), "{event}");
}

#[tokio::test]
async fn the_panel_shows_the_prompts_as_data() {
    let b = bench(CAPTURE).await;
    let hostile = "<img src=x onerror=alert(1)></script>\u{202e}\u{0}";
    b.request("POST", CHAT, &[("User-Agent", "<script>1</script>")], &chat(hostile)).await;
    let id = b.last_prompt().await.unwrap().id;
    let panel = b.panel;
    let request = |path: String, host: &'static str| async move {
        let r = request_to(panel, "GET", &path, &[("Host", host)], "").await;
        let (headers, body) = r.split_once("\r\n\r\n").unwrap();
        let kind = headers.lines().find_map(|l| l.strip_prefix("content-type: ")).unwrap_or_default().to_string();
        let status = headers.split(' ').nth(1).unwrap().parse::<u16>().unwrap();
        (status, kind, serde_json::from_str(body).unwrap_or(serde_json::Value::Null))
    };
    let (status, kind, v) = request("/panel/prompts".into(), "127.0.0.1").await;
    assert_eq!((status, kind.as_str(), &v["active"]), (200, "application/json", &true.into()));
    assert_eq!((v["rows"].as_array().unwrap().len(), &v["rows"][0]["key"]), (1, &"none".into()));
    let (status, kind, v) = request(format!("/panel/prompt?id={id}"), "127.0.0.1").await;
    assert_eq!((status, kind.as_str()), (200, "application/json"));
    assert_eq!(v["messages"][0]["text"], hostile);
    assert_eq!(request("/panel/prompt?id=otro".into(), "127.0.0.1").await.0, 404);
    assert_eq!(request("/panel/prompt".into(), "127.0.0.1").await.0, 404);
    assert_eq!(request("/panel/prompts".into(), "bad.example").await.0, 403);
}
