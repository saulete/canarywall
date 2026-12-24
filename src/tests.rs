//! El muro entero contra una web de juguete, con peticiones de verdad: lo que haría un atacante.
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

const SECRETO: &str = "0123456789abcdef0123456789abcdef";

/// Lo que ha recibido la web: línea de petición y cabeceras.
type Recibido = Arc<Mutex<Vec<String>>>;

struct Bench {
    wall: SocketAddr,
    log: Arc<Log>,
    recibido: Recibido,
    avisos: Recibido,
    /// Los cuerpos que ha recibido.
    cuerpos: Recibido,
    prompts: Arc<Prompts>,
    panel: SocketAddr,
}

/// /informe.bak existe, pero da 404 con ?falta o si se le habla como a otro sitio.
async fn web(State((recibido, avisos, cuerpos)): State<(Recibido, Recibido, Recibido)>, req: Request) -> (StatusCode, String) {
    let cab = req.headers();
    let otro_sitio = cab.get("x-forwarded-host").is_some_and(|h| h == "malo.example") || cab.contains_key("x-original-url");
    let forzar_431 = cab.contains_key("x-forzar-431");
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or_default().to_string();
    let lines: String = cab.iter().map(|(n, v)| format!("{n}: {}\n", String::from_utf8_lossy(v.as_bytes()))).collect();
    recibido.take().push(format!("{} {}\n{lines}", req.method(), req.uri()));
    let body: Bytes = axum::body::to_bytes(req.into_body(), usize::MAX).await.unwrap_or_default();
    let text = String::from_utf8_lossy(&body).into_owned();
    cuerpos.take().push(text.clone());
    // Un 4xx sobre la *petición* (cabeceras/cookie enormes, p. ej.), no sobre la ruta.
    if forzar_431 {
        return (StatusCode::from_u16(431).unwrap(), "cabeceras enormes".into());
    }
    match path.as_str() {
        "/webhook" => {
            avisos.take().push(text);
            (StatusCode::OK, String::new())
        }
        "/informe.bak" if query != "falta" && !otro_sitio && text != "falta" => (StatusCode::OK, "REAL".into()),
        "/llm/real" if query != "falta" => (StatusCode::OK, "REAL".into()),
        "/lenta" => {
            tokio::time::sleep(Duration::from_millis(400)).await;
            (StatusCode::OK, "acabada".into())
        }
        "/enorme" => (StatusCode::OK, "x".repeat(50_000_000)),
        "/" => (StatusCode::OK, "portada".into()),
        _ => (StatusCode::NOT_FOUND, "no hay nada".into()),
    }
}

async fn banco(toml: &str) -> Bench {
    let (recibido, avisos, cuerpos) = (Recibido::default(), Recibido::default(), Recibido::default());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = l.local_addr().unwrap();
    let paths = Router::new().fallback(web).with_state((recibido.clone(), avisos.clone(), cuerpos.clone()));
    tokio::spawn(async move { axum::serve(l, paths).await });

    let dir = std::env::temp_dir().join(format!("canarywall-prueba-{:x}", rand::random::<u128>()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = |n: &str| dir.join(n).to_str().unwrap().to_string();
    let toml = toml.replace("[capture]", &format!("[capture]\nfile = \"{}\"", f("prompts.jsonl")));
    let text = format!(
        "upstream = \"http://{upstream}\"\nsecret = \"{}\"\n{toml}\n[log]\nfile = \"{}\"\n[tarpit]\nmax_connections = 0\n",
        f("secret"),
        f("eventos.jsonl")
    );
    std::fs::write(f("muro.toml"), text).unwrap();
    let (mut cfg, de) = crate::config(|v| match v {
        "CANARYWALL_CONFIG" => Some(f("muro.toml")),
        "CANARYWALL_ALERT_WEBHOOK" => Some(format!("http://{upstream}/webhook")),
        _ => None,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let propio = std::mem::take(&mut cfg.server);
    let (wall, log) = crate::build(cfg, de).unwrap_or_else(|e| panic!("{e}"));
    let (prompts, paths) = (wall.prompts.clone(), crate::panel::paths(wall.clone(), log.clone()));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let panel = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, paths).await });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = l.local_addr().unwrap();
    tokio::spawn(async move { server::serve(l, crate::publico(wall), &propio, std::future::pending()).await });
    Bench { wall: dir, log, recibido, avisos, cuerpos, prompts, panel }
}

impl Bench {
    /// Una petición como la mandaría un bot. Devuelve toda la respuesta.
    async fn pide(&self, method: &str, path: &str, cab: &[(&str, &str)], body: &str) -> String {
        pide_a(self.wall, method, path, cab, body).await
    }

    async fn fetch(&self, path: &str, cab: &[(&str, &str)]) -> String {
        self.pide("GET", path, cab, "").await
    }

    /// Cuántas veces se le ha preguntado a la web por esto.
    fn preguntas(&self, line: &str) -> usize {
        self.recibido.take().iter().filter(|r| r.lines().next() == Some(line)).count()
    }
}

async fn pide_a(a: SocketAddr, method: &str, path: &str, cab: &[(&str, &str)], body: &str) -> String {
    let mut p = format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n");
    if !cab.iter().any(|(n, _)| *n == "Host") {
        p += "Host: web.example\r\n";
    }
    for (n, v) in cab {
        p += &format!("{n}: {v}\r\n");
    }
    if !body.is_empty() {
        p += &format!("Content-Length: {}\r\n", body.len());
    }
    let mut s = TcpStream::connect(a).await.unwrap();
    let (mut read, mut write) = s.split();
    let mut r = Vec::new();
    let request = format!("{p}\r\n{body}");
    // El muro puede contestar y colgar sin leerlo todo.
    let _ = tokio::join!(write.write_all(request.as_bytes()), read.read_to_end(&mut r));
    String::from_utf8_lossy(&r).into_owned()
}

// ---- A1: avisos en avalancha

#[tokio::test(flavor = "multi_thread")]
async fn una_avalancha_de_canarios_no_dispara_una_avalancha_de_avisos() {
    let b = banco("").await;
    let xff = ("X-Forwarded-For", "x"); // «dudosa»: ni límite ni clave estable
    let mut keys = Vec::new();
    for _ in 0..200 {
        let r = b.fetch("/.env", &[xff]).await;
        keys.push(r.lines().find_map(|l| l.strip_prefix("LLM_API_KEY=")).unwrap().to_string());
    }
    for c in &keys {
        let r = b.fetch("/v1/models", &[xff, ("X-Api-Key", c)]).await;
        assert!(r.starts_with("HTTP/1.1 200"), "el atacante no nota nada: {r}");
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let avisos = b.avisos.take().clone();
    assert!(avisos.len() <= 31, "{} avisos", avisos.len());
    let con_fuga = avisos.iter().filter(|a| a.contains("se filtró en /.env")).count();
    assert_eq!(con_fuga, 30, "los que salen, salen completos");
    assert_eq!(avisos.iter().filter(|a| a.contains("se callan")).count(), 1, "se avisa una vez de que hay más");
    // Los callados no se pierden: están en el registro.
    assert_eq!(b.log.events().iter().filter(|e| e.canary_used).count(), 200);
}

// ---- M1: claves gigantes en memoria

#[tokio::test]
async fn un_metodo_inventado_no_llena_el_registro() {
    let b = banco("").await;
    b.pide(&"M".repeat(20_000), "/.env", &[], "").await;
    let ev = b.log.events();
    assert_eq!(ev.len(), 1);
    assert!(ev[0].method.len() <= 512, "{} letras", ev[0].method.len());
}

// ---- M2: un 404 provocado no pone un cebo en una página real

#[tokio::test]
async fn un_404_provocado_no_tapa_la_pagina_real() {
    let b = banco("").await;
    let provoca = [
        ("GET", "/informe.bak?falta", None, ""),
        ("GET", "/informe.bak", Some(("X-Forwarded-Host", "malo.example")), ""),
        ("GET", "/informe.bak", Some(("X-Original-Url", "/no-existe")), ""),
        ("POST", "/informe.bak", None, "falta"),
    ];
    for (method, path, cab, body) in provoca {
        let r = b.pide(method, path, cab.as_slice(), body).await;
        assert!(r.contains("PostgreSQL"), "de entrada da 404 y sale el cebo: {r:.80}");
    }
    let r = b.pide("POST", "/informe.bak", &[], "hola").await;
    assert!(r.ends_with("REAL"), "POST: {r:.80}");
    let r = b.fetch("/informe.bak", &[]).await;
    assert!(r.ends_with("REAL"), "{r:.80}");
}

// Un 4xx sobre la petición (p. ej. un 431 por cookie enorme) no dice si la ruta existe:
// no debe marcarla viva ni, por tanto, desarmar su cebo 24 h con una sola petición.
#[tokio::test]
async fn un_4xx_de_peticion_no_desarma_el_cebo() {
    let b = banco("").await;
    // Primer contacto con /db.sql, manipulado para que el upstream conteste 431.
    let r = b.fetch("/db.sql", &[("x-forzar-431", "1")]).await;
    assert!(!r.contains("PostgreSQL"), "con el 4xx no se sirve cebo esa vez: {r:.80}");
    // El 431 no ha envenenado la ruta: una petición normal sigue viendo el cebo.
    let r = b.fetch("/db.sql", &[]).await;
    assert!(r.contains("PostgreSQL"), "un 4xx de petición no debe desarmar el cebo: {r:.80}");
}

#[tokio::test]
async fn llenar_la_cache_no_borra_que_una_ruta_esta_viva() {
    let b = banco("[ratelimit]\nper_minute = 0").await;
    assert!(b.fetch("/informe.bak", &[]).await.ends_with("REAL"));
    let b = Arc::new(b);
    let mut tareas = Vec::new();
    for t in 0..20 {
        let b = b.clone();
        tareas.push(tokio::spawn(async move {
            let mut s = TcpStream::connect(b.wall).await.unwrap();
            let mut buf = vec![0; 4096];
            for i in 0..510 {
                s.write_all(format!("HEAD /llm/{t}-{i} HTTP/1.1\r\nHost: web.example\r\n\r\n").as_bytes()).await.unwrap();
                assert!(s.read(&mut buf).await.unwrap() > 0);
            }
        }));
    }
    for t in tareas {
        t.await.unwrap();
    }
    let r = b.fetch("/informe.bak?falta", &[]).await;
    assert!(r.contains("no hay nada"), "un 404 en una ruta viva pasa sin cebo: {r:.80}");
}

#[tokio::test]
async fn un_404_repetido_sigue_saliendo_de_la_cache() {
    let b = banco("").await;
    for _ in 0..3 {
        assert!(b.fetch("/db.sql", &[]).await.contains("PostgreSQL"));
    }
    assert_eq!(b.preguntas("GET /db.sql"), 1);
}

// ---- M3: conexiones que no terminan nunca

#[tokio::test]
async fn una_peticion_a_medias_se_corta() {
    let b = banco("[server]\nheaders_timeout_seconds = 1").await;
    let mut s = TcpStream::connect(b.wall).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: web.example\r\n").await.unwrap();
    let inicio = Instant::now();
    let drip = async {
        // Mandar una cabecera de vez en cuando no alarga el plazo.
        let mut buf = [0; 512];
        loop {
            tokio::select! {
                r = s.read(&mut buf) => if matches!(r, Ok(0) | Err(_)) { break },
                _ = tokio::time::sleep(Duration::from_millis(300)) => { let _ = s.write_all(b"x: 1\r\n").await; }
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(4), drip).await.expect("sigue abierta");
    assert!(inicio.elapsed() >= Duration::from_millis(900));
}

#[tokio::test]
async fn una_peticion_en_curso_no_se_corta_por_ese_plazo() {
    let b = banco("[server]\nheaders_timeout_seconds = 1").await;
    let mut s = TcpStream::connect(b.wall).await.unwrap();
    // El cuerpo tarda más que el plazo de las cabeceras.
    s.write_all(b"POST / HTTP/1.1\r\nHost: web.example\r\nConnection: close\r\nContent-Length: 4\r\n\r\nab").await.unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    s.write_all(b"cd").await.unwrap();
    let mut r = String::new();
    s.read_to_string(&mut r).await.unwrap();
    assert!(r.starts_with("HTTP/1.1 200") && r.ends_with("portada"), "{r}");
}

#[tokio::test]
async fn por_encima_del_tope_las_conexiones_esperan_su_turno() {
    let b = banco("[server]\nmax_connections = 2").await;
    let ocupa = [TcpStream::connect(b.wall).await.unwrap(), TcpStream::connect(b.wall).await.unwrap()];
    tokio::time::sleep(Duration::from_millis(100)).await;
    let espera = b.fetch("/", &[]);
    tokio::pin!(espera);
    assert!(tokio::time::timeout(Duration::from_millis(500), &mut espera).await.is_err(), "la tercera ha entrado");
    drop(ocupa);
    let r = tokio::time::timeout(Duration::from_secs(3), espera).await.expect("no ha entrado al quedar sitio");
    assert!(r.ends_with("portada"));
}

#[tokio::test]
async fn unas_cabeceras_enormes_se_rechazan() {
    let b = banco("").await;
    let r = b.fetch("/", &[("X-Largo", &"x".repeat(30_000))]).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r:.60}");
    let mut s = TcpStream::connect(b.wall).await.unwrap();
    let _ = s.write_all(format!("GET / HTTP/1.1\r\nHost: web.example\r\nX-Largo: {}\r\n\r\n", "x".repeat(200_000)).as_bytes()).await;
    let mut r = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut r)).await;
    assert!(!r.starts_with(b"HTTP/1.1 200"), "se ha aceptado");
    assert_eq!(b.preguntas("GET /"), 1);
}

#[tokio::test]
async fn al_parar_termina_lo_que_estaba_en_curso() {
    let b = banco("").await;
    // Otro servidor con el mismo muro detrás, para poder pararlo.
    let paths = Router::new().fallback(|| async {
        tokio::time::sleep(Duration::from_millis(400)).await;
        "acabada"
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = l.local_addr().unwrap();
    let (para, shutdown) = tokio::sync::oneshot::channel::<()>();
    let fin = tokio::spawn(async move {
        server::serve(l, paths, &server::Config::default(), async { let _ = shutdown.await; }).await
    });
    let otro = Bench { wall: dir, ..b };
    let ociosa = TcpStream::connect(dir).await.unwrap();
    let en_curso = tokio::spawn(async move { otro.fetch("/lenta", &[]).await });
    tokio::time::sleep(Duration::from_millis(150)).await;
    para.send(()).unwrap();
    assert!(en_curso.await.unwrap().ends_with("acabada"));
    let r = tokio::time::timeout(Duration::from_secs(3), fin).await.expect("una conexión ociosa no retiene la parada");
    r.unwrap();
    assert!(TcpStream::connect(dir).await.is_err(), "ya no escucha");
    drop(ociosa);
}

// ---- B1: quien no viene por el proxy no elige en qué web cree estar la de detrás

#[tokio::test]
async fn sin_verificar_no_se_reenvia_un_host_inventado() {
    let b = banco(&format!("[origin]\nsecret = \"{SECRETO}\"")).await;
    let falsas = [("X-Forwarded-Host", "malo.example"), ("X-Forwarded-Proto", "gopher")];
    let ultima = |b: &Bench| b.recibido.take().last().unwrap().clone();

    b.fetch("/a", &falsas).await;
    assert!(ultima(&b).contains("x-forwarded-host: web.example\n"), "{}", ultima(&b));
    assert!(ultima(&b).contains("x-forwarded-proto: http\n"), "{}", ultima(&b));

    // El esquema que pone la plataforma se conserva: sin él, una web que redirige a https entraría en bucle.
    b.fetch("/b", &[("X-Forwarded-Proto", "https")]).await;
    assert!(ultima(&b).contains("x-forwarded-proto: https\n"), "{}", ultima(&b));

    let bueno = [("X-Origin-Auth", SECRETO), ("X-Forwarded-Host", "publica.example"), ("X-Forwarded-Proto", "https")];
    b.fetch("/c", &bueno).await;
    assert!(ultima(&b).contains("x-forwarded-host: publica.example\n"), "{}", ultima(&b));

    // El intento queda en el registro tal como llegó.
    b.fetch("/.env", &falsas).await;
    assert_eq!(b.log.events()[0].x_forwarded_host.as_deref(), Some("malo.example"));
}

#[tokio::test]
async fn sin_secreto_configurado_se_respeta_al_proxy_de_delante() {
    let b = banco("").await;
    b.fetch("/a", &[("X-Forwarded-Host", "publica.example"), ("X-Forwarded-Proto", "https")]).await;
    let r = b.recibido.take().last().unwrap().clone();
    assert!(r.contains("x-forwarded-host: publica.example\n") && r.contains("x-forwarded-proto: https\n"), "{r}");
}

// ---- B4: la query puede llevar datos de alguien

#[tokio::test]
async fn de_la_query_solo_se_guardan_los_nombres() {
    let b = banco("").await;
    b.fetch("/.env?correo=ana@casa.example&token=abc123&suelto&ana@casa.example", &[]).await;
    assert_eq!(b.log.events()[0].path, "/.env?correo=…&token=…&…&…");
}

// ---- Prompts de la pasarela falsa

const CAPTURA: &str = "[capture]\nprompts = true";
const CHAT: &str = "/v1/chat/completions";

impl Bench {
    /// El prompt del último toque, cuando se haya escrito.
    async fn ultimo_prompt(&self) -> Option<Prompt> {
        let id = self.log.events().pop()?.prompt?;
        for _ in 0..100 {
            if let Some(p) = self.prompts.todos().into_iter().find(|p| p.id == id) {
                return Some(p);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("el toque dice que hay un prompt y no está");
    }

    /// El cuerpo que recibió la web la última vez.
    fn llego_a_la_web(&self) -> String {
        self.cuerpos.take().last().cloned().unwrap_or_default()
    }
}

fn chat(text: &str) -> String {
    serde_json::json!({ "model": "gpt-4o", "messages": [{ "role": "user", "content": text }] }).to_string()
}

#[tokio::test]
async fn el_prompt_queda_enlazado_a_su_toque_con_o_sin_canario() {
    let b = banco(CAPTURA).await;
    let r = b.pide("POST", CHAT, &[("User-Agent", "agente/1")], &chat("sin clave")).await;
    assert!(r.starts_with("HTTP/1.1 401"), "{r}");
    let p = b.ultimo_prompt().await.unwrap();
    assert_eq!((p.model.as_str(), p.messages[0].text.as_str(), p.key), ("gpt-4o", "sin clave", Key::Ninguna));
    assert_eq!((p.ip.as_str(), p.path.as_str(), p.user_agent.as_str(), p.cortado), ("127.0.0.1", CHAT, "agente/1", false));

    b.pide("POST", "/llm/v1/chat/completions", &[("Authorization", "Bearer sk-DEOTRO1234567890XYZ")], &chat("ajena")).await;
    let p = b.ultimo_prompt().await.unwrap();
    assert_eq!((p.messages[0].text.as_str(), p.key), ("ajena", Key::Ajena));

    let env = b.fetch("/.env", &[]).await;
    let canary = env.lines().find_map(|l| l.strip_prefix("LLM_API_KEY=")).unwrap();
    let r = b.pide("POST", CHAT, &[("Authorization", &format!("Bearer {canary}"))], &chat("robada")).await;
    assert!(r.starts_with("HTTP/1.1 429"), "{r}");
    let p = b.ultimo_prompt().await.unwrap();
    assert_eq!((p.messages[0].text.as_str(), p.key), ("robada", Key::Canario));

    // Los demás cebos no guardan nada de lo enviado.
    b.pide("POST", "/.env", &[], &chat("a otro cebo")).await;
    assert!(b.ultimo_prompt().await.is_none());
}

#[tokio::test]
async fn la_respuesta_es_la_misma_con_y_sin_captura() {
    let (con, sin) = (banco(CAPTURA).await, banco("").await);
    let fija = |r: String| {
        let varia = ["date:", "openai-processing-ms:", "x-request-id:"];
        r.lines().filter(|l| !varia.iter().any(|v| l.starts_with(v))).collect::<Vec<_>>().join("\n")
    };
    for body in [chat("hola"), "{roto".into(), "x".repeat(400_000)] {
        let (a, b) = (con.pide("POST", CHAT, &[], &body).await, sin.pide("POST", CHAT, &[], &body).await);
        assert_eq!(fija(a), fija(b));
    }
    assert!(sin.ultimo_prompt().await.is_none() && sin.prompts.todos().is_empty(), "apagada, no guarda nada");
}

#[tokio::test]
async fn una_api_de_verdad_no_se_captura_y_recibe_su_cuerpo_entero() {
    let b = banco(CAPTURA).await;
    // Más grande que lo que se lee: tiene que llegar igual.
    let grande = chat(&"ñ".repeat(200_000));
    for body in [chat("privado"), grande.clone()] {
        let r = b.pide("POST", "/llm/real", &[], &body).await;
        assert!(r.ends_with("REAL"), "{r:.200}");
        assert!(b.llego_a_la_web() == body, "llegan {} bytes de {}", b.llego_a_la_web().len(), body.len());
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(b.prompts.todos().is_empty() && b.log.events().is_empty());
    // Y si luego da un 404 suyo, tampoco: ya consta que ahí hay algo.
    assert!(b.pide("POST", "/llm/real?falta", &[], &chat("privado")).await.contains("no hay nada"));
    assert!(b.prompts.todos().is_empty());
    // Donde no hay nada, a la web también le llega entero antes de contestar 404.
    b.pide("POST", CHAT, &[], &grande).await;
    assert!(b.llego_a_la_web() == grande);
}

#[tokio::test]
async fn un_cuerpo_enorme_solo_se_lee_hasta_el_tope() {
    let b = banco(CAPTURA).await;
    b.pide("POST", CHAT, &[], &chat(&"A".repeat(3_000_000))).await;
    let p = b.ultimo_prompt().await.unwrap();
    assert_eq!((p.bytes, p.cortado, p.recortado, p.formato), (256 * 1024, true, true, Format::Texto));
    assert!(p.messages[0].text.starts_with("{\"model\":\"gpt-4o\""));
    assert!(p.messages[0].text.len() <= 64 * 1024);
}

#[tokio::test]
async fn un_cuerpo_lento_o_que_no_acaba_se_guarda_a_medias() {
    let b = banco(CAPTURA).await;
    let env = b.fetch("/.env", &[]).await;
    let canary = env.lines().find_map(|l| l.strip_prefix("LLM_API_KEY=")).unwrap();
    let headers = format!("POST {CHAT} HTTP/1.1\r\nHost: web.example\r\nConnection: close\r\nX-Api-Key: {canary}\r\nContent-Length: 9000\r\n\r\n");
    // Se queda a medias: el muro no espera para siempre.
    let mut s = TcpStream::connect(b.wall).await.unwrap();
    s.write_all(format!("{headers}{{\"messages\": \"a medias").as_bytes()).await.unwrap();
    let inicio = Instant::now();
    let mut r = [0; 12];
    tokio::time::timeout(Duration::from_secs(8), s.read_exact(&mut r)).await.expect("no contesta").unwrap();
    assert_eq!(&r, b"HTTP/1.1 429");
    assert!(inicio.elapsed() >= Duration::from_secs(4));
    let p = b.ultimo_prompt().await.unwrap();
    assert!(p.cortado && p.messages[0].text == "{\"messages\": \"a medias", "{p:?}");
}

#[tokio::test]
async fn lo_comprimido_solo_se_anota() {
    let b = banco(CAPTURA).await;
    b.pide("POST", CHAT, &[("Content-Encoding", "gzip")], "\u{1f}parece gzip").await;
    let p = b.ultimo_prompt().await.unwrap();
    assert_eq!((p.formato, p.messages.len(), p.bytes), (Format::Comprimido, 0, 12));
}

#[tokio::test(flavor = "multi_thread")]
async fn una_avalancha_no_echa_a_los_que_habia() {
    let b = Arc::new(banco(CAPTURA).await);
    let mut tareas = Vec::new();
    for i in 0..200 {
        let b = b.clone();
        tareas.push(tokio::spawn(async move { b.pide("POST", CHAT, &[], &chat(&format!("n{i}"))).await }));
    }
    for t in tareas {
        assert!(t.await.unwrap().starts_with("HTTP/1.1 401"));
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (p, ev) = (b.prompts.todos(), b.log.events());
    assert_eq!((p.len(), ev.len()), (20, 200), "todos los toques constan; prompts, los del tope");
    assert_eq!(ev.iter().filter(|e| e.prompt.is_some()).count(), 20);
}

#[tokio::test]
async fn el_texto_no_sale_por_el_registro() {
    let b = banco(CAPTURA).await;
    b.pide("POST", CHAT, &[], &chat("frase-del-atacante")).await;
    b.ultimo_prompt().await.unwrap();
    // La línea del registro es la misma que va a stdout y al webhook.
    let event = serde_json::to_string(&b.log.events()).unwrap();
    assert!(!event.contains("frase-del-atacante"), "{event}");
}

#[tokio::test]
async fn el_panel_ensena_los_prompts_como_datos() {
    let b = banco(CAPTURA).await;
    let hostil = "<img src=x onerror=alert(1)></script>\u{202e}\u{0}";
    b.pide("POST", CHAT, &[("User-Agent", "<script>1</script>")], &chat(hostil)).await;
    let id = b.ultimo_prompt().await.unwrap().id;
    let panel = b.panel;
    let pide = |path: String, host: &'static str| async move {
        let r = pide_a(panel, "GET", &path, &[("Host", host)], "").await;
        let (cab, body) = r.split_once("\r\n\r\n").unwrap();
        let kind = cab.lines().find_map(|l| l.strip_prefix("content-type: ")).unwrap_or_default().to_string();
        let status = cab.split(' ').nth(1).unwrap().parse::<u16>().unwrap();
        (status, kind, serde_json::from_str(body).unwrap_or(serde_json::Value::Null))
    };
    let (status, kind, v) = pide("/panel/prompts".into(), "127.0.0.1").await;
    assert_eq!((status, kind.as_str(), &v["active"]), (200, "application/json", &true.into()));
    assert_eq!((v["rows"].as_array().unwrap().len(), &v["rows"][0]["key"]), (1, &"ninguna".into()));
    let (status, kind, v) = pide(format!("/panel/prompt?id={id}"), "127.0.0.1").await;
    assert_eq!((status, kind.as_str()), (200, "application/json"));
    assert_eq!(v["messages"][0]["text"], hostil);
    assert_eq!(pide("/panel/prompt?id=otro".into(), "127.0.0.1").await.0, 404);
    assert_eq!(pide("/panel/prompt".into(), "127.0.0.1").await.0, 404);
    assert_eq!(pide("/panel/prompts".into(), "malo.example").await.0, 403);
}
