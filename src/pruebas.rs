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

use crate::{cerrojo::Coge, registro::Registro, servidor};

const SECRETO: &str = "0123456789abcdef0123456789abcdef";

/// Lo que ha recibido la web: línea de petición y cabeceras.
type Recibido = Arc<Mutex<Vec<String>>>;

struct Banco {
    muro: SocketAddr,
    registro: Arc<Registro>,
    recibido: Recibido,
    avisos: Recibido,
}

/// /informe.bak existe, pero da 404 con ?falta o si se le habla como a otro sitio.
async fn web(State((recibido, avisos)): State<(Recibido, Recibido)>, req: Request) -> (StatusCode, String) {
    let cab = req.headers();
    let otro_sitio = cab.get("x-forwarded-host").is_some_and(|h| h == "malo.example") || cab.contains_key("x-original-url");
    let ruta = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or_default().to_string();
    let lineas: String = cab.iter().map(|(n, v)| format!("{n}: {}\n", String::from_utf8_lossy(v.as_bytes()))).collect();
    recibido.coge().push(format!("{} {}\n{lineas}", req.method(), req.uri()));
    let cuerpo: Bytes = axum::body::to_bytes(req.into_body(), usize::MAX).await.unwrap_or_default();
    let texto = String::from_utf8_lossy(&cuerpo).into_owned();
    match ruta.as_str() {
        "/webhook" => {
            avisos.coge().push(texto);
            (StatusCode::OK, String::new())
        }
        "/informe.bak" if query != "falta" && !otro_sitio && texto != "falta" => (StatusCode::OK, "REAL".into()),
        "/lenta" => {
            tokio::time::sleep(Duration::from_millis(400)).await;
            (StatusCode::OK, "acabada".into())
        }
        "/enorme" => (StatusCode::OK, "x".repeat(50_000_000)),
        "/" => (StatusCode::OK, "portada".into()),
        _ => (StatusCode::NOT_FOUND, "no hay nada".into()),
    }
}

async fn banco(toml: &str) -> Banco {
    let (recibido, avisos) = (Recibido::default(), Recibido::default());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = l.local_addr().unwrap();
    let rutas = Router::new().fallback(web).with_state((recibido.clone(), avisos.clone()));
    tokio::spawn(async move { axum::serve(l, rutas).await });

    let dir = std::env::temp_dir().join(format!("canarywall-prueba-{:x}", rand::random::<u128>()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = |n: &str| dir.join(n).to_str().unwrap().to_string();
    let texto = format!(
        "upstream = \"http://{upstream}\"\nsecreto = \"{}\"\n{toml}\n[registro]\nfichero = \"{}\"\n[tarpit]\nmax_conexiones = 0\n",
        f("secreto"),
        f("eventos.jsonl")
    );
    std::fs::write(f("muro.toml"), texto).unwrap();
    let (mut cfg, de) = crate::config(|v| match v {
        "CANARYWALL_CONFIG" => Some(f("muro.toml")),
        "CANARYWALL_ALERTA_WEBHOOK" => Some(format!("http://{upstream}/webhook")),
        _ => None,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let propio = std::mem::take(&mut cfg.servidor);
    let (muro, registro) = crate::monta(cfg, de).unwrap_or_else(|e| panic!("{e}"));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = l.local_addr().unwrap();
    tokio::spawn(async move { servidor::sirve(l, crate::publico(muro), &propio, std::future::pending()).await });
    Banco { muro: dir, registro, recibido, avisos }
}

impl Banco {
    /// Una petición como la mandaría un bot. Devuelve toda la respuesta.
    async fn pide(&self, metodo: &str, ruta: &str, cab: &[(&str, &str)], cuerpo: &str) -> String {
        let mut p = format!("{metodo} {ruta} HTTP/1.1\r\nConnection: close\r\n");
        if !cab.iter().any(|(n, _)| *n == "Host") {
            p += "Host: web.example\r\n";
        }
        for (n, v) in cab {
            p += &format!("{n}: {v}\r\n");
        }
        if !cuerpo.is_empty() {
            p += &format!("Content-Length: {}\r\n", cuerpo.len());
        }
        let mut s = TcpStream::connect(self.muro).await.unwrap();
        s.write_all(format!("{p}\r\n{cuerpo}").as_bytes()).await.unwrap();
        let mut r = Vec::new();
        s.read_to_end(&mut r).await.unwrap();
        String::from_utf8_lossy(&r).into_owned()
    }

    async fn trae(&self, ruta: &str, cab: &[(&str, &str)]) -> String {
        self.pide("GET", ruta, cab, "").await
    }

    /// Cuántas veces se le ha preguntado a la web por esto.
    fn preguntas(&self, linea: &str) -> usize {
        self.recibido.coge().iter().filter(|r| r.lines().next() == Some(linea)).count()
    }
}

// ---- A1: avisos en avalancha

#[tokio::test(flavor = "multi_thread")]
async fn una_avalancha_de_canarios_no_dispara_una_avalancha_de_avisos() {
    let b = banco("").await;
    let xff = ("X-Forwarded-For", "x"); // «dudosa»: ni límite ni clave estable
    let mut claves = Vec::new();
    for _ in 0..200 {
        let r = b.trae("/.env", &[xff]).await;
        claves.push(r.lines().find_map(|l| l.strip_prefix("LLM_API_KEY=")).unwrap().to_string());
    }
    for c in &claves {
        let r = b.trae("/v1/models", &[xff, ("X-Api-Key", c)]).await;
        assert!(r.starts_with("HTTP/1.1 200"), "el atacante no nota nada: {r}");
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let avisos = b.avisos.coge().clone();
    assert!(avisos.len() <= 31, "{} avisos", avisos.len());
    let con_fuga = avisos.iter().filter(|a| a.contains("se filtró en /.env")).count();
    assert_eq!(con_fuga, 30, "los que salen, salen completos");
    assert_eq!(avisos.iter().filter(|a| a.contains("se callan")).count(), 1, "se avisa una vez de que hay más");
    // Los callados no se pierden: están en el registro.
    assert_eq!(b.registro.eventos().iter().filter(|e| e.canario_usado).count(), 200);
}

// ---- M1: claves gigantes en memoria

#[tokio::test]
async fn un_metodo_inventado_no_llena_el_registro() {
    let b = banco("").await;
    b.pide(&"M".repeat(20_000), "/.env", &[], "").await;
    let ev = b.registro.eventos();
    assert_eq!(ev.len(), 1);
    assert!(ev[0].metodo.len() <= 512, "{} letras", ev[0].metodo.len());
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
    for (metodo, ruta, cab, cuerpo) in provoca {
        let r = b.pide(metodo, ruta, cab.as_slice(), cuerpo).await;
        assert!(r.contains("PostgreSQL"), "de entrada da 404 y sale el cebo: {r:.80}");
    }
    let r = b.pide("POST", "/informe.bak", &[], "hola").await;
    assert!(r.ends_with("REAL"), "POST: {r:.80}");
    let r = b.trae("/informe.bak", &[]).await;
    assert!(r.ends_with("REAL"), "{r:.80}");
}

#[tokio::test]
async fn llenar_la_cache_no_borra_que_una_ruta_esta_viva() {
    let b = banco("[limite]\npor_minuto = 0").await;
    assert!(b.trae("/informe.bak", &[]).await.ends_with("REAL"));
    let b = Arc::new(b);
    let mut tareas = Vec::new();
    for t in 0..20 {
        let b = b.clone();
        tareas.push(tokio::spawn(async move {
            let mut s = TcpStream::connect(b.muro).await.unwrap();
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
    let r = b.trae("/informe.bak?falta", &[]).await;
    assert!(r.contains("no hay nada"), "un 404 en una ruta viva pasa sin cebo: {r:.80}");
}

#[tokio::test]
async fn un_404_repetido_sigue_saliendo_de_la_cache() {
    let b = banco("").await;
    for _ in 0..3 {
        assert!(b.trae("/db.sql", &[]).await.contains("PostgreSQL"));
    }
    assert_eq!(b.preguntas("GET /db.sql"), 1);
}

// ---- M3: conexiones que no terminan nunca

#[tokio::test]
async fn una_peticion_a_medias_se_corta() {
    let b = banco("[servidor]\nespera_cabeceras_segundos = 1").await;
    let mut s = TcpStream::connect(b.muro).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: web.example\r\n").await.unwrap();
    let inicio = Instant::now();
    let goteo = async {
        // Mandar una cabecera de vez en cuando no alarga el plazo.
        let mut buf = [0; 512];
        loop {
            tokio::select! {
                r = s.read(&mut buf) => if matches!(r, Ok(0) | Err(_)) { break },
                _ = tokio::time::sleep(Duration::from_millis(300)) => { let _ = s.write_all(b"x: 1\r\n").await; }
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(4), goteo).await.expect("sigue abierta");
    assert!(inicio.elapsed() >= Duration::from_millis(900));
}

#[tokio::test]
async fn una_peticion_en_curso_no_se_corta_por_ese_plazo() {
    let b = banco("[servidor]\nespera_cabeceras_segundos = 1").await;
    let mut s = TcpStream::connect(b.muro).await.unwrap();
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
    let b = banco("[servidor]\nmax_conexiones = 2").await;
    let ocupa = [TcpStream::connect(b.muro).await.unwrap(), TcpStream::connect(b.muro).await.unwrap()];
    tokio::time::sleep(Duration::from_millis(100)).await;
    let espera = b.trae("/", &[]);
    tokio::pin!(espera);
    assert!(tokio::time::timeout(Duration::from_millis(500), &mut espera).await.is_err(), "la tercera ha entrado");
    drop(ocupa);
    let r = tokio::time::timeout(Duration::from_secs(3), espera).await.expect("no ha entrado al quedar sitio");
    assert!(r.ends_with("portada"));
}

#[tokio::test]
async fn unas_cabeceras_enormes_se_rechazan() {
    let b = banco("").await;
    let r = b.trae("/", &[("X-Largo", &"x".repeat(30_000))]).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r:.60}");
    let mut s = TcpStream::connect(b.muro).await.unwrap();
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
    let rutas = Router::new().fallback(|| async {
        tokio::time::sleep(Duration::from_millis(400)).await;
        "acabada"
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = l.local_addr().unwrap();
    let (para, parada) = tokio::sync::oneshot::channel::<()>();
    let fin = tokio::spawn(async move {
        servidor::sirve(l, rutas, &servidor::Config::default(), async { let _ = parada.await; }).await
    });
    let otro = Banco { muro: dir, ..b };
    let ociosa = TcpStream::connect(dir).await.unwrap();
    let en_curso = tokio::spawn(async move { otro.trae("/lenta", &[]).await });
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
    let b = banco(&format!("[origen]\nsecreto = \"{SECRETO}\"")).await;
    let falsas = [("X-Forwarded-Host", "malo.example"), ("X-Forwarded-Proto", "gopher")];
    let ultima = |b: &Banco| b.recibido.coge().last().unwrap().clone();

    b.trae("/a", &falsas).await;
    assert!(ultima(&b).contains("x-forwarded-host: web.example\n"), "{}", ultima(&b));
    assert!(ultima(&b).contains("x-forwarded-proto: http\n"), "{}", ultima(&b));

    // El esquema que pone la plataforma se conserva: sin él, una web que redirige a https entraría en bucle.
    b.trae("/b", &[("X-Forwarded-Proto", "https")]).await;
    assert!(ultima(&b).contains("x-forwarded-proto: https\n"), "{}", ultima(&b));

    let bueno = [("X-Origin-Auth", SECRETO), ("X-Forwarded-Host", "publica.example"), ("X-Forwarded-Proto", "https")];
    b.trae("/c", &bueno).await;
    assert!(ultima(&b).contains("x-forwarded-host: publica.example\n"), "{}", ultima(&b));

    // El intento queda en el registro tal como llegó.
    b.trae("/.env", &falsas).await;
    assert_eq!(b.registro.eventos()[0].x_forwarded_host.as_deref(), Some("malo.example"));
}

#[tokio::test]
async fn sin_secreto_configurado_se_respeta_al_proxy_de_delante() {
    let b = banco("").await;
    b.trae("/a", &[("X-Forwarded-Host", "publica.example"), ("X-Forwarded-Proto", "https")]).await;
    let r = b.recibido.coge().last().unwrap().clone();
    assert!(r.contains("x-forwarded-host: publica.example\n") && r.contains("x-forwarded-proto: https\n"), "{r}");
}

// ---- B4: la query puede llevar datos de alguien

#[tokio::test]
async fn de_la_query_solo_se_guardan_los_nombres() {
    let b = banco("").await;
    b.trae("/.env?correo=ana@casa.example&token=abc123&suelto&ana@casa.example", &[]).await;
    assert_eq!(b.registro.eventos()[0].ruta, "/.env?correo=…&token=…&…&…");
}
