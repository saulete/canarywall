//! Aviso cuando alguien usa un canario: línea destacada en stdout y, si hay, webhook.
use std::{
    collections::HashMap,
    io::Write,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

use crate::{
    cerrojo::Coge,
    registro::{Evento, Registro},
};

const MAX_AVISADOS: usize = 10_000;

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Mejor por CANARYWALL_ALERTA_WEBHOOK: la URL suele ser secreta.
    #[serde(serialize_with = "crate::ajustes::puesto")]
    pub webhook: Option<String>,
    /// Como mucho un aviso por canario en este plazo.
    cada_minutos: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self { webhook: None, cada_minutos: 60 }
    }
}

pub struct Alerta {
    cfg: Config,
    cliente: reqwest::Client,
    avisados: Mutex<HashMap<String, Instant>>,
}

impl Alerta {
    pub fn new(mut cfg: Config, cliente: reqwest::Client) -> Self {
        cfg.webhook = cfg.webhook.filter(|w| !w.trim().is_empty());
        Self { cfg, cliente, avisados: Mutex::default() }
    }

    /// `uso`: el evento de quien presenta la clave ahora.
    pub fn canario_usado(self: Arc<Self>, uso: Evento, registro: Arc<Registro>) {
        let plazo = Duration::from_secs(self.cfg.cada_minutos * 60);
        let canario = uso.clave_presentada.clone().unwrap_or_default();
        {
            let mut avisados = self.avisados.coge();
            if avisados.get(&canario).is_some_and(|t| t.elapsed() < plazo) {
                return;
            }
            if avisados.len() >= MAX_AVISADOS {
                avisados.clear();
            }
            avisados.insert(canario.clone(), Instant::now());
        }
        // En segundo plano: el atacante no debe notar la espera.
        tokio::spawn(async move {
            let busca = tokio::task::spawn_blocking(move || registro.fuga(&canario));
            let fuga = busca.await.ok().flatten();
            self.avisa(uso, fuga).await;
        });
    }

    async fn avisa(&self, uso: Evento, fuga: Option<Evento>) {
        let ip = |e: &Evento| if e.ip.is_empty() { "IP no guardada".into() } else { e.ip.clone() };
        let origen = match &fuga {
            Some(f) => format!("se filtró en {} a {} el {}", f.trampa, ip(f), f.hora),
            None => "el toque en que se filtró ya no está en el log".into(),
        };
        let texto = format!(
            "canarywall: están usando un canario. Lo presenta {} en {}; {origen}.",
            ip(&uso),
            uso.trampa
        );
        let aviso = serde_json::json!({ "text": texto, "uso": uso, "fuga": fuga });
        let _ = writeln!(std::io::stdout(), "*** ALERTA *** {aviso}");

        if let Some(url) = &self.cfg.webhook {
            let envio = self
                .cliente
                .post(url)
                .timeout(Duration::from_secs(5))
                .header("content-type", "application/json")
                .body(aviso.to_string());
            if let Err(e) = envio.send().await.and_then(|r| r.error_for_status()) {
                eprintln!("webhook de alerta: {:?}", e.without_url());
            }
        }
    }
}
