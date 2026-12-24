//! Aviso cuando alguien usa un canario: línea destacada en stdout y, si hay, webhook.
use std::{
    collections::HashMap,
    io::Write,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Semaphore;

use crate::{
    lock::Take,
    log::{Event, Log},
};

const MINUTO: Duration = Duration::from_secs(60);
/// Entre todos los canarios. Cada aviso repasa el log: sin este tope, usar miles a la vez tumbaría el muro.
const PER_MINUTE: u32 = 30;

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Mejor por CANARYWALL_ALERT_WEBHOOK: la URL suele ser secreta.
    #[serde(serialize_with = "crate::settings::is_set")]
    pub webhook: Option<String>,
    /// Como mucho un aviso por canario en este plazo.
    every_minutes: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self { webhook: None, every_minutes: 60 }
    }
}

pub struct Alert {
    cfg: Config,
    client: reqwest::Client,
    status: Mutex<Status>,
    /// Una búsqueda en el log a la vez; esperan, como mucho, las de un par de minutos.
    turno: Semaphore,
}

#[derive(Default)]
struct Status {
    avisados: HashMap<String, Instant>,
    /// Cuándo empezó el minuto en curso y cuántos avisos lleva.
    minuto: Option<(Instant, u32)>,
}

enum Trigger {
    Avisar,
    /// Se acaba de llegar al tope.
    AvisarDelTope,
    Nada,
}

impl Status {
    fn toca(&mut self, canary: &str, plazo: Duration, ahora: Instant) -> Trigger {
        let hace = |t: &Instant| ahora.saturating_duration_since(*t);
        if self.avisados.get(canary).is_some_and(|t| hace(t) < plazo) {
            return Trigger::Nada;
        }
        let (inicio, n) = self.minuto.filter(|(t, _)| hace(t) < MINUTO).unwrap_or((ahora, 0));
        self.minuto = Some((inicio, n.saturating_add(1)));
        if n >= PER_MINUTE {
            // No se da por avisado: si se vuelve a usar pasado el minuto, avisa.
            return if n == PER_MINUTE { Trigger::AvisarDelTope } else { Trigger::Nada };
        }
        // Con el tope por minuto, aquí solo cabe lo de un plazo.
        self.avisados.retain(|_, t| hace(t) < plazo);
        self.avisados.insert(canary.into(), ahora);
        Trigger::Avisar
    }
}

impl Alert {
    pub fn new(mut cfg: Config, client: reqwest::Client) -> Self {
        cfg.webhook = cfg.webhook.filter(|w| !w.trim().is_empty());
        Self { cfg, client, status: Mutex::default(), turno: Semaphore::new(1) }
    }

    /// `uso`: el evento de quien presenta la clave ahora.
    pub fn canary_used(self: Arc<Self>, usage: Event, log: Arc<Log>) {
        let plazo = Duration::from_secs(self.cfg.every_minutes * 60);
        let canary = usage.presented_key.clone().unwrap_or_default();
        let toca = self.status.take().toca(&canary, plazo, Instant::now());
        match toca {
            Trigger::Nada => return,
            Trigger::Avisar => {}
            Trigger::AvisarDelTope => {
                let text = format!(
                    "canarywall: más de {PER_MINUTE} canarios usados en un minuto. Hasta que pase se callan \
                     los demás avisos; todos los usos quedan en el registro."
                );
                tokio::spawn(async move { self.send(json!({ "text": text })).await });
                return;
            }
        }
        // En segundo plano: el atacante no debe notar la espera.
        tokio::spawn(async move {
            let leak = {
                let _turno = self.turno.acquire().await;
                tokio::task::spawn_blocking(move || log.leak(&canary)).await.ok().flatten()
            };
            self.notify(usage, leak).await;
        });
    }

    async fn notify(&self, usage: Event, leak: Option<Event>) {
        let ip = |e: &Event| if e.ip.is_empty() { "IP no guardada".into() } else { e.ip.clone() };
        let origin = match &leak {
            Some(f) => format!("se filtró en {} a {} el {}", f.trap, ip(f), f.time),
            None => "el toque en que se filtró ya no está en el log".into(),
        };
        let text = format!(
            "canarywall: están usando un canario. Lo presenta {} en {}; {origin}.",
            ip(&usage),
            usage.trap
        );
        self.send(json!({ "text": text, "usage": usage, "leak": leak })).await;
    }

    async fn send(&self, aviso: Value) {
        let _ = writeln!(std::io::stdout(), "*** ALERTA *** {aviso}");

        if let Some(url) = &self.cfg.webhook {
            let envio = self
                .client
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tope_por_minuto_y_uno_por_canario() {
        let (mut e, t, plazo) = (Status::default(), Instant::now(), Duration::from_secs(3600));
        let mut notify = |c: &str, s: u64| matches!(e.toca(c, plazo, t + Duration::from_secs(s)), Trigger::Avisar);
        assert!(notify("a", 0) && !notify("a", 1), "uno por canario");
        assert_eq!((1..100).filter(|i| notify(&format!("b{i}"), 2)).count(), 29);
        assert!(!notify("callado", 59) && notify("callado", 61), "el que se calló avisa después");
        assert!(!notify("a", 3599) && notify("a", 3600));
    }

    #[test]
    fn el_tope_se_dice_una_vez_por_minuto() {
        let (mut e, t) = (Status::default(), Instant::now());
        let mut topes = 0;
        for i in 0..200u64 {
            let ahora = t + Duration::from_secs(i / 100 * 60);
            topes += u32::from(matches!(e.toca(&i.to_string(), MINUTO, ahora), Trigger::AvisarDelTope));
        }
        assert_eq!(topes, 2);
    }

    #[test]
    fn lo_recordado_no_crece_sin_fin() {
        let (mut e, t) = (Status::default(), Instant::now());
        for i in 0..100_000u64 {
            e.toca(&i.to_string(), MINUTO, t + Duration::from_millis(i * 10));
        }
        assert!(e.avisados.len() <= 60, "{}", e.avisados.len());
    }
}
