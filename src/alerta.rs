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
    cerrojo::Coge,
    registro::{Evento, Registro},
};

const MINUTO: Duration = Duration::from_secs(60);
/// Entre todos los canarios. Cada aviso repasa el log: sin este tope, usar miles a la vez tumbaría el muro.
const POR_MINUTO: u32 = 30;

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
    estado: Mutex<Estado>,
    /// Una búsqueda en el log a la vez; esperan, como mucho, las de un par de minutos.
    turno: Semaphore,
}

#[derive(Default)]
struct Estado {
    avisados: HashMap<String, Instant>,
    /// Cuándo empezó el minuto en curso y cuántos avisos lleva.
    minuto: Option<(Instant, u32)>,
}

enum Toca {
    Avisar,
    /// Se acaba de llegar al tope.
    AvisarDelTope,
    Nada,
}

impl Estado {
    fn toca(&mut self, canario: &str, plazo: Duration, ahora: Instant) -> Toca {
        let hace = |t: &Instant| ahora.saturating_duration_since(*t);
        if self.avisados.get(canario).is_some_and(|t| hace(t) < plazo) {
            return Toca::Nada;
        }
        let (inicio, n) = self.minuto.filter(|(t, _)| hace(t) < MINUTO).unwrap_or((ahora, 0));
        self.minuto = Some((inicio, n.saturating_add(1)));
        if n >= POR_MINUTO {
            // No se da por avisado: si se vuelve a usar pasado el minuto, avisa.
            return if n == POR_MINUTO { Toca::AvisarDelTope } else { Toca::Nada };
        }
        // Con el tope por minuto, aquí solo cabe lo de un plazo.
        self.avisados.retain(|_, t| hace(t) < plazo);
        self.avisados.insert(canario.into(), ahora);
        Toca::Avisar
    }
}

impl Alerta {
    pub fn new(mut cfg: Config, cliente: reqwest::Client) -> Self {
        cfg.webhook = cfg.webhook.filter(|w| !w.trim().is_empty());
        Self { cfg, cliente, estado: Mutex::default(), turno: Semaphore::new(1) }
    }

    /// `uso`: el evento de quien presenta la clave ahora.
    pub fn canario_usado(self: Arc<Self>, uso: Evento, registro: Arc<Registro>) {
        let plazo = Duration::from_secs(self.cfg.cada_minutos * 60);
        let canario = uso.clave_presentada.clone().unwrap_or_default();
        let toca = self.estado.coge().toca(&canario, plazo, Instant::now());
        match toca {
            Toca::Nada => return,
            Toca::Avisar => {}
            Toca::AvisarDelTope => {
                let texto = format!(
                    "canarywall: más de {POR_MINUTO} canarios usados en un minuto. Hasta que pase se callan \
                     los demás avisos; todos los usos quedan en el registro."
                );
                tokio::spawn(async move { self.manda(json!({ "text": texto })).await });
                return;
            }
        }
        // En segundo plano: el atacante no debe notar la espera.
        tokio::spawn(async move {
            let fuga = {
                let _turno = self.turno.acquire().await;
                tokio::task::spawn_blocking(move || registro.fuga(&canario)).await.ok().flatten()
            };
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
        self.manda(json!({ "text": texto, "uso": uso, "fuga": fuga })).await;
    }

    async fn manda(&self, aviso: Value) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tope_por_minuto_y_uno_por_canario() {
        let (mut e, t, plazo) = (Estado::default(), Instant::now(), Duration::from_secs(3600));
        let mut avisa = |c: &str, s: u64| matches!(e.toca(c, plazo, t + Duration::from_secs(s)), Toca::Avisar);
        assert!(avisa("a", 0) && !avisa("a", 1), "uno por canario");
        assert_eq!((1..100).filter(|i| avisa(&format!("b{i}"), 2)).count(), 29);
        assert!(!avisa("callado", 59) && avisa("callado", 61), "el que se calló avisa después");
        assert!(!avisa("a", 3599) && avisa("a", 3600));
    }

    #[test]
    fn el_tope_se_dice_una_vez_por_minuto() {
        let (mut e, t) = (Estado::default(), Instant::now());
        let mut topes = 0;
        for i in 0..200u64 {
            let ahora = t + Duration::from_secs(i / 100 * 60);
            topes += u32::from(matches!(e.toca(&i.to_string(), MINUTO, ahora), Toca::AvisarDelTope));
        }
        assert_eq!(topes, 2);
    }

    #[test]
    fn lo_recordado_no_crece_sin_fin() {
        let (mut e, t) = (Estado::default(), Instant::now());
        for i in 0..100_000u64 {
            e.toca(&i.to_string(), MINUTO, t + Duration::from_millis(i * 10));
        }
        assert!(e.avisados.len() <= 60, "{}", e.avisados.len());
    }
}
