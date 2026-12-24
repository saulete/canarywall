//! Log de eventos (JSONL y stdout) y retención de datos personales.
use std::{
    fs::File,
    io::Write,
    sync::Mutex,
    time::Duration,
};

use chrono::{DateTime, Local, TimeDelta};
use serde::{Deserialize, Serialize};

use crate::{cerrojo::Coge, origen::Fuente};

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    fichero: String,
    /// Días que se conservan IP, user-agent y query. 0: no se guardan nunca.
    pub dias_datos_personales: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self { fichero: "eventos.jsonl".into(), dias_datos_personales: 14 }
    }
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct Evento {
    pub hora: String,
    pub ip: String,
    /// De dónde sale `ip`. Las demás se guardan tal como llegaron: pueden ser falsas.
    pub ip_fuente: Fuente,
    /// La petición traía la cabecera secreta del proxy de delante.
    pub ip_verificada: bool,
    pub ip_conexion: String,
    pub cf_connecting_ip: Option<String>,
    pub x_real_ip: Option<String>,
    pub x_forwarded_for: Option<String>,
    pub metodo: String,
    pub host: String,
    pub x_forwarded_host: Option<String>,
    pub ruta: String,
    pub user_agent: String,
    /// Patrón que ha casado.
    pub trampa: String,
    /// Clave entregada en este toque.
    pub canario: Option<String>,
    /// Clave que trae el visitante; enmascarada si no es un canario nuestro.
    pub clave_presentada: Option<String>,
    pub canario_usado: bool,
}

impl Evento {
    fn anonimiza(&mut self) {
        for c in [&mut self.ip, &mut self.ip_conexion, &mut self.user_agent] {
            c.clear();
        }
        for c in [&mut self.cf_connecting_ip, &mut self.x_real_ip, &mut self.x_forwarded_for] {
            *c = None;
        }
        if let Some(i) = self.ruta.find('?') {
            self.ruta.truncate(i);
        }
    }

    fn linea(&self) -> String {
        serde_json::to_string(self).unwrap_or_default() + "\n"
    }
}

pub struct Registro {
    cfg: Config,
    /// Sin fichero (disco de solo lectura, sin permisos) queda stdout.
    log: Mutex<Option<File>>,
}

impl Registro {
    pub fn new(cfg: Config) -> Self {
        let log = abre(&cfg.fichero)
            .map_err(|e| eprintln!("{}: {e}. Los eventos solo saldrán por stdout.", cfg.fichero))
            .ok();
        Self { log: Mutex::new(log), cfg }
    }

    /// Con 0 días no se guarda ninguna IP, tampoco en memoria.
    pub fn guarda_ips(&self) -> bool {
        self.cfg.dias_datos_personales > 0
    }

    pub fn apunta(&self, e: &mut Evento) {
        if self.cfg.dias_datos_personales == 0 {
            e.anonimiza();
        }
        let linea = e.linea();
        // Si el log falla, se avisa y se sigue sirviendo.
        if let Some(Err(e)) = self.log.coge().as_mut().map(|f| f.write_all(linea.as_bytes())) {
            eprintln!("log: {e}");
        }
        let _ = std::io::stdout().write_all(linea.as_bytes());
    }

    /// El toque en que se entregó un canario, si sigue en el log.
    pub fn fuga(&self, canario: &str) -> Option<Evento> {
        self.eventos().into_iter().find(|e| e.canario.as_deref() == Some(canario))
    }

    pub fn eventos(&self) -> Vec<Evento> {
        let texto = std::fs::read_to_string(&self.cfg.fichero).unwrap_or_default();
        texto.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
    }

    /// Al arrancar y cada 6 horas.
    pub async fn caduca(&self) {
        loop {
            if let Err(e) = self.anonimiza_viejos() {
                eprintln!("retención: {e}");
            }
            tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
        }
    }

    fn anonimiza_viejos(&self) -> std::io::Result<()> {
        let limite = Local::now() - TimeDelta::days(self.cfg.dias_datos_personales.into());
        let viejo = |e: &Evento| DateTime::parse_from_rfc3339(&e.hora).map_or(true, |h| h < limite);
        // Con el log cogido no entra ningún evento mientras se reescribe.
        let mut log = self.log.coge();
        let mut eventos = self.eventos();
        let mut cambia = false;
        for e in eventos.iter_mut().filter(|e| viejo(e)) {
            let antes = e.linea();
            e.anonimiza();
            cambia |= antes != e.linea();
        }
        if !cambia {
            return Ok(());
        }
        let nuevo = format!("{}.nuevo", self.cfg.fichero);
        std::fs::write(&nuevo, eventos.iter().map(Evento::linea).collect::<String>())?;
        std::fs::rename(&nuevo, &self.cfg.fichero)?;
        *log = Some(abre(&self.cfg.fichero)?);
        Ok(())
    }
}

fn abre(fichero: &str) -> std::io::Result<File> {
    File::options().create(true).append(true).open(fichero)
}
