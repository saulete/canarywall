//! Log de eventos (JSONL y stdout) y retención de datos personales.
use std::{
    fs::File,
    io::{Read, Write},
    sync::{Arc, Mutex},
    time::Duration,
};

use chrono::{DateTime, Local, TimeDelta};
use serde::{Deserialize, Serialize};

use crate::{cerrojo::Coge, origen::Fuente};

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    fichero: String,
    /// Días que se conservan IP, user-agent y query. 0: no se guardan nunca.
    pub dias_datos_personales: u32,
    /// Toques que se conservan; los más viejos se borran.
    max_eventos: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self { fichero: "eventos.jsonl".into(), dias_datos_personales: 14, max_eventos: 100_000 }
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
    /// Código HTTP de la respuesta; 0 en un log de antes de guardarlo.
    pub estado: u16,
    /// Número de línea, contando las ya borradas: no cambia mientras el muro siga en marcha.
    #[serde(skip)]
    pub posicion: u64,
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
    log: Mutex<Log>,
}

struct Log {
    fichero: Option<File>,
    lineas: usize,
    /// Líneas borradas por delante desde que arrancó.
    borradas: u64,
}

impl Registro {
    pub fn new(cfg: Config) -> Self {
        let log = abre(&cfg.fichero)
            .map_err(|e| eprintln!("{}: {e}. Los eventos solo saldrán por stdout.", cfg.fichero))
            .ok();
        let lineas = std::fs::read(&cfg.fichero).map_or(0, |t| t.iter().filter(|b| **b == b'\n').count());
        Self { log: Mutex::new(Log { fichero: log, lineas, borradas: 0 }), cfg }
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
        let mut log = self.log.coge();
        match log.fichero.as_mut().map(|f| f.write_all(linea.as_bytes())) {
            Some(Ok(())) => log.lineas += 1,
            Some(Err(e)) => eprintln!("log: {e}"),
            None => {}
        }
        drop(log);
        let _ = std::io::stdout().write_all(linea.as_bytes());
    }

    /// El toque en que se entregó un canario, si sigue en el log.
    pub fn fuga(&self, canario: &str) -> Option<Evento> {
        self.eventos().into_iter().find(|e| e.canario.as_deref() == Some(canario))
    }

    pub fn eventos(&self) -> Vec<Evento> {
        // El cerrojo solo se coge para abrir: si mientras se lee se cambia el fichero, se sigue con el de antes.
        let (fichero, borradas) = {
            let log = self.log.coge();
            (File::open(&self.cfg.fichero), log.borradas)
        };
        let mut texto = String::new();
        if let Err(e) = fichero.and_then(|mut f| f.read_to_string(&mut texto)) {
            if e.kind() != std::io::ErrorKind::NotFound {
                eprintln!("log: {e}");
            }
        }
        (borradas..)
            .zip(texto.lines())
            .filter_map(|(posicion, l)| Some(Evento { posicion, ..serde_json::from_str(l).ok()? }))
            .collect()
    }

    /// Borra los datos personales viejos al arrancar y cada 6 horas, y mira cada minuto si sobran toques.
    /// Va en otro hilo: con un fichero grande, la web no tiene por qué esperar.
    pub async fn caduca(self: Arc<Self>) {
        let mut minuto = 0u32;
        loop {
            let r = self.clone();
            let limpia = move || {
                if minuto == 0 {
                    r.anonimiza_viejos()?;
                }
                r.recorta()
            };
            match tokio::task::spawn_blocking(limpia).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => eprintln!("retención: {e}"),
                Err(e) => eprintln!("retención: {e}"),
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
            minuto = (minuto + 1) % 360;
        }
    }

    /// Deja los últimos `max_eventos` cuando se pasa un 10 %, para no reescribir a cada poco.
    fn recorta(&self) -> std::io::Result<()> {
        let max = self.cfg.max_eventos;
        let mut log = self.log.coge();
        if log.lineas <= max + max / 10 {
            return Ok(());
        }
        let texto = std::fs::read(&self.cfg.fichero)?;
        let sobran = log.lineas - max;
        let corte = texto.iter().enumerate().filter(|(_, b)| **b == b'\n').nth(sobran - 1).map_or(0, |(i, _)| i + 1);
        self.sustituye(&mut log, &texto[corte..])?;
        log.lineas = max;
        log.borradas += sobran as u64;
        Ok(())
    }

    /// Con el log cogido: nadie escribe en el fichero que se va.
    fn sustituye(&self, log: &mut Log, contenido: &[u8]) -> std::io::Result<()> {
        let nuevo = format!("{}.nuevo", self.cfg.fichero);
        std::fs::write(&nuevo, contenido)?;
        std::fs::rename(&nuevo, &self.cfg.fichero)?;
        log.fichero = Some(abre(&self.cfg.fichero)?);
        Ok(())
    }

    fn anonimiza_viejos(&self) -> std::io::Result<()> {
        let limite = Local::now() - TimeDelta::days(self.cfg.dias_datos_personales.into());
        let viejo = |e: &Evento| DateTime::parse_from_rfc3339(&e.hora).map_or(true, |h| h < limite);
        // Con el log cogido no entra ningún evento mientras se reescribe.
        let mut log = self.log.coge();
        let texto = std::fs::read_to_string(&self.cfg.fichero).unwrap_or_default();
        let mut cambia = false;
        let mut nuevo = String::with_capacity(texto.len());
        for l in texto.lines() {
            // Una línea ilegible se vacía, pero sigue ocupando su sitio: los números no se mueven.
            let linea = match serde_json::from_str::<Evento>(l) {
                Ok(mut e) if viejo(&e) => {
                    e.anonimiza();
                    e.linea()
                }
                Ok(_) => format!("{l}\n"),
                Err(_) => "\n".into(),
            };
            cambia |= linea.trim_end() != l;
            nuevo += &linea;
        }
        if !cambia {
            return Ok(());
        }
        self.sustituye(&mut log, nuevo.as_bytes())
    }
}

fn abre(fichero: &str) -> std::io::Result<File> {
    File::options().create(true).append(true).open(fichero)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registro(max: usize) -> Registro {
        let dir = std::env::temp_dir().join(format!("canarywall-registro-{:x}", rand::random::<u128>()));
        std::fs::create_dir_all(&dir).unwrap();
        let fichero = dir.join("eventos.jsonl").to_str().unwrap().to_string();
        Registro::new(Config { fichero, max_eventos: max, ..Default::default() })
    }

    fn apunta(r: &Registro, desde: usize, hasta: usize) {
        for i in desde..hasta {
            let hora = Local::now().to_rfc3339();
            r.apunta(&mut Evento { hora, ruta: format!("/{i}"), estado: 200, ..Default::default() });
        }
    }

    #[test]
    fn el_fichero_no_crece_sin_fin_y_cada_toque_conserva_su_numero() {
        let r = registro(100);
        apunta(&r, 0, 110);
        r.recorta().unwrap();
        assert_eq!(r.eventos().len(), 110, "con un margen, para no reescribir a cada toque");
        apunta(&r, 110, 115);
        r.recorta().unwrap();
        apunta(&r, 115, 118);
        let ev = r.eventos();
        assert_eq!(ev.len(), 103);
        for (e, n) in ev.iter().zip(15u64..) {
            assert_eq!((e.posicion, &e.ruta, e.estado), (n, &format!("/{n}"), 200));
        }
    }

    #[test]
    fn al_arrancar_cuenta_lo_que_ya_habia() {
        let r = registro(100);
        apunta(&r, 0, 130);
        let otro = Registro::new(Config { fichero: r.cfg.fichero.clone(), max_eventos: 100, ..Default::default() });
        otro.recorta().unwrap();
        assert_eq!(otro.eventos().len(), 100);
        assert_eq!(otro.eventos()[0].ruta, "/30");
    }

    #[test]
    fn un_log_de_antes_no_dice_el_estado() {
        let e: Evento = serde_json::from_str(r#"{"hora":"x","ruta":"/.env"}"#).unwrap();
        assert_eq!(e.estado, 0);
    }
}
