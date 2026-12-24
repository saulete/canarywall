//! Log de eventos (JSONL y stdout) y retención de datos personales.
use std::{
    fs::File,
    io::{BufRead, BufReader, BufWriter, Read, Write},
    sync::{Arc, Mutex},
    time::Duration,
};

use chrono::{DateTime, Local, TimeDelta};
use serde::{Deserialize, Serialize};

use crate::{lock::Take, origin::Source};

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    file: String,
    /// Días que se conservan IP, user-agent y query. 0: no se guardan nunca.
    pub personal_data_days: u32,
    /// Toques que se conservan; los más viejos se borran.
    max_events: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self { file: "eventos.jsonl".into(), personal_data_days: 14, max_events: 100_000 }
    }
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct Event {
    pub time: String,
    pub ip: String,
    /// De dónde sale `ip`. Las demás se guardan tal como llegaron: pueden ser falsas.
    pub ip_source: Source,
    /// La petición traía la cabecera secreta del proxy de delante.
    pub ip_verified: bool,
    pub ip_connection: String,
    pub cf_connecting_ip: Option<String>,
    pub x_real_ip: Option<String>,
    pub x_forwarded_for: Option<String>,
    pub method: String,
    pub host: String,
    pub x_forwarded_host: Option<String>,
    pub path: String,
    pub user_agent: String,
    /// Patrón que ha casado.
    pub trap: String,
    /// Clave entregada en este toque.
    pub canary: Option<String>,
    /// Clave que trae el visitante; enmascarada si no es un canario nuestro.
    pub presented_key: Option<String>,
    pub canary_used: bool,
    /// Código HTTP de la respuesta; 0 en un log de antes de guardarlo.
    pub status: u16,
    /// Lo que escribió en la pasarela, si se guardó: el `id` en el fichero de prompts.
    pub prompt: Option<String>,
    /// Número de línea, contando las ya borradas: no cambia mientras el muro siga en marcha.
    #[serde(skip)]
    pub position: u64,
}

impl Event {
    fn anonymize(&mut self) {
        for c in [&mut self.ip, &mut self.ip_connection, &mut self.user_agent] {
            c.clear();
        }
        // El prompt caduca a la vez, en su fichero.
        for c in [&mut self.cf_connecting_ip, &mut self.x_real_ip, &mut self.x_forwarded_for, &mut self.prompt] {
            *c = None;
        }
        if let Some(i) = self.path.find('?') {
            self.path.truncate(i);
        }
    }

    fn line(&self) -> String {
        serde_json::to_string(self).unwrap_or_default() + "\n"
    }
}

pub struct Log {
    cfg: Config,
    /// Sin fichero (disco de solo lectura, sin permisos) queda stdout.
    log: Mutex<Inner>,
}

struct Inner {
    file: Option<File>,
    lines: usize,
    /// Líneas borradas por delante desde que arrancó.
    dropped: u64,
}

impl Log {
    pub fn new(cfg: Config) -> Self {
        let log = open_file(&cfg.file)
            .map_err(|e| eprintln!("{}: {e}. Events will only go to stdout.", cfg.file))
            .ok();
        let lines = File::open(&cfg.file).and_then(|f| count_lines(BufReader::new(f))).unwrap_or(0);
        Self { log: Mutex::new(Inner { file: log, lines, dropped: 0 }), cfg }
    }

    /// Con 0 días no se guarda ninguna IP, tampoco en memoria.
    pub fn keeps_ips(&self) -> bool {
        self.cfg.personal_data_days > 0
    }

    pub fn record(&self, e: &mut Event) {
        if self.cfg.personal_data_days == 0 {
            e.anonymize();
        }
        let line = e.line();
        // Si el log falla, se avisa y se sigue sirviendo.
        let mut log = self.log.take();
        match log.file.as_mut().map(|f| f.write_all(line.as_bytes())) {
            Some(Ok(())) => log.lines += 1,
            Some(Err(e)) => eprintln!("log: {e}"),
            None => {}
        }
        drop(log);
        let _ = std::io::stdout().write_all(line.as_bytes());
    }

    /// El toque en que se entregó un canario, si sigue en el log.
    pub fn leak(&self, canary: &str) -> Option<Event> {
        // Línea a línea y sin interpretar las demás: el log entero no cabe en memoria muchas veces.
        let find = format!("\"canary\":\"{canary}\"");
        let mut f = BufReader::new(File::open(&self.cfg.file).ok()?);
        let mut line = Vec::new();
        while f.read_until(b'\n', &mut line).ok()? > 0 {
            let found = std::str::from_utf8(&line).ok().filter(|l| l.contains(&find));
            if let Some(e) = found.and_then(|l| serde_json::from_str::<Event>(l).ok()) {
                if e.canary.as_deref() == Some(canary) {
                    return Some(e);
                }
            }
            line.clear();
        }
        None
    }

    pub fn events(&self) -> Vec<Event> {
        // El cerrojo solo se coge para abrir: si mientras se lee se cambia el fichero, se sigue con el de antes.
        let (file, dropped) = {
            let log = self.log.take();
            (File::open(&self.cfg.file), log.dropped)
        };
        let mut text = String::new();
        if let Err(e) = file.and_then(|mut f| f.read_to_string(&mut text)) {
            if e.kind() != std::io::ErrorKind::NotFound {
                eprintln!("log: {e}");
            }
        }
        (dropped..)
            .zip(text.lines())
            .filter_map(|(position, l)| Some(Event { position, ..serde_json::from_str(l).ok()? }))
            .collect()
    }

    /// Borra los datos personales viejos al arrancar y cada 6 horas, y mira cada minuto si sobran toques.
    /// Va en otro hilo: con un fichero grande, la web no tiene por qué esperar.
    pub async fn expire(self: Arc<Self>) {
        let mut minute = 0u32;
        loop {
            let r = self.clone();
            let clean = move || {
                if minute == 0 {
                    r.anonymize_old()?;
                }
                r.truncate()
            };
            match tokio::task::spawn_blocking(clean).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => eprintln!("retention: {e}"),
                Err(e) => eprintln!("retention: {e}"),
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
            minute = (minute + 1) % 360;
        }
    }

    /// Deja los últimos `max_eventos` cuando se pasa un 10 %, para no reescribir a cada poco.
    fn truncate(&self) -> std::io::Result<()> {
        let max = self.cfg.max_events;
        let mut log = self.log.take();
        if log.lines <= max + max / 10 {
            return Ok(());
        }
        let excess = log.lines - max;
        self.replace_file(&mut log, |f, fresh| {
            let mut line = Vec::new();
            for _ in 0..excess {
                line.clear();
                f.read_until(b'\n', &mut line)?;
            }
            std::io::copy(f, fresh)?;
            Ok(true)
        })?;
        log.lines = max;
        log.dropped += excess as u64;
        Ok(())
    }

    /// Con el log cogido: nadie escribe en el fichero que se va. `copia` pasa del viejo al nuevo, línea
    /// a línea, y dice si ha cambiado algo.
    fn replace_file(
        &self,
        log: &mut Inner,
        copy: impl FnOnce(&mut BufReader<File>, &mut BufWriter<File>) -> std::io::Result<bool>,
    ) -> std::io::Result<()> {
        let fresh = format!("{}.nuevo", self.cfg.file);
        let mut out = BufWriter::new(File::create(&fresh)?);
        let cambia = copy(&mut BufReader::new(File::open(&self.cfg.file)?), &mut out)?;
        out.flush()?;
        if !cambia {
            return std::fs::remove_file(&fresh);
        }
        std::fs::rename(&fresh, &self.cfg.file)?;
        log.file = Some(open_file(&self.cfg.file)?);
        Ok(())
    }

    fn anonymize_old(&self) -> std::io::Result<()> {
        let ratelimit = Local::now() - TimeDelta::days(self.cfg.personal_data_days.into());
        let viejo = |e: &Event| DateTime::parse_from_rfc3339(&e.time).map_or(true, |h| h < ratelimit);
        // Con el log cogido no entra ningún evento mientras se reescribe.
        let mut log = self.log.take();
        if log.file.is_none() {
            return Ok(());
        }
        self.replace_file(&mut log, |f, fresh| {
            let (mut cambia, mut l) = (false, Vec::new());
            while f.read_until(b'\n', &mut l)? > 0 {
                // Una línea ilegible se vacía, pero sigue ocupando su sitio: los números no se mueven.
                match serde_json::from_slice::<Event>(&l) {
                    Ok(mut e) if viejo(&e) => {
                        e.anonymize();
                        let line = e.line();
                        cambia |= line.as_bytes() != l;
                        fresh.write_all(line.as_bytes())?;
                    }
                    Ok(_) => fresh.write_all(&l)?,
                    Err(_) => {
                        cambia |= l != b"\n";
                        fresh.write_all(b"\n")?;
                    }
                }
                l.clear();
            }
            Ok(cambia)
        })
    }
}

fn count_lines(mut f: impl BufRead) -> std::io::Result<usize> {
    let mut n = 0;
    loop {
        let b = f.fill_buf()?;
        let read_buf = b.len();
        if read_buf == 0 {
            return Ok(n);
        }
        n += b.iter().filter(|b| **b == b'\n').count();
        f.consume(read_buf);
    }
}

fn open_file(file: &str) -> std::io::Result<File> {
    File::options().create(true).append(true).open(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log(max: usize) -> Log {
        let dir = std::env::temp_dir().join(format!("canarywall-registro-{:x}", rand::random::<u128>()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("eventos.jsonl").to_str().unwrap().to_string();
        Log::new(Config { file, max_events: max, ..Default::default() })
    }

    fn record(r: &Log, from: usize, to: usize) {
        for i in from..to {
            let time = Local::now().to_rfc3339();
            r.record(&mut Event { time, path: format!("/{i}"), status: 200, ..Default::default() });
        }
    }

    #[test]
    fn el_fichero_no_crece_sin_fin_y_cada_toque_conserva_su_numero() {
        let r = log(100);
        record(&r, 0, 110);
        r.truncate().unwrap();
        assert_eq!(r.events().len(), 110, "con un margen, para no reescribir a cada toque");
        record(&r, 110, 115);
        r.truncate().unwrap();
        record(&r, 115, 118);
        let ev = r.events();
        assert_eq!(ev.len(), 103);
        for (e, n) in ev.iter().zip(15u64..) {
            assert_eq!((e.position, &e.path, e.status), (n, &format!("/{n}"), 200));
        }
    }

    #[test]
    fn al_arrancar_cuenta_lo_que_ya_habia() {
        let r = log(100);
        record(&r, 0, 130);
        let other = Log::new(Config { file: r.cfg.file.clone(), max_events: 100, ..Default::default() });
        other.truncate().unwrap();
        assert_eq!(other.events().len(), 100);
        assert_eq!(other.events()[0].path, "/30");
    }

    #[test]
    fn un_log_de_antes_no_dice_el_estado() {
        let e: Event = serde_json::from_str(r#"{"hora":"x","ruta":"/.env"}"#).unwrap();
        assert_eq!(e.status, 0);
    }

    #[test]
    fn encuentra_la_fuga_de_cada_canario() {
        let r = log(1000);
        assert!(r.leak("sk-a").is_none(), "sin nada apuntado");
        record(&r, 0, 50);
        for (n, c) in ["sk-a", "sk-ab"].iter().enumerate() {
            r.record(&mut Event { canary: Some(c.to_string()), path: format!("/f{n}"), ..Default::default() });
        }
        // Quien lo escribe en otra parte no cuenta como fuga.
        let falso = r#"x","canary":"sk-z"#;
        r.record(&mut Event { user_agent: falso.into(), presented_key: Some("sk-ab".into()), ..Default::default() });
        record(&r, 50, 60);
        assert_eq!(r.leak("sk-a").unwrap().path, "/f0");
        assert_eq!(r.leak("sk-ab").unwrap().path, "/f1");
        assert!(r.leak("sk-z").is_none());
    }

    #[test]
    fn lo_viejo_se_anonimiza_sin_mover_los_numeros() {
        let r = log(1000);
        let hace = |days| (Local::now() - TimeDelta::days(days)).to_rfc3339();
        for (days, path) in [(30, "/vieja?a=1"), (1, "/nueva?a=1")] {
            r.record(&mut Event { time: hace(days), ip: "203.0.113.1".into(), path: path.into(), ..Default::default() });
        }
        std::fs::File::options().append(true).open(&r.cfg.file).unwrap().write_all(b"rota\n").unwrap();
        record(&r, 0, 1);
        r.anonymize_old().unwrap();
        let ev = r.events();
        assert_eq!((ev[0].ip.as_str(), ev[0].path.as_str()), ("", "/vieja"));
        assert_eq!((ev[1].ip.as_str(), ev[1].path.as_str()), ("203.0.113.1", "/nueva?a=1"));
        assert_eq!((ev.len(), ev[2].position), (3, 3), "la línea rota sigue ocupando su sitio");
        // Lo nuevo va al fichero nuevo, y sin cambios no se toca.
        record(&r, 1, 2);
        r.anonymize_old().unwrap();
        assert_eq!(r.events().len(), 4);
        assert!(!std::path::Path::new(&format!("{}.nuevo", r.cfg.file)).exists());
    }
}
