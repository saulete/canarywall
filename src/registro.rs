//! Log de eventos (JSONL y stdout) y retención de datos personales.
use std::{
    fs::File,
    io::{BufRead, BufReader, BufWriter, Read, Write},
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
    /// Lo que escribió en la pasarela, si se guardó: el `id` en el fichero de prompts.
    pub prompt: Option<String>,
    /// Número de línea, contando las ya borradas: no cambia mientras el muro siga en marcha.
    #[serde(skip)]
    pub posicion: u64,
}

impl Evento {
    fn anonimiza(&mut self) {
        for c in [&mut self.ip, &mut self.ip_conexion, &mut self.user_agent] {
            c.clear();
        }
        // El prompt caduca a la vez, en su fichero.
        for c in [&mut self.cf_connecting_ip, &mut self.x_real_ip, &mut self.x_forwarded_for, &mut self.prompt] {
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
        let lineas = File::open(&cfg.fichero).and_then(|f| cuenta_lineas(BufReader::new(f))).unwrap_or(0);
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
        // Línea a línea y sin interpretar las demás: el log entero no cabe en memoria muchas veces.
        let busca = format!("\"canario\":\"{canario}\"");
        let mut f = BufReader::new(File::open(&self.cfg.fichero).ok()?);
        let mut linea = Vec::new();
        while f.read_until(b'\n', &mut linea).ok()? > 0 {
            let hallado = std::str::from_utf8(&linea).ok().filter(|l| l.contains(&busca));
            if let Some(e) = hallado.and_then(|l| serde_json::from_str::<Evento>(l).ok()) {
                if e.canario.as_deref() == Some(canario) {
                    return Some(e);
                }
            }
            linea.clear();
        }
        None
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
        let sobran = log.lineas - max;
        self.sustituye(&mut log, |f, nuevo| {
            let mut linea = Vec::new();
            for _ in 0..sobran {
                linea.clear();
                f.read_until(b'\n', &mut linea)?;
            }
            std::io::copy(f, nuevo)?;
            Ok(true)
        })?;
        log.lineas = max;
        log.borradas += sobran as u64;
        Ok(())
    }

    /// Con el log cogido: nadie escribe en el fichero que se va. `copia` pasa del viejo al nuevo, línea
    /// a línea, y dice si ha cambiado algo.
    fn sustituye(
        &self,
        log: &mut Log,
        copia: impl FnOnce(&mut BufReader<File>, &mut BufWriter<File>) -> std::io::Result<bool>,
    ) -> std::io::Result<()> {
        let nuevo = format!("{}.nuevo", self.cfg.fichero);
        let mut salida = BufWriter::new(File::create(&nuevo)?);
        let cambia = copia(&mut BufReader::new(File::open(&self.cfg.fichero)?), &mut salida)?;
        salida.flush()?;
        if !cambia {
            return std::fs::remove_file(&nuevo);
        }
        std::fs::rename(&nuevo, &self.cfg.fichero)?;
        log.fichero = Some(abre(&self.cfg.fichero)?);
        Ok(())
    }

    fn anonimiza_viejos(&self) -> std::io::Result<()> {
        let limite = Local::now() - TimeDelta::days(self.cfg.dias_datos_personales.into());
        let viejo = |e: &Evento| DateTime::parse_from_rfc3339(&e.hora).map_or(true, |h| h < limite);
        // Con el log cogido no entra ningún evento mientras se reescribe.
        let mut log = self.log.coge();
        if log.fichero.is_none() {
            return Ok(());
        }
        self.sustituye(&mut log, |f, nuevo| {
            let (mut cambia, mut l) = (false, Vec::new());
            while f.read_until(b'\n', &mut l)? > 0 {
                // Una línea ilegible se vacía, pero sigue ocupando su sitio: los números no se mueven.
                match serde_json::from_slice::<Evento>(&l) {
                    Ok(mut e) if viejo(&e) => {
                        e.anonimiza();
                        let linea = e.linea();
                        cambia |= linea.as_bytes() != l;
                        nuevo.write_all(linea.as_bytes())?;
                    }
                    Ok(_) => nuevo.write_all(&l)?,
                    Err(_) => {
                        cambia |= l != b"\n";
                        nuevo.write_all(b"\n")?;
                    }
                }
                l.clear();
            }
            Ok(cambia)
        })
    }
}

fn cuenta_lineas(mut f: impl BufRead) -> std::io::Result<usize> {
    let mut n = 0;
    loop {
        let b = f.fill_buf()?;
        let leido = b.len();
        if leido == 0 {
            return Ok(n);
        }
        n += b.iter().filter(|b| **b == b'\n').count();
        f.consume(leido);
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

    #[test]
    fn encuentra_la_fuga_de_cada_canario() {
        let r = registro(1000);
        assert!(r.fuga("sk-a").is_none(), "sin nada apuntado");
        apunta(&r, 0, 50);
        for (n, c) in ["sk-a", "sk-ab"].iter().enumerate() {
            r.apunta(&mut Evento { canario: Some(c.to_string()), ruta: format!("/f{n}"), ..Default::default() });
        }
        // Quien lo escribe en otra parte no cuenta como fuga.
        let falso = r#"x","canario":"sk-z"#;
        r.apunta(&mut Evento { user_agent: falso.into(), clave_presentada: Some("sk-ab".into()), ..Default::default() });
        apunta(&r, 50, 60);
        assert_eq!(r.fuga("sk-a").unwrap().ruta, "/f0");
        assert_eq!(r.fuga("sk-ab").unwrap().ruta, "/f1");
        assert!(r.fuga("sk-z").is_none());
    }

    #[test]
    fn lo_viejo_se_anonimiza_sin_mover_los_numeros() {
        let r = registro(1000);
        let hace = |dias| (Local::now() - TimeDelta::days(dias)).to_rfc3339();
        for (dias, ruta) in [(30, "/vieja?a=1"), (1, "/nueva?a=1")] {
            r.apunta(&mut Evento { hora: hace(dias), ip: "203.0.113.1".into(), ruta: ruta.into(), ..Default::default() });
        }
        std::fs::File::options().append(true).open(&r.cfg.fichero).unwrap().write_all(b"rota\n").unwrap();
        apunta(&r, 0, 1);
        r.anonimiza_viejos().unwrap();
        let ev = r.eventos();
        assert_eq!((ev[0].ip.as_str(), ev[0].ruta.as_str()), ("", "/vieja"));
        assert_eq!((ev[1].ip.as_str(), ev[1].ruta.as_str()), ("203.0.113.1", "/nueva?a=1"));
        assert_eq!((ev.len(), ev[2].posicion), (3, 3), "la línea rota sigue ocupando su sitio");
        // Lo nuevo va al fichero nuevo, y sin cambios no se toca.
        apunta(&r, 1, 2);
        r.anonimiza_viejos().unwrap();
        assert_eq!(r.eventos().len(), 4);
        assert!(!std::path::Path::new(&format!("{}.nuevo", r.cfg.fichero)).exists());
    }
}
