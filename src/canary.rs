//! Canarios firmados con un secreto propio de cada despliegue.
//!
//! Cada toque recibe una clave distinta y el muro reconoce las suyas sin guardarlas.
//! El secreto nunca va en el repo: con él, cualquiera distinguiría un canario de una clave real.
use std::{
    collections::HashMap,
    fs::OpenOptions,
    io::Write,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

use hmac::{Hmac, Mac};
use rand::{distr::Alphanumeric, Rng};
use sha2::Sha256;

use crate::lock::Take;

pub const BASE62: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const ID: usize = 16;
const FIRMA: usize = 32;
pub const VALIDITY: Duration = Duration::from_secs(24 * 3600);
const MAX_ENTREGAS: usize = 10_000;

#[derive(Clone)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// CANARYWALL_SECRET si está; si no, el del fichero, que se crea en el primer arranque.
    pub fn load(file: &str) -> Result<Self, String> {
        if let Ok(s) = std::env::var("CANARYWALL_SECRET") {
            return Self::validate(&s, "CANARYWALL_SECRET");
        }
        match std::fs::read_to_string(file) {
            Ok(s) => Self::validate(&s, file),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let nuevo = azar(64);
                if let Err(e) = save(file, &nuevo) {
                    eprintln!("{file}: {e}. Los canarios dejarán de valer al reiniciar.");
                }
                Self::validate(&nuevo, file)
            }
            Err(e) => Err(format!("{file}: {e}")),
        }
    }

    fn validate(s: &str, origin: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.len() < 32 {
            return Err(format!("{origin}: el secreto necesita 32 caracteres o más"));
        }
        Ok(Self(s.into()))
    }

    #[cfg(test)]
    pub fn prueba(s: &str) -> Self {
        Self::validate(s, "prueba").unwrap()
    }

    pub fn new_canary(&self) -> String {
        let id = azar(ID);
        let firma = self.deriva(&format!("canario:{id}"), FIRMA, BASE62);
        format!("sk-{id}{firma}")
    }

    pub fn is_canary(&self, key: &str) -> bool {
        let Some(resto) = key.strip_prefix("sk-") else {
            return false;
        };
        resto.len() == ID + FIRMA
            && resto.is_ascii()
            && iguales(
                &resto.as_bytes()[ID..],
                self.deriva(&format!("canario:{}", &resto[..ID]), FIRMA, BASE62).as_bytes(),
            )
    }

    /// Texto estable para este despliegue: las demás claves falsas de los cebos salen de aquí,
    /// así que dos muros distintos no comparten ningún valor reconocible.
    pub fn deriva(&self, etiqueta: &str, largo: usize, alfabeto: &[u8]) -> String {
        self.bytes(etiqueta, largo).iter().map(|b| alfabeto[*b as usize % alfabeto.len()] as char).collect()
    }

    pub fn bytes(&self, etiqueta: &str, largo: usize) -> Vec<u8> {
        (0u32..)
            .flat_map(|i| {
                let mut m = Hmac::<Sha256>::new_from_slice(&self.0).expect("HMAC admite todo largo");
                m.update(&i.to_be_bytes());
                m.update(etiqueta.as_bytes());
                m.finalize().into_bytes()
            })
            .take(largo)
            .collect()
    }
}

/// Qué canario se ha llevado cada IP. Solo en memoria.
#[derive(Default)]
pub struct Issued(Mutex<HashMap<IpAddr, (Instant, String)>>);

impl Issued {
    /// Quien vuelve a pedir un cebo, u otro distinto, encuentra la misma clave, como en una web de
    /// verdad. Sin una IP de fiar cada toque lleva la suya: puede ser cualquiera de los que comparten proxy.
    pub fn para(&self, secret: &Secret, ip: Option<IpAddr>, ahora: Instant) -> String {
        let nuevo = secret.new_canary();
        let Some(ip) = ip else { return nuevo };
        let vale = |(cuando, _): &(Instant, String)| ahora.saturating_duration_since(*cuando) < VALIDITY;
        let mut mapa = self.0.take();
        if let Some(e) = mapa.get(&ip).filter(|e| vale(e)) {
            return e.1.clone();
        }
        if mapa.len() >= MAX_ENTREGAS {
            mapa.retain(|_, e| vale(e));
        }
        if mapa.len() < MAX_ENTREGAS {
            mapa.insert(ip, (ahora, nuevo.clone()));
        }
        nuevo
    }
}

/// Compara sin que el tiempo delate cuántos bytes coinciden. El largo sí se nota.
pub fn iguales(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && std::hint::black_box(a.iter().zip(b).fold(0, |d, (x, y)| d | (x ^ y))) == 0
}

fn azar(n: usize) -> String {
    rand::rng().sample_iter(Alphanumeric).take(n).map(char::from).collect()
}

fn save(file: &str, secret: &str) -> std::io::Result<()> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    writeln!(o.open(file)?, "{secret}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(c: char) -> Secret {
        Secret::validate(&c.to_string().repeat(32), "prueba").unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn reconoce_los_suyos_y_son_distintos() {
        let s = secret('a');
        let (uno, otro) = (s.new_canary(), s.new_canary());
        assert_ne!(uno, otro);
        assert_eq!(uno.len(), 3 + ID + FIRMA);
        assert!(s.is_canary(&uno) && s.is_canary(&otro));
        // El mismo secreto en otro arranque también los reconoce.
        assert!(secret('a').is_canary(&uno));
    }

    #[test]
    fn otro_despliegue_no_los_reconoce() {
        assert!(!secret('b').is_canary(&secret('a').new_canary()));
    }

    #[test]
    fn cambiar_un_solo_caracter_lo_invalida() {
        let s = secret('a');
        let bueno = s.new_canary();
        for i in 0..bueno.len() {
            let mut b = bueno.clone().into_bytes();
            b[i] = if b[i] == b'A' { b'B' } else { b'A' };
            assert!(!s.is_canary(std::str::from_utf8(&b).unwrap()), "posición {i}");
        }
    }

    #[test]
    fn la_basura_no_vale_ni_rompe() {
        let s = secret('a');
        let bueno = s.new_canary();
        let con_enie = format!("sk-{}ñ", "a".repeat(ID + FIRMA - 2));
        for malo in ["", "sk-", "sk-corta", &bueno[1..], &bueno[..50], &format!("{bueno}A"), &con_enie] {
            assert!(!s.is_canary(malo), "{malo}");
        }
    }

    #[test]
    fn deriva_es_estable_y_separa_etiquetas() {
        let s = secret('a');
        assert_eq!(s.deriva("db", 100, BASE62), s.deriva("db", 100, BASE62));
        assert_ne!(s.deriva("db", 40, BASE62), s.deriva("smtp", 40, BASE62));
    }

    #[test]
    fn un_secreto_corto_no_se_acepta() {
        assert!(Secret::validate("corto", "prueba").is_err());
    }

    #[test]
    fn iguales_compara_todo() {
        assert!(iguales(b"abc", b"abc") && iguales(b"", b""));
        assert!(!iguales(b"abc", b"abd") && !iguales(b"xbc", b"abc") && !iguales(b"ab", b"abc"));
    }

    #[test]
    fn un_visitante_ve_siempre_la_misma_clave_y_otro_ve_otra() {
        let (e, s, t) = (Issued::default(), secret('a'), Instant::now());
        let ip = |n: u8| Some(IpAddr::from([203, 0, 113, n]));
        let suya = e.para(&s, ip(1), t);
        assert!(s.is_canary(&suya));
        assert_eq!(e.para(&s, ip(1), t + Duration::from_secs(3600)), suya);
        assert_ne!(e.para(&s, ip(2), t), suya);
        // Un fichero real también cambia alguna vez de clave.
        assert_ne!(e.para(&s, ip(1), t + VALIDITY), suya);
    }

    #[test]
    fn sin_ip_fiable_cada_toque_lleva_la_suya() {
        let (e, s, t) = (Issued::default(), secret('a'), Instant::now());
        assert_ne!(e.para(&s, None, t), e.para(&s, None, t));
    }

    #[test]
    fn con_el_mapa_lleno_sigue_dando_canarios() {
        let (e, s, t) = (Issued::default(), secret('a'), Instant::now());
        for i in 0..MAX_ENTREGAS as u32 + 5 {
            e.para(&s, Some(std::net::Ipv4Addr::from(0x0B00_0000 + i).into()), t);
        }
        assert!(e.0.lock().unwrap().len() <= MAX_ENTREGAS);
        // Caducadas, dejan sitio.
        let (ip, t) = (Some(IpAddr::from([203, 0, 113, 1])), t + VALIDITY);
        assert_eq!(e.para(&s, ip, t), e.para(&s, ip, t));
    }
}
