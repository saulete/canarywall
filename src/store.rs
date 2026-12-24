//! Lo que se recuerda durante un rato, con sitio limitado: al llenarse sale lo más viejo.
use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};

/// Siempre ocupa lo mismo, mida lo que mida lo que mande el visitante.
pub type Huella = [u8; 32];

pub fn fingerprint<'a>(partes: impl IntoIterator<Item = &'a [u8]>) -> Huella {
    let mut h = Sha256::new();
    for p in partes {
        // Con el largo delante, «ab»+«c» no es lo mismo que «a»+«bc».
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

pub struct Store {
    dura: Duration,
    max: usize,
    cuando: HashMap<Huella, Instant>,
    /// Por orden de llegada. Lo que se volvió a apuntar deja aquí una entrada vieja, que se salta al salir.
    orden: VecDeque<(Instant, Huella)>,
}

impl Store {
    pub fn new(dura: Duration, max: usize) -> Self {
        Self { dura, max, cuando: HashMap::new(), orden: VecDeque::new() }
    }

    pub fn recuerda(&self, h: &Huella, ahora: Instant) -> bool {
        self.cuando.get(h).is_some_and(|t| ahora.saturating_duration_since(*t) < self.dura)
    }

    pub fn record(&mut self, h: Huella, ahora: Instant) {
        // Lo recién apuntado no se renueva: `orden` crecería con cada visita a una misma ruta.
        if self.cuando.get(&h).is_some_and(|t| ahora.saturating_duration_since(*t) < self.dura / 10) {
            return;
        }
        self.cuando.insert(h, ahora);
        self.orden.push_back((ahora, h));
        while let Some(&(t, vieja)) = self.orden.front() {
            if self.cuando.len() <= self.max && ahora.saturating_duration_since(t) < self.dura {
                break;
            }
            self.orden.pop_front();
            if self.cuando.get(&vieja) == Some(&t) {
                self.cuando.remove(&vieja);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(n: u32) -> Huella {
        fingerprint([&n.to_be_bytes()[..]])
    }

    #[test]
    fn al_llenarse_sale_lo_mas_viejo_y_no_todo() {
        let (mut m, t) = (Store::new(Duration::from_secs(100), 3), Instant::now());
        for i in 0..5 {
            m.record(h(i), t + Duration::from_secs(i.into()));
        }
        let quedan: Vec<_> = (0..5).filter(|i| m.recuerda(&h(*i), t + Duration::from_secs(5))).collect();
        assert_eq!(quedan, [2, 3, 4]);
        assert_eq!((m.cuando.len(), m.orden.len()), (3, 3));
    }

    #[test]
    fn caduca_y_lo_que_se_usa_se_renueva() {
        let (mut m, t) = (Store::new(Duration::from_secs(100), 10), Instant::now());
        let s = |n| t + Duration::from_secs(n);
        m.record(h(1), s(0));
        m.record(h(2), s(0));
        m.record(h(1), s(50));
        assert!(m.recuerda(&h(1), s(120)) && !m.recuerda(&h(2), s(120)));
        m.record(h(3), s(120));
        assert_eq!(m.cuando.len(), 2, "lo caducado se suelta");
    }

    #[test]
    fn una_ruta_muy_visitada_no_ocupa_mas() {
        let (mut m, t) = (Store::new(Duration::from_secs(1000), 10), Instant::now());
        for i in 0..100_000 {
            m.record(h(1), t + Duration::from_millis(i));
        }
        assert!(m.orden.len() <= 11, "{}", m.orden.len());
    }

    #[test]
    fn la_huella_distingue_donde_acaba_cada_parte() {
        assert_ne!(fingerprint([&b"ab"[..], b"c"]), fingerprint([&b"a"[..], b"bc"]));
    }
}
