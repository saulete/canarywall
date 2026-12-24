//! Lo que se recuerda durante un rato, con sitio limitado: al llenarse sale lo más viejo.
use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};

/// Siempre ocupa lo mismo, mida lo que mida lo que mande el visitante.
pub type Fingerprint = [u8; 32];

pub fn fingerprint<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> Fingerprint {
    let mut h = Sha256::new();
    for p in parts {
        // Con el largo delante, «ab»+«c» no es lo mismo que «a»+«bc».
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

pub struct Store {
    ttl: Duration,
    max: usize,
    when: HashMap<Fingerprint, Instant>,
    /// Por orden de llegada. Lo que se volvió a apuntar deja aquí una entrada vieja, que se salta al salir.
    order: VecDeque<(Instant, Fingerprint)>,
}

impl Store {
    pub fn new(ttl: Duration, max: usize) -> Self {
        Self { ttl, max, when: HashMap::new(), order: VecDeque::new() }
    }

    pub fn remembers(&self, h: &Fingerprint, now: Instant) -> bool {
        self.when.get(h).is_some_and(|t| now.saturating_duration_since(*t) < self.ttl)
    }

    pub fn record(&mut self, h: Fingerprint, now: Instant) {
        // Lo recién apuntado no se renueva: `orden` crecería con cada visita a una misma ruta.
        if self.when.get(&h).is_some_and(|t| now.saturating_duration_since(*t) < self.ttl / 10) {
            return;
        }
        self.when.insert(h, now);
        self.order.push_back((now, h));
        while let Some(&(t, old)) = self.order.front() {
            if self.when.len() <= self.max && now.saturating_duration_since(t) < self.ttl {
                break;
            }
            self.order.pop_front();
            if self.when.get(&old) == Some(&t) {
                self.when.remove(&old);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(n: u32) -> Fingerprint {
        fingerprint([&n.to_be_bytes()[..]])
    }

    #[test]
    fn al_llenarse_sale_lo_mas_viejo_y_no_todo() {
        let (mut m, t) = (Store::new(Duration::from_secs(100), 3), Instant::now());
        for i in 0..5 {
            m.record(h(i), t + Duration::from_secs(i.into()));
        }
        let remaining_list: Vec<_> = (0..5).filter(|i| m.remembers(&h(*i), t + Duration::from_secs(5))).collect();
        assert_eq!(remaining_list, [2, 3, 4]);
        assert_eq!((m.when.len(), m.order.len()), (3, 3));
    }

    #[test]
    fn caduca_y_lo_que_se_usa_se_renueva() {
        let (mut m, t) = (Store::new(Duration::from_secs(100), 10), Instant::now());
        let s = |n| t + Duration::from_secs(n);
        m.record(h(1), s(0));
        m.record(h(2), s(0));
        m.record(h(1), s(50));
        assert!(m.remembers(&h(1), s(120)) && !m.remembers(&h(2), s(120)));
        m.record(h(3), s(120));
        assert_eq!(m.when.len(), 2, "lo caducado se suelta");
    }

    #[test]
    fn una_ruta_muy_visitada_no_ocupa_mas() {
        let (mut m, t) = (Store::new(Duration::from_secs(1000), 10), Instant::now());
        for i in 0..100_000 {
            m.record(h(1), t + Duration::from_millis(i));
        }
        assert!(m.order.len() <= 11, "{}", m.order.len());
    }

    #[test]
    fn la_huella_distingue_donde_acaba_cada_parte() {
        assert_ne!(fingerprint([&b"ab"[..], b"c"]), fingerprint([&b"a"[..], b"bc"]));
    }
}
