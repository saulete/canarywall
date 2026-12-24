//! What is kept for a while, with limited room: when full, the oldest goes out.
use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};

/// Always the same size, whatever the visitor sends.
pub type Fingerprint = [u8; 32];

pub fn fingerprint<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> Fingerprint {
    let mut h = Sha256::new();
    for p in parts {
        // With the length in front, «ab»+«c» is not the same as «a»+«bc».
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

pub struct Store {
    ttl: Duration,
    max: usize,
    when: HashMap<Fingerprint, Instant>,
    /// In arrival order. A re-recorded entry leaves an old one here, skipped on the way out.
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
        // A fresh record is not renewed: `order` would grow with every visit to the same path.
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
    fn when_full_the_oldest_goes_out_not_everything() {
        let (mut m, t) = (Store::new(Duration::from_secs(100), 3), Instant::now());
        for i in 0..5 {
            m.record(h(i), t + Duration::from_secs(i.into()));
        }
        let remaining_list: Vec<_> = (0..5).filter(|i| m.remembers(&h(*i), t + Duration::from_secs(5))).collect();
        assert_eq!(remaining_list, [2, 3, 4]);
        assert_eq!((m.when.len(), m.order.len()), (3, 3));
    }

    #[test]
    fn expires_and_what_is_used_is_renewed() {
        let (mut m, t) = (Store::new(Duration::from_secs(100), 10), Instant::now());
        let s = |n| t + Duration::from_secs(n);
        m.record(h(1), s(0));
        m.record(h(2), s(0));
        m.record(h(1), s(50));
        assert!(m.remembers(&h(1), s(120)) && !m.remembers(&h(2), s(120)));
        m.record(h(3), s(120));
        assert_eq!(m.when.len(), 2, "expired entries are released");
    }

    #[test]
    fn a_heavily_visited_path_takes_no_more() {
        let (mut m, t) = (Store::new(Duration::from_secs(1000), 10), Instant::now());
        for i in 0..100_000 {
            m.record(h(1), t + Duration::from_millis(i));
        }
        assert!(m.order.len() <= 11, "{}", m.order.len());
    }

    #[test]
    fn the_fingerprint_distinguishes_where_each_part_ends() {
        assert_ne!(fingerprint([&b"ab"[..], b"c"]), fingerprint([&b"a"[..], b"bc"]));
    }
}
