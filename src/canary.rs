//! What the wall adds to the signed canaries: where the secret is stored and which key each visitor took.
use std::{
    collections::HashMap,
    fs::OpenOptions,
    io::Write,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

pub use canarywall_decoys::canary::{const_eq, Secret};
use rand::{distr::Alphanumeric, Rng};

use crate::lock::Take;

pub const VALIDITY: Duration = Duration::from_secs(24 * 3600);
const MAX_ISSUED: usize = 10_000;

/// CANARYWALL_SECRET if set; otherwise the one from the file, created on first start.
pub fn load(file: &str) -> Result<Secret, String> {
    if let Ok(s) = std::env::var("CANARYWALL_SECRET") {
        return Secret::validate(&s, "CANARYWALL_SECRET");
    }
    match std::fs::read_to_string(file) {
        Ok(s) => Secret::validate(&s, file),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let fresh = random(64);
            if let Err(e) = save(file, &fresh) {
                eprintln!("{file}: {e}. Canaries will stop working on restart.");
            }
            Secret::validate(&fresh, file)
        }
        Err(e) => Err(format!("{file}: {e}")),
    }
}

/// Which canary each IP took. In memory only.
#[derive(Default)]
pub struct Issued(Mutex<HashMap<IpAddr, (Instant, String)>>);

impl Issued {
    /// Whoever requests a decoy again, or a different one, finds the same key, as on a real
    /// site. Without a trustworthy IP, each hit carries its own: it could be any of those sharing a proxy.
    pub fn for_ip(&self, secret: &Secret, ip: Option<IpAddr>, now: Instant) -> String {
        let fresh = secret.new_canary();
        let Some(ip) = ip else { return fresh };
        let valid = |(when, _): &(Instant, String)| now.saturating_duration_since(*when) < VALIDITY;
        let mut map = self.0.take();
        if let Some(e) = map.get(&ip).filter(|e| valid(e)) {
            return e.1.clone();
        }
        if map.len() >= MAX_ISSUED {
            map.retain(|_, e| valid(e));
        }
        if map.len() < MAX_ISSUED {
            map.insert(ip, (now, fresh.clone()));
        }
        fresh
    }
}

fn random(n: usize) -> String {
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
        Secret::test_key(&c.to_string().repeat(32))
    }

    #[test]
    fn one_visitor_always_sees_the_same_key_and_another_sees_a_different_one() {
        let (e, s, t) = (Issued::default(), secret('a'), Instant::now());
        let ip = |n: u8| Some(IpAddr::from([203, 0, 113, n]));
        let theirs = e.for_ip(&s, ip(1), t);
        assert!(s.is_canary(&theirs));
        assert_eq!(e.for_ip(&s, ip(1), t + Duration::from_secs(3600)), theirs);
        assert_ne!(e.for_ip(&s, ip(2), t), theirs);
        // A real file also changes its key once in a while.
        assert_ne!(e.for_ip(&s, ip(1), t + VALIDITY), theirs);
    }

    #[test]
    fn without_a_trustworthy_ip_each_hit_carries_its_own() {
        let (e, s, t) = (Issued::default(), secret('a'), Instant::now());
        assert_ne!(e.for_ip(&s, None, t), e.for_ip(&s, None, t));
    }

    #[test]
    fn with_the_map_full_it_keeps_issuing_canaries() {
        let (e, s, t) = (Issued::default(), secret('a'), Instant::now());
        for i in 0..MAX_ISSUED as u32 + 5 {
            e.for_ip(&s, Some(std::net::Ipv4Addr::from(0x0B00_0000 + i).into()), t);
        }
        assert!(e.0.lock().unwrap().len() <= MAX_ISSUED);
        // Expired, they make room.
        let (ip, t) = (Some(IpAddr::from([203, 0, 113, 1])), t + VALIDITY);
        assert_eq!(e.for_ip(&s, ip, t), e.for_ip(&s, ip, t));
    }
}
