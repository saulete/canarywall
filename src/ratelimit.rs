//! Per-IP pacing, generous and advisory. Not a WAF: when in doubt, let it through.
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::{Mutex, Once},
    time::{Duration, Instant},
};

use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};

use crate::{lock::Take, origin::Origin};

const MAX_IPS: usize = 50_000;
/// If something verified has arrived within this time, the proxy in front is working.
const PROXY_ALIVE: Duration = Duration::from_secs(600);

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Requests per minute per IP; also the maximum burst. 0: no limit.
    per_minute: u32,
    /// Header that reads "true" for verified bots. Empty: no one is exempt.
    pub verified_bot_header: String,
}

impl Default for Config {
    fn default() -> Self {
        Self { per_minute: 1200, verified_bot_header: String::new() }
    }
}

pub struct Limiter {
    cfg: Config,
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
    warned: Once,
    verified: Mutex<Option<Instant>>,
}

impl Limiter {
    pub fn new(cfg: Config) -> Self {
        Self { cfg, buckets: Mutex::default(), warned: Once::new(), verified: Mutex::default() }
    }

    pub fn allow(&self, origin: &Origin, headers: &HeaderMap, now: Instant) -> bool {
        // Only the mark of whoever comes via the proxy counts: the rest are forged.
        if self.cfg.per_minute == 0 || (origin.verified && self.is_verified_bot(headers)) {
            return true;
        }
        if origin.verified {
            *self.verified.take() = Some(now);
        }
        // A dubious IP is not limited, so as not to punish everyone sharing a proxy. But if
        // the proxy in front is identifying itself, whatever arrives unidentified has bypassed it.
        let proxy_alive = (*self.verified.take())
            .is_some_and(|t| now.saturating_duration_since(t) < PROXY_ALIVE);
        if origin.dubious && (origin.verified || !proxy_alive) {
            self.warned.call_once(|| {
                eprintln!(
                    "IP rate limit: some visits have an IP that looks like a proxy's; they are not limited. \
                     Check [origin] in the config."
                )
            });
            return true;
        }
        let cap = f64::from(self.cfg.per_minute);
        let remaining = |(tokens, seen): (f64, Instant)| {
            (tokens + now.saturating_duration_since(seen).as_secs_f64() * cap / 60.0).min(cap)
        };
        let ip = network(origin.ip);
        let mut buckets = self.buckets.take();
        if buckets.len() >= MAX_IPS && !buckets.contains_key(&ip) {
            buckets.retain(|_, c| remaining(*c) < cap);
            if buckets.len() >= MAX_IPS {
                return true;
            }
        }
        let bucket = buckets.entry(ip).or_insert((cap, now));
        let tokens = remaining(*bucket);
        let pasa = tokens >= 1.0;
        *bucket = (if pasa { tokens - 1.0 } else { tokens }, now);
        pasa
    }

    fn is_verified_bot(&self, headers: &HeaderMap) -> bool {
        let name = &self.cfg.verified_bot_header;
        !name.is_empty()
            && headers.get(name).is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"true"))
    }
}

/// In IPv6 a single visitor usually has a whole /64.
fn network(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & (!0u128 << 64)).into(),
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::origin::Source;

    fn ratelimit(per_minute: u32) -> Limiter {
        Limiter::new(Config { per_minute, verified_bot_header: "cf-verified-bot".into() })
    }

    fn from_ip(ip: &str) -> Origin {
        let ip: IpAddr = ip.parse().unwrap();
        Origin { ip, source: Source::Connection, connection: ip, verified: false, dubious: false, reliable: true }
    }

    fn pasan(l: &Limiter, o: &Origin, n: usize, now: Instant) -> usize {
        (0..n).filter(|_| l.allow(o, &HeaderMap::new(), now)).count()
    }

    #[test]
    fn burst_and_refill() {
        let (l, o, t) = (ratelimit(60), from_ip("203.0.113.7"), Instant::now());
        assert_eq!(pasan(&l, &o, 100, t), 60);
        assert_eq!(pasan(&l, &o, 100, t + Duration::from_secs(10)), 10);
        // The refill never exceeds the cap no matter how long you wait.
        assert_eq!(pasan(&l, &o, 100, t + Duration::from_secs(3600)), 60);
    }

    #[test]
    fn cada_ip_tiene_su_cuenta_y_en_v6_cada_red() {
        let (l, t) = (ratelimit(5), Instant::now());
        assert_eq!(pasan(&l, &from_ip("203.0.113.7"), 9, t), 5);
        assert_eq!(pasan(&l, &from_ip("203.0.113.8"), 9, t), 5);
        assert_eq!(pasan(&l, &from_ip("2001:db8:0:1::1"), 3, t), 3);
        assert_eq!(pasan(&l, &from_ip("2001:db8:0:1:ffff::2"), 9, t), 2);
        assert_eq!(pasan(&l, &from_ip("2001:db8:0:2::1"), 9, t), 5);
    }

    #[test]
    fn zero_turns_it_off() {
        assert_eq!(pasan(&ratelimit(0), &from_ip("203.0.113.7"), 500, Instant::now()), 500);
    }

    #[test]
    fn the_bot_mark_only_counts_if_it_comes_via_the_proxy() {
        let (l, t) = (ratelimit(5), Instant::now());
        let mut headers = HeaderMap::new();
        headers.insert("cf-verified-bot", "true".parse().unwrap());
        let fake = from_ip("203.0.113.7");
        assert_eq!((0..9).filter(|_| l.allow(&fake, &headers, t)).count(), 5);
        let good = Origin { verified: true, ..from_ip("203.0.113.8") };
        assert_eq!((0..9).filter(|_| l.allow(&good, &headers, t)).count(), 9);
    }

    #[test]
    fn a_dubious_ip_is_only_limited_if_the_proxy_identifies_itself() {
        let (l, t) = (ratelimit(5), Instant::now());
        let dubious = Origin { dubious: true, ..from_ip("100.64.0.9") };
        assert_eq!(pasan(&l, &dubious, 50, t), 50);
        // Verified traffic arrives: whoever does not identify itself has bypassed the proxy.
        assert!(l.allow(&Origin { verified: true, ..from_ip("203.0.113.7") }, &HeaderMap::new(), t));
        assert_eq!(pasan(&l, &dubious, 50, t), 5);
        // A verified one with no valid IP does not pay for them.
        let no_ip = Origin { verified: true, dubious: true, ..from_ip("100.64.0.9") };
        assert_eq!(pasan(&l, &no_ip, 50, t), 50);
        // If it stops arriving (the rule was removed), it opens up again.
        assert_eq!(pasan(&l, &dubious, 50, t + PROXY_ALIVE), 50);
    }

    #[test]
    fn with_the_map_full_it_lets_new_ones_through() {
        let (l, t) = (ratelimit(5), Instant::now());
        for i in 0..MAX_IPS as u32 {
            l.allow(&from_ip(&std::net::Ipv4Addr::from(0x0B00_0000 + i).to_string()), &HeaderMap::new(), t);
        }
        assert_eq!(pasan(&l, &from_ip("203.0.113.7"), 50, t), 50);
        // After a while, the already-refilled counters make room.
        assert_eq!(pasan(&l, &from_ip("203.0.113.7"), 50, t + Duration::from_secs(60)), 5);
    }
}
